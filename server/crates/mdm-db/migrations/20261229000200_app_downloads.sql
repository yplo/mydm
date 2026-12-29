-- Installers an admin fetches by their address (docs/design/app-lifecycle-and-internal-app-store.md,
-- "Apps from an address"): queued by mdm-api, downloaded, read and scanned by mdm-staging, added to the
-- catalog by mdm-api when the admin says so.
CREATE TABLE app_downloads (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants(id),
    url             text NOT NULL,
    -- The SHA-256 the admin expects, if given. Not named sha256: such columns count as using the file.
    expected_hash   text,
    status          text NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued', 'downloading', 'stored', 'added', 'failed', 'cancelled')),
    progress_done   bigint,
    progress_total  bigint,
    -- The file in the content store, only while it waits to be added: it keeps the file.
    sha256          text,
    filename        text,
    -- What staging read: size, hash, signer, package details, malware scan.
    report          jsonb,
    notes           text[] NOT NULL DEFAULT '{}',
    error           text,
    -- What adding it gave: the setting for a policy, and the catalog app of an APK.
    result          jsonb,
    requested_by    text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX app_downloads_list ON app_downloads (tenant_id, created_at DESC);
-- One download of an address at a time.
CREATE UNIQUE INDEX app_downloads_running ON app_downloads (tenant_id, url)
    WHERE status IN ('queued', 'downloading');

ALTER TABLE app_downloads ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_downloads FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON app_downloads
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON app_downloads TO mdm_app;
    END IF;
END
$$;
