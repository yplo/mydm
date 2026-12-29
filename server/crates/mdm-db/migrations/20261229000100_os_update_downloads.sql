-- Downloads of the files of approved Windows updates (docs/design/
-- windows-updates-from-the-wsus-catalog.md, "Downloading update files"): one row per file staging
-- downloads now or couldn't download, named by the catalog's digest. A file without a row waits
-- for its first try; the row goes when the content store holds the file (os_update_files).
CREATE TABLE os_update_downloads (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    digest text NOT NULL,
    status text NOT NULL CHECK (status IN ('downloading', 'failed')),
    -- Bytes, while downloading.
    progress_done bigint,
    progress_total bigint,
    -- Failed tries in a row, what the last one said and when the next one is.
    failures integer NOT NULL DEFAULT 0,
    last_error text,
    next_try_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, digest)
);

ALTER TABLE os_update_downloads ENABLE ROW LEVEL SECURITY;
ALTER TABLE os_update_downloads FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON os_update_downloads USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON os_update_downloads TO mdm_app;
    END IF;
END
$$;
