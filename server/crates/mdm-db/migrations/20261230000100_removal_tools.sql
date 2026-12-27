-- Removal tools of antivirus makers (docs/design/remove-installed-apps.md, part 3): asked for by
-- mdm-api when a policy names one, downloaded by mdm-staging or uploaded by an admin. One row per
-- tool of mdm_core::removal_tools. Expand-only.
CREATE TABLE removal_tools (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    tool text NOT NULL,
    -- queued -> downloading -> stored, or failed. A newer copy is fetched while the old one,
    -- named by sha256, stays in use.
    status text DEFAULT 'queued' NOT NULL
        CHECK (status IN ('queued', 'downloading', 'stored', 'failed')),
    sha256 text CHECK (sha256 IS NULL OR sha256 ~ '^[0-9a-f]{64}$'),
    size bigint,
    stored_at timestamp with time zone,
    error text,
    requested_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    PRIMARY KEY (tenant_id, tool)
);

ALTER TABLE removal_tools ENABLE ROW LEVEL SECURITY;
ALTER TABLE removal_tools FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON removal_tools USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON removal_tools TO mdm_app;
    END IF;
END
$$;
