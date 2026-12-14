-- The server versions a tenant has run, for the upgrade wizard
-- (docs/design/key-setup-and-upgrade-wizards.md, "Part 2: the upgrade wizard").
-- One row per version: when it first and last started, and which admin acknowledged its
-- upgrade notes. The previous version is the other row that started last.
CREATE TABLE server_versions (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    version text NOT NULL,
    first_started_at timestamptz NOT NULL DEFAULT now(),
    last_started_at timestamptz NOT NULL DEFAULT now(),
    acknowledged_at timestamptz,
    acknowledged_by text,
    PRIMARY KEY (tenant_id, version)
);

ALTER TABLE server_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE server_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON server_versions USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
);
