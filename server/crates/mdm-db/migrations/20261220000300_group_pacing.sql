-- Download pacing (docs/design/scalability-device-side-decisions-queues-and-server-pools.md,
-- "Build spec: download pacing per group"): how many package downloads of one device group the
-- device API serves at once. No row: the server setting `content.group_downloads_at_once`;
-- 0: no limit for this group. Expand-only.
CREATE TABLE group_pacing (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    device_group_id uuid NOT NULL REFERENCES device_groups (id),
    downloads_at_once integer NOT NULL CHECK (downloads_at_once BETWEEN 0 AND 10000),
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, device_group_id)
);

ALTER TABLE group_pacing ENABLE ROW LEVEL SECURITY;
ALTER TABLE group_pacing FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON group_pacing USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON group_pacing TO mdm_app;
    END IF;
END
$$;
