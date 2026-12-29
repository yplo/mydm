-- An admin's policy on every device group, future ones included
-- (docs/design/policies-on-every-device-group.md). `policy_all_groups` marks the policy; the
-- groups still hold it as an ordinary assignment, so devices, manifests and history work as
-- before. `policy_all_groups_exceptions` are the groups that decide about it themselves.
-- Expand-only: an older server ignores both tables.
CREATE TABLE policy_all_groups (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    policy_id uuid NOT NULL,
    version   bigint NOT NULL,
    priority  integer NOT NULL,
    set_by    text NOT NULL,
    set_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, policy_id),
    FOREIGN KEY (tenant_id, policy_id, version)
        REFERENCES policy_versions (tenant_id, policy_id, version)
);

CREATE TABLE policy_all_groups_exceptions (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    policy_id uuid NOT NULL,
    group_id  uuid NOT NULL REFERENCES device_groups(id),
    added_by  text NOT NULL,
    added_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, policy_id, group_id),
    FOREIGN KEY (tenant_id, policy_id)
        REFERENCES policy_all_groups (tenant_id, policy_id) ON DELETE CASCADE
);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['policy_all_groups', 'policy_all_groups_exceptions'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format($p$CREATE POLICY mdm_tenant ON %I
            USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                   OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
            WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                        OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)$p$, t);
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO mdm_app', t);
        END IF;
    END LOOP;
END
$$;
