-- Built-in default policy per platform (docs/design/default-agent-policies.md): the minimal
-- policy that keeps the MyDM agent installed and running, on a default group per platform that
-- devices enrolled without a group join. One row per platform; the policy and group stay normal
-- policies and groups that admins can view, edit and extend. The rows are filled by mdm-api's
-- setup step `default_policies` once signing keys exist (a migration can't sign). Expand-only.
CREATE TABLE default_policies (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    platform text NOT NULL,
    policy_id uuid NOT NULL UNIQUE REFERENCES policies (id),
    device_group_id uuid NOT NULL UNIQUE REFERENCES device_groups (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, platform)
);

ALTER TABLE default_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE default_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON default_policies
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON default_policies TO mdm_app;
    END IF;
END
$$;
