-- MyDM's roots for every device (docs/design/default-agent-policies.md, "MyDM's roots on every
-- device"): one policy per tenant with the trust store settings for MyDM's root CAs, which the
-- server assigns to every device group, and the group whose manifest devices without a group
-- are sent. Filled by mdm-api (`default_policies::sync_roots`) once signing keys exist (a
-- migration can't sign). Expand-only.
CREATE TABLE root_policies (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (id),
    policy_id uuid NOT NULL UNIQUE REFERENCES policies (id),
    ungrouped_group_id uuid NOT NULL UNIQUE REFERENCES device_groups (id),
    created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE root_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE root_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON root_policies
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON root_policies TO mdm_app;
    END IF;
END
$$;
