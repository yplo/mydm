-- The policy that installs an allow list's apps on its training group (docs/design/
-- app-provenance-tracing.md, "Training group"). One per list; it is kept and reused when the rule
-- names another group. No group: the list has no training group now.
CREATE TABLE app_training_policies (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    list_id uuid NOT NULL REFERENCES app_lists (id),
    group_id uuid REFERENCES device_groups (id),
    policy_id uuid NOT NULL UNIQUE REFERENCES policies (id),
    PRIMARY KEY (tenant_id, list_id)
);

ALTER TABLE app_training_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_training_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON app_training_policies USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
);
