-- Stacked policies (docs/design/policy-stacking.md): the layers and exceptions a policy version was
-- resolved from, and which bases each version used, for "Used by", the Dependencies tab and
-- refreshing dependents when a base changes. Expand-only: plain policies keep NULL.
ALTER TABLE policy_versions ADD COLUMN stack jsonb;

CREATE TABLE policy_stack_bases (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    policy_id uuid NOT NULL,
    version bigint NOT NULL,
    -- Position of the layer in the stack.
    layer integer NOT NULL,
    -- 'template' or 'policy'.
    kind text NOT NULL CHECK (kind IN ('template', 'policy')),
    base_policy_id uuid,
    base_version bigint,
    follow_latest boolean NOT NULL DEFAULT false,
    template_id text,
    template_sha256 text,
    PRIMARY KEY (tenant_id, policy_id, version, layer),
    CHECK ((kind = 'policy' AND base_policy_id IS NOT NULL AND base_version IS NOT NULL)
        OR (kind = 'template' AND template_id IS NOT NULL))
);

CREATE INDEX policy_stack_bases_by_policy ON policy_stack_bases (tenant_id, base_policy_id)
    WHERE base_policy_id IS NOT NULL;
CREATE INDEX policy_stack_bases_by_template ON policy_stack_bases (tenant_id, template_id)
    WHERE template_id IS NOT NULL;

ALTER TABLE policy_stack_bases ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_stack_bases FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON policy_stack_bases
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT ON policy_stack_bases TO mdm_app;
    END IF;
END
$$;
