-- Policy drafts (docs/design/policy-drafts-and-install-plans.md, "A. Policy drafts"): at most one
-- unpublished next version per policy, never signed or sent to a device. Expand-only.
CREATE TABLE policy_drafts (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    policy_id uuid NOT NULL,
    -- The body of a publish: {"settings": [...]}.
    body jsonb NOT NULL,
    -- The latest version when the draft was started (NULL: the policy had none).
    base_version bigint,
    etag text NOT NULL,
    created_by text NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    -- Last audited save, so autosaves are audited at most hourly per editor.
    audited_by text,
    audited_at timestamptz,
    PRIMARY KEY (tenant_id, policy_id)
);

ALTER TABLE policy_drafts ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_drafts FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON policy_drafts
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON policy_drafts TO mdm_app;
    END IF;
END
$$;
