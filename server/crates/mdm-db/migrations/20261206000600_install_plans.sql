-- Install plans (docs/contracts/v1.md §38; docs/design/policy-drafts-and-install-plans.md, part B):
-- the latest plan a device asked about and the server's answer, one row per device, replaced each
-- time (shown on the console's device page; not history). Expand-only. The index lets the plan
-- check find an app version by the hash a policy names.
CREATE TABLE device_install_plans (
    tenant_id              uuid NOT NULL REFERENCES tenants(id),
    device_id              uuid NOT NULL REFERENCES devices(id),
    merged_policy_sha256   text NOT NULL,
    items                  jsonb NOT NULL,
    approved               jsonb NOT NULL,
    held                   jsonb NOT NULL,
    asked_at               timestamptz NOT NULL DEFAULT now(),
    expires_at             timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, device_id)
);

CREATE INDEX app_upstream_versions_sha256 ON app_upstream_versions (tenant_id, sha256)
    WHERE sha256 IS NOT NULL;

ALTER TABLE device_install_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_install_plans FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON device_install_plans
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON device_install_plans TO mdm_app;
    END IF;
END
$$;
