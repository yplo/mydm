-- Add to policy once approved (docs/design/app-lifecycle-and-internal-app-store.md, "Console flow"):
-- an app tracked from a feed and added to a policy before any version is approved waits here; the
-- app-update engine adds it to the policy when its first version is approved. Expand-only.
CREATE TABLE app_policy_adds (
    tenant_id    uuid NOT NULL REFERENCES tenants(id),
    source_id    uuid NOT NULL REFERENCES app_sources(id) ON DELETE CASCADE,
    policy_id    uuid NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    mode         text NOT NULL CHECK (mode IN ('install', 'upgrade', 'store')),
    status       text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'added', 'failed')),
    error        text,
    requested_by text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now(),
    done_at      timestamptz,
    PRIMARY KEY (tenant_id, source_id, policy_id)
);

ALTER TABLE app_policy_adds ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_policy_adds FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON app_policy_adds
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON app_policy_adds TO mdm_app;
    END IF;
END
$$;
