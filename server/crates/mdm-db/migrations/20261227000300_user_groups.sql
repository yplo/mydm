-- User groups (docs/design/user-groups.md): policies that follow a person. A user group is a row
-- in device_groups with kind 'user', so assignments, manifests and history work as they are. Its
-- members are picked by hand or come from the identity provider's groups through a mapping.
ALTER TABLE device_groups
    ADD COLUMN kind text NOT NULL DEFAULT 'device'
        CONSTRAINT device_groups_kind_check CHECK (kind IN ('device', 'user')),
    ADD COLUMN description text;

CREATE TABLE user_group_members (
    tenant_id   uuid NOT NULL REFERENCES tenants(id),
    group_id    uuid NOT NULL REFERENCES device_groups(id),
    end_user_id uuid NOT NULL REFERENCES end_users(id) ON DELETE CASCADE,
    added_by    text NOT NULL,
    added_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, end_user_id)
);
CREATE INDEX user_group_members_user ON user_group_members (tenant_id, end_user_id);

-- One identity provider per tenant (identity_providers), so the tenant names it.
CREATE TABLE identity_group_mappings (
    tenant_id   uuid NOT NULL REFERENCES tenants(id),
    claim_value text NOT NULL,
    group_id    uuid NOT NULL REFERENCES device_groups(id),
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, claim_value, group_id)
);
CREATE INDEX identity_group_mappings_group ON identity_group_mappings (group_id);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['user_group_members', 'identity_group_mappings'] LOOP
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
