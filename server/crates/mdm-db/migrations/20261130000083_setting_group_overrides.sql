-- Device-side settings and group levels (PLAN.md, Device-side settings and group levels).
-- Additive only.

-- A device group's own value for a device-side setting (most specific wins: group override,
-- then the tenant value in server_settings, then the registry default).
CREATE TABLE server_setting_overrides (
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    device_group_id  uuid NOT NULL REFERENCES device_groups (id) ON DELETE CASCADE,
    key              text NOT NULL CHECK (length(key) BETWEEN 1 AND 100),
    value            jsonb NOT NULL,
    version          integer NOT NULL CHECK (version > 0),
    updated_by       text NOT NULL,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, device_group_id, key)
);

-- Insert-only history of group overrides; value NULL = override removed.
CREATE TABLE server_setting_override_versions (
    id               bigserial PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    device_group_id  uuid NOT NULL,
    key              text NOT NULL,
    version          integer NOT NULL,
    value            jsonb,
    changed_by       text NOT NULL,
    changed_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, device_group_id, key, version)
);

-- The per-group policy the Settings page keeps ("Settings: <group>", one mdm.agent_config@1
-- setting), and the value its latest version carries. Read-only on the Policies page.
CREATE TABLE settings_managed_policies (
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    device_group_id  uuid NOT NULL REFERENCES device_groups (id) ON DELETE CASCADE,
    policy_id        uuid NOT NULL UNIQUE REFERENCES policies (id),
    value            jsonb NOT NULL,
    PRIMARY KEY (tenant_id, device_group_id)
);
