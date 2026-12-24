-- Device naming rules (docs/design/device-naming-rules.md). The rule without a group is the default
-- for every device no policy has a rule for; admins change it, and it is on from the start. The others are
-- what policies with `mdm.device_naming@1` say, kept up to date from the groups' signed manifests.
CREATE TABLE naming_rules (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants(id),
    device_group_id  uuid REFERENCES device_groups(id),
    policy_id        uuid REFERENCES policies(id),
    setting_id       text,
    -- Platforms the policy's setting is for; empty in the default rule, which is for all.
    platforms        text[] NOT NULL DEFAULT '{}',
    enabled          boolean NOT NULL DEFAULT true,
    template         text NOT NULL,
    change_hostname  boolean NOT NULL DEFAULT false,
    restart          boolean NOT NULL DEFAULT false,
    -- Devices enrolled from then on are named by themselves; older ones when an admin applies it.
    started_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    updated_by       text NOT NULL
);
CREATE UNIQUE INDEX naming_rules_source ON naming_rules (tenant_id, device_group_id, policy_id, setting_id) NULLS NOT DISTINCT;

-- Devices whose name comes from a rule. A device an admin named has no row.
CREATE TABLE device_naming (
    device_id     uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id     uuid NOT NULL REFERENCES tenants(id),
    -- What the device was named with: saving a rule renames nothing until an admin applies it.
    rule_id          uuid,
    -- The device's group then: a device that moves takes the rule of its new group.
    device_group_id  uuid,
    template         text,
    -- The filled-in template before number and suffix; a new name is made only when it changes.
    name_key      text,
    number        integer,
    -- The host name is still to be changed, once.
    host_pending  boolean NOT NULL DEFAULT false,
    restart       boolean NOT NULL DEFAULT false,
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX device_naming_key ON device_naming (tenant_id, name_key);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['naming_rules', 'device_naming'] LOOP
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
