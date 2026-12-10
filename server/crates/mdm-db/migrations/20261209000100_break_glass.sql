-- The emergency ("break-glass") Owner account and its uses
-- (docs/design/role-based-access-control-for-admins.md, "Build spec: break-glass owner account").
ALTER TABLE admin_users
    ADD COLUMN break_glass boolean NOT NULL DEFAULT false,
    -- When the password was last set; unknown for accounts from before this migration.
    ADD COLUMN password_set_at timestamptz,
    -- Always a full Owner: no other role, no device-group scope.
    ADD CONSTRAINT admin_users_break_glass_owner
        CHECK (NOT break_glass OR (role = 'owner' AND device_group_ids IS NULL));

-- At most one per tenant.
CREATE UNIQUE INDEX admin_users_one_break_glass ON admin_users (tenant_id)
    WHERE break_glass AND deleted_at IS NULL;

-- One row per sign-in with it. It stays a warning for every Owner until one of them confirms it.
CREATE TABLE break_glass_uses (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    user_id uuid NOT NULL REFERENCES admin_users (id),
    -- The account's name at the time (a removed account is renamed).
    username text NOT NULL,
    session_id uuid NOT NULL,
    session_expires_at timestamptz NOT NULL,
    address text,
    used_at timestamptz NOT NULL DEFAULT now(),
    confirmed_at timestamptz,
    confirmed_by text,
    reason text
);
CREATE INDEX break_glass_uses_by_time ON break_glass_uses (tenant_id, used_at DESC);

ALTER TABLE break_glass_uses ENABLE ROW LEVEL SECURITY;
ALTER TABLE break_glass_uses FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON break_glass_uses USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
);
