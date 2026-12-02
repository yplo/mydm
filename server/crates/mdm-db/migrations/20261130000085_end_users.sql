-- Device users: the people who use managed devices (PLAN.md, "Device users"). Separate from console
-- accounts (admin_users). Devices enroll without a user; an admin creates the user later and
-- assigns devices. One user can have many devices; a device has at most one primary user.
-- Expand only: a new table and a nullable column, so the previous release keeps working.

CREATE TABLE end_users (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    username     text NOT NULL,
    display_name text NOT NULL DEFAULT '',
    email        text,
    department   text,
    employee_id  text,
    notes        text,
    -- Where the record came from: local (console or CSV import); ldap and oidc come later.
    source       text NOT NULL DEFAULT 'local',
    disabled_at  timestamptz,
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX end_users_username_idx ON end_users (tenant_id, lower(username));

ALTER TABLE devices ADD COLUMN primary_user_id uuid REFERENCES end_users (id) ON DELETE SET NULL;
CREATE INDEX devices_primary_user_idx ON devices (tenant_id, primary_user_id) WHERE primary_user_id IS NOT NULL;
