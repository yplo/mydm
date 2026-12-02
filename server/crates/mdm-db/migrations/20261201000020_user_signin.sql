-- User sign-in on enrolled devices (PLAN.md, "User sign-in on enrolled devices and kiosk hardening").
-- Expand only: nullable columns and new tables, so the previous release keeps working.

-- A device user's MyDM password: Argon2id with a scheme prefix (a2id$), never the password itself.
-- must_change: a one-time password set by an admin; the first sign-in on a device replaces it.
ALTER TABLE end_users ADD COLUMN password_hash text;
ALTER TABLE end_users ADD COLUMN password_set_at timestamptz;
ALTER TABLE end_users ADD COLUMN must_change boolean NOT NULL DEFAULT false;
ALTER TABLE end_users ADD COLUMN failed_attempts integer NOT NULL DEFAULT 0;
ALTER TABLE end_users ADD COLUMN locked_until timestamptz;

-- Every sign-in attempt from a device (insert-only). Counts failures per device for rate limiting
-- and shows the history on the device page. The password never appears here.
CREATE TABLE user_signin_events (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    device_id    uuid NOT NULL REFERENCES devices (id),
    end_user_id  uuid REFERENCES end_users (id) ON DELETE SET NULL,
    username     text NOT NULL,
    result       text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX user_signin_events_device_idx ON user_signin_events (device_id, created_at DESC);

-- Local accounts the sign-in created on a device, one row per device and person.
CREATE TABLE device_user_accounts (
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    device_id      uuid NOT NULL REFERENCES devices (id),
    end_user_id    uuid NOT NULL REFERENCES end_users (id) ON DELETE CASCADE,
    account_name   text NOT NULL,
    account_type   text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_signin_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, end_user_id)
);
CREATE INDEX device_user_accounts_tenant_idx ON device_user_accounts (tenant_id, end_user_id);
