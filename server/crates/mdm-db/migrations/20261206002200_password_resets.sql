-- Remote password reset (docs/contracts/v1.md §40; docs/design/remote-unlock-and-password-reset.md):
-- one row per reset an admin asked for. The password itself is never here: the command carries a
-- copy sealed to the device's own key. Expand-only.
CREATE TABLE password_resets (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants(id),
    device_id        uuid NOT NULL REFERENCES devices(id),
    -- Local account name; NULL on Android (the phone's passcode).
    account          text,
    is_admin         boolean NOT NULL DEFAULT false,
    reason           text NOT NULL,
    reset_factors    boolean NOT NULL DEFAULT false,
    status           text NOT NULL CHECK (status IN
                       ('awaiting_approval', 'approved', 'denied', 'sent', 'set', 'changed',
                        'expired', 'failed', 'replaced')),
    requested_by     text NOT NULL,
    requested_at     timestamptz NOT NULL DEFAULT now(),
    -- While waiting for approval, or approved and not sent: until when.
    expires_at       timestamptz,
    decided_by       text,
    decided_at       timestamptz,
    command_id       uuid REFERENCES device_commands(id),
    sent_at          timestamptz,
    set_at           timestamptz,
    finished_at      timestamptz,
    detail           text
);

CREATE INDEX password_resets_device ON password_resets (tenant_id, device_id, requested_at DESC);
CREATE INDEX password_resets_command ON password_resets (command_id) WHERE command_id IS NOT NULL;

ALTER TABLE password_resets ENABLE ROW LEVEL SECURITY;
ALTER TABLE password_resets FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON password_resets
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON password_resets TO mdm_app;
    END IF;
END
$$;
