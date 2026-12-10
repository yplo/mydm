-- Replace device (docs/contracts/v1.md §43; PLAN.md "Replace device"): an admin names the device
-- that new hardware replaces. The new hardware enrolls as a new record that inherits the old one's
-- group, user and management mode; the old record is wiped and retired as chosen. Expand-only.
CREATE TABLE device_replacements (
    id                    uuid PRIMARY KEY,
    tenant_id             uuid NOT NULL REFERENCES tenants(id),
    old_device_id         uuid NOT NULL REFERENCES devices(id),
    new_device_id         uuid REFERENCES devices(id),
    method                text NOT NULL CHECK (method IN ('token', 'serial')),
    -- `serial` method: the new hardware's platform and serial, matched at enrollment.
    serial                text,
    platform              text NOT NULL,
    retire_old            text NOT NULL
                          CHECK (retire_old IN ('wipe_now', 'wipe_on_contact', 'retire', 'overlap')),
    overlap_days          integer NOT NULL DEFAULT 7 CHECK (overlap_days BETWEEN 1 AND 90),
    -- `token` method: the one-use enrollment token made for the replacement.
    token_id              uuid REFERENCES enrollment_tokens(id),
    status                text NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'enrolled', 'done', 'cancelled', 'expired')),
    -- The signed wipe sent to the old device, once sent.
    wipe_command_id       uuid,
    requested_by          text NOT NULL,
    created_at            timestamptz NOT NULL DEFAULT now(),
    expires_at            timestamptz NOT NULL,
    enrolled_at           timestamptz,
    completed_at          timestamptz,
    CHECK (method <> 'serial' OR serial IS NOT NULL),
    CHECK (method <> 'token' OR token_id IS NOT NULL)
);

-- One open replacement per old device.
CREATE UNIQUE INDEX device_replacements_open
    ON device_replacements (tenant_id, old_device_id)
    WHERE status IN ('pending', 'enrolled');
CREATE INDEX device_replacements_token ON device_replacements (token_id) WHERE status = 'pending';
CREATE INDEX device_replacements_serial
    ON device_replacements (tenant_id, platform, serial) WHERE status = 'pending' AND method = 'serial';
CREATE INDEX device_replacements_new ON device_replacements (new_device_id);

ALTER TABLE device_replacements ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_replacements FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON device_replacements
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON device_replacements TO mdm_app;
    END IF;
END
$$;
