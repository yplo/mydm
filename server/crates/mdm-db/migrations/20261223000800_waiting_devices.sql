-- Waiting devices (docs/design/waiting-devices-and-pairing-codes.md): devices prepared before they
-- exist. The current pairing code is a one-use enrollment token; the status is worked out from it.
CREATE TABLE waiting_devices (
    id                uuid PRIMARY KEY,
    tenant_id         uuid NOT NULL REFERENCES tenants(id),
    name              text NOT NULL,
    platform          text NOT NULL CHECK (platform IN ('windows', 'linux', 'android', 'freebsd')),
    management_mode   text,
    device_group_id   uuid REFERENCES device_groups(id),
    primary_user_id   uuid REFERENCES end_users(id) ON DELETE SET NULL,
    -- None until a code is made.
    token_id          uuid REFERENCES enrollment_tokens(id) ON DELETE SET NULL,
    created_by        text NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    paired_device_id  uuid REFERENCES devices(id) ON DELETE SET NULL,
    paired_at         timestamptz,
    deleted_at        timestamptz
);
CREATE UNIQUE INDEX waiting_devices_token ON waiting_devices (token_id) WHERE token_id IS NOT NULL;
CREATE INDEX waiting_devices_open ON waiting_devices (tenant_id, created_at)
    WHERE paired_at IS NULL AND deleted_at IS NULL;

ALTER TABLE waiting_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE waiting_devices FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON waiting_devices
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON waiting_devices TO mdm_app;
    END IF;
END
$$;
