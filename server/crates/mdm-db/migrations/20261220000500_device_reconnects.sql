-- Devices that asked to come back after their certificate ended too long ago to renew by itself
-- (docs/design/expired-certificates-and-reconnecting.md "Build spec: letting a device back into
-- its record"). The row goes when the device gets its new certificate. Expand-only.
CREATE TABLE device_reconnects (
    device_id uuid PRIMARY KEY REFERENCES devices (id),
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    requested_at timestamptz NOT NULL DEFAULT now(),
    last_try_at timestamptz NOT NULL DEFAULT now(),
    address text,
    certificate_ended_at timestamptz NOT NULL,
    allowed_at timestamptz,
    allowed_until timestamptz,
    allowed_by text,
    CHECK ((allowed_until IS NULL) = (allowed_by IS NULL) AND (allowed_until IS NULL) = (allowed_at IS NULL))
);
CREATE INDEX device_reconnects_tenant ON device_reconnects (tenant_id, last_try_at);

ALTER TABLE device_reconnects ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_reconnects FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON device_reconnects USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON device_reconnects TO mdm_app;
    END IF;
END
$$;
