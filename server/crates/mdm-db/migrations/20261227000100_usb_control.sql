-- USB control on Windows and Linux (docs/contracts/v1.md §59, docs/design/usb-device-control.md
-- "Build spec: USB control on Windows and Linux"): what devices reported about USB devices
-- (connected, blocked, would block, allowed by an exception) and users' requests to use a
-- blocked device. Expand-only: the previous release never reads these tables.

CREATE TABLE usb_events (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    device_id uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    kind text NOT NULL,
    -- `vvvv:pppp` in lowercase hex, for lookups and the console's device list.
    usb_id text NOT NULL,
    serial text,
    usb_device jsonb NOT NULL,
    user_name text,
    rule text,
    reason jsonb,
    mechanism text,
    count integer NOT NULL DEFAULT 1
);

CREATE INDEX usb_events_tenant_at ON usb_events (tenant_id, at DESC);
CREATE INDEX usb_events_device_at ON usb_events (device_id, at DESC);
CREATE INDEX usb_events_tenant_usb ON usb_events (tenant_id, usb_id, at DESC);

CREATE TABLE usb_requests (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    device_id uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    requested_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    usb_id text NOT NULL,
    serial text,
    usb_device jsonb NOT NULL,
    reason text,
    minutes integer NOT NULL,
    user_name text,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    decided_by text,
    decided_at timestamptz,
    decision_note text,
    until timestamptz,
    command_id uuid
);

CREATE INDEX usb_requests_tenant_status ON usb_requests (tenant_id, status, requested_at DESC);
CREATE INDEX usb_requests_device ON usb_requests (device_id, requested_at DESC);

-- Row-level security like every tenant table (20261219000300_row_level_security_empty_tenant).
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['usb_events', 'usb_requests'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY mdm_tenant ON %I USING ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = nullif(current_setting(''mdm.tenant_id'', true), '''')::uuid'
            || ') WITH CHECK ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = nullif(current_setting(''mdm.tenant_id'', true), '''')::uuid'
            || ')', t);
    END LOOP;
END;
$$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON usb_events, usb_requests TO mdm_app;
    END IF;
END
$$;
