-- Listening ports (docs/design/listening-ports.md): the ports each device reports in its
-- inventory section `listening_ports`, with when a port was first seen and whether an admin has
-- looked at it, and the incoming connections devices counted while they train or close ports.
-- Expand-only: the previous release never reads these tables.

CREATE TABLE device_ports (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    device_id uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    -- mdm_core::ports::Port::key: protocol, port and service or program.
    port_key text NOT NULL,
    protocol text NOT NULL,
    -- 0 with `dynamic`: a port the system hands out anew each time.
    port integer NOT NULL,
    dynamic boolean NOT NULL DEFAULT false,
    addresses text[] NOT NULL DEFAULT '{}',
    program text,
    path text,
    service text,
    state text,
    exception text,
    first_seen timestamptz NOT NULL,
    -- The device's first report had it, so it is not "new".
    baseline boolean NOT NULL DEFAULT false,
    gone_at timestamptz,
    reviewed_at timestamptz,
    reviewed_by text,
    UNIQUE (device_id, port_key)
);

CREATE INDEX device_ports_tenant_port ON device_ports (tenant_id, protocol, port) WHERE gone_at IS NULL;

CREATE TABLE port_observations (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    device_id uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    day date NOT NULL,
    port_key text NOT NULL,
    protocol text NOT NULL,
    port integer NOT NULL,
    program text,
    path text,
    service text,
    -- Totals of the day as the device last sent them; sending a day again never adds up twice.
    connections bigint NOT NULL DEFAULT 0,
    blocked bigint NOT NULL DEFAULT 0,
    -- /24 and /64 networks, never single addresses.
    networks text[] NOT NULL DEFAULT '{}',
    last_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, day, port_key)
);

CREATE INDEX port_observations_tenant_day ON port_observations (tenant_id, day);

-- Row-level security like every tenant table (20261219000300_row_level_security_empty_tenant).
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['device_ports', 'port_observations'] LOOP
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
        GRANT SELECT, INSERT, UPDATE, DELETE ON device_ports, port_observations TO mdm_app;
    END IF;
END
$$;
