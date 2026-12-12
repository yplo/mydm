-- Location and lost mode (docs/contracts/v1.md §42): reports from devices, insert-only, kept
-- for `location.retention_days`, and the sites reports are matched to by Wi-Fi or subnet.
-- Expand-only.
CREATE TABLE location_sites (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants(id),
    name         text NOT NULL,
    building     text,
    floor        text,
    lat          double precision,
    lon          double precision,
    bssids       text[] NOT NULL DEFAULT '{}',
    ssids        text[] NOT NULL DEFAULT '{}',
    subnets      cidr[] NOT NULL DEFAULT '{}',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CHECK ((lat IS NULL) = (lon IS NULL))
);
CREATE UNIQUE INDEX location_sites_name ON location_sites (tenant_id, lower(name));

CREATE TABLE device_locations (
    id               bigserial PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants(id),
    device_id        uuid NOT NULL REFERENCES devices(id),
    at               timestamptz NOT NULL,
    received_at      timestamptz NOT NULL DEFAULT now(),
    trigger          text NOT NULL,
    lat              double precision,
    lon              double precision,
    accuracy_m       double precision,
    altitude_m       double precision,
    source           text,
    bssid            text,
    ssid             text,
    site_id          uuid REFERENCES location_sites(id) ON DELETE SET NULL,
    battery_percent  integer,
    command_id       uuid
);
CREATE UNIQUE INDEX device_locations_once ON device_locations (device_id, at, trigger);
CREATE INDEX device_locations_device_at ON device_locations (device_id, at DESC);
CREATE INDEX device_locations_received ON device_locations (tenant_id, received_at);

ALTER TABLE location_sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE location_sites FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON location_sites
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

ALTER TABLE device_locations ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_locations FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON device_locations
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON location_sites, device_locations TO mdm_app;
        GRANT USAGE, SELECT ON SEQUENCE device_locations_id_seq TO mdm_app;
    END IF;
END
$$;
