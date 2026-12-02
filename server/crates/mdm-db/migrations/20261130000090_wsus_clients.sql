-- Built-in WSUS endpoint (PLAN.md, "Distribution through the WSUS channel"; build plan phase 14).
-- Windows Update clients that talked to the MDM, each tied to an enrolled device by the client
-- ID the agent reports in its `os` inventory section, and the events they reported. Expand only.
CREATE TABLE wsus_clients (
    client_id      text PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    device_id      uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    dns_name       text,
    os_build       text,
    client_version text,
    registered_at  timestamptz,
    last_sync_at   timestamptz,
    last_report_at timestamptz
);

CREATE INDEX wsus_clients_device_idx ON wsus_clients (tenant_id, device_id);

-- Insert-only, like other device reports.
CREATE TABLE wsus_events (
    id          bigserial PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    device_id   uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    client_id   text NOT NULL,
    event_id    integer NOT NULL,
    update_id   text,
    hresult     bigint NOT NULL DEFAULT 0,
    at_target   text,
    received_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX wsus_events_device_idx ON wsus_events (tenant_id, device_id, received_at DESC);

-- Finding a device by the Windows Update client ID it reports.
CREATE INDEX device_inventory_wu_client_idx ON device_inventory ((data ->> 'windows_update_client_id'))
    WHERE section = 'os';
