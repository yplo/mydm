-- Network troubleshooter reports (docs/design/network-troubleshooter.md): what a device found
-- when it couldn't reach MyDM, and which of MyDM's settings it relaxed. Insert-only; pruned with
-- the history rules. Expand-only.
CREATE TABLE device_network_reports (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    device_id uuid NOT NULL REFERENCES devices (id),
    started_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    trigger text NOT NULL,
    recovered_by text,
    relaxed boolean NOT NULL DEFAULT false,
    report jsonb NOT NULL,
    UNIQUE (device_id, started_at)
);
CREATE INDEX device_network_reports_device ON device_network_reports (tenant_id, device_id, started_at DESC);
CREATE INDEX device_network_reports_time ON device_network_reports (tenant_id, received_at);

ALTER TABLE device_network_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_network_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON device_network_reports
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);
