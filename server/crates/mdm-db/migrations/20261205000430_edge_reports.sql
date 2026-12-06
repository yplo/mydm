-- Devices report misbehaving edges (owner, 5 Dec 2026; docs/design/network-edge-and-staging-
-- sites.md, "Reports from devices"): what a download from an edge did wrong, per device. A hash
-- mismatch from enough different devices revokes the edge (setting
-- edge.revoke_after_mismatch_devices). Insert-only. Expand-only.
CREATE TABLE edge_reports (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    edge_id uuid NOT NULL REFERENCES edges (id),
    device_id uuid NOT NULL REFERENCES devices (id),
    kind text NOT NULL CHECK (kind IN ('hash_mismatch', 'unreachable', 'http_error')),
    sha256 text CHECK (sha256 IS NULL OR sha256 ~ '^[0-9a-f]{64}$'),
    detail text,
    at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX edge_reports_edge_at ON edge_reports (edge_id, at DESC);

ALTER TABLE edge_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE edge_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON edge_reports
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);
