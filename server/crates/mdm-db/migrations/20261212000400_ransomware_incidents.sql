-- Ransomware protection (docs/contracts/v1.md §47): what devices reported, once per incident ID,
-- kept for `ransomware.retention_days`. Expand-only.
CREATE TABLE ransomware_incidents (
    id               uuid NOT NULL,
    tenant_id        uuid NOT NULL REFERENCES tenants(id),
    device_id        uuid NOT NULL REFERENCES devices(id),
    at               timestamptz NOT NULL,
    received_at      timestamptz NOT NULL DEFAULT now(),
    verdict          text NOT NULL,
    action           text NOT NULL,
    program_sha256   text,
    -- The report as the device sent it (mdm_core::ransomware::Incident).
    data             jsonb NOT NULL,
    status           text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    resolution       text CHECK (resolution IN ('malicious', 'false_alarm', 'test')),
    note             text,
    resolved_at      timestamptz,
    resolved_by      text,
    -- The ID is made on the device, so it only has to be unique there.
    PRIMARY KEY (device_id, id),
    CHECK ((status = 'resolved') = (resolution IS NOT NULL))
);
CREATE INDEX ransomware_incidents_at ON ransomware_incidents (tenant_id, at DESC);
CREATE INDEX ransomware_incidents_open ON ransomware_incidents (tenant_id) WHERE status = 'open';

ALTER TABLE ransomware_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE ransomware_incidents FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON ransomware_incidents
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON ransomware_incidents TO mdm_app;
    END IF;
END
$$;
