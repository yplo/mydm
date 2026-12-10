-- Ingest queue (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec:
-- ingest queue"): device reports taken while the device API is busy, applied by its worker in the
-- order they arrived. An entry is deleted in the transaction that applies it. Expand-only.
CREATE TABLE ingest_queue (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants(id),
    device_id    uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    kind         text NOT NULL CHECK (kind IN ('inventory', 'report', 'compliance_results')),
    payload      jsonb NOT NULL,
    received_at  timestamptz NOT NULL DEFAULT now(),
    attempts     integer NOT NULL DEFAULT 0,
    next_try_at  timestamptz NOT NULL DEFAULT now(),
    -- Set at the fifth error; the entry then waits for Retry or is deleted after 7 days.
    failed_at    timestamptz,
    error        text,
    -- A newer report of the device was applied first: this one only adds its history line.
    overtaken    boolean NOT NULL DEFAULT false
);

CREATE INDEX ingest_queue_waiting ON ingest_queue (tenant_id, id) WHERE failed_at IS NULL;
CREATE INDEX ingest_queue_failed ON ingest_queue (tenant_id, failed_at) WHERE failed_at IS NOT NULL;
CREATE INDEX ingest_queue_device ON ingest_queue (device_id, id);

ALTER TABLE ingest_queue ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingest_queue FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON ingest_queue
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON ingest_queue TO mdm_app;
    END IF;
END
$$;
