-- Command results sent over MQTT go through the ingest queue (docs/design/scalability-device-side-
-- decisions-queues-and-server-pools.md, "Build spec: ingest queue"): mdm-broker writes them,
-- mdm-device carries out what follows from them. Expand-only: one more kind of entry.
ALTER TABLE ingest_queue DROP CONSTRAINT ingest_queue_kind_check;
ALTER TABLE ingest_queue ADD CONSTRAINT ingest_queue_kind_check
    CHECK (kind IN ('inventory', 'report', 'compliance_results', 'acks'));
