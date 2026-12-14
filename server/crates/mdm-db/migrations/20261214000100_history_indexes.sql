-- Indexes for the nightly pruning of history tables (docs/design/storage-limits-and-logging-controls.md,
-- "Build spec: pruning of server history"): each lets the cleanup find a tenant's rows past the
-- cutoff without reading the whole table. Add only (expand); nothing reads them otherwise.
CREATE INDEX IF NOT EXISTS device_reports_received_idx ON device_reports (tenant_id, received_at);
CREATE INDEX IF NOT EXISTS compliance_results_checked_idx ON compliance_results (tenant_id, checked_at);
CREATE INDEX IF NOT EXISTS device_commands_done_idx ON device_commands
    (tenant_id, (coalesce(result_at, expires_at, issued_at)));
CREATE INDEX IF NOT EXISTS script_runs_command_idx ON script_runs (command_id) WHERE command_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS wsus_events_received_idx ON wsus_events (tenant_id, received_at);
CREATE INDEX IF NOT EXISTS user_signin_events_created_idx ON user_signin_events (tenant_id, created_at);
CREATE INDEX IF NOT EXISTS inventory_changes_tenant_received_idx ON inventory_changes (tenant_id, received_at);
