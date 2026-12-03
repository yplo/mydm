-- Rescans of stored packages on request (PLAN.md "Malware scan of staged packages before
-- approval"): an admin selects versions (for example those scanned with older signatures);
-- staging scans each one again with the current scanners and removes the request. Expand only.
CREATE TABLE package_scan_requests (
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    source_id    uuid NOT NULL,
    version      text NOT NULL,
    requested_by text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, source_id, version),
    FOREIGN KEY (tenant_id, source_id, version)
        REFERENCES app_upstream_versions (tenant_id, source_id, version) ON DELETE CASCADE
);
