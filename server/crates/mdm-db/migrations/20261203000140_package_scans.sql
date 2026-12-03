-- Malware scan of staged packages (PLAN.md "Malware scan of staged packages before approval").
-- Feeds are public or private (null = worked out from the feed: credential, intranet address or
-- lab feed = private); tracked apps may override the scan mode. Scan results are insert-only, one
-- row per scanner and scan. The scanned file's hash is `scanned_hash`, not a `…sha256` column, so
-- the nightly cleanup can still release a rejected version's file. Expand only.
ALTER TABLE app_feeds ADD COLUMN visibility text CHECK (visibility IN ('public', 'private'));
ALTER TABLE app_sources ADD COLUMN scan_mode text CHECK (scan_mode IN ('off', 'warn', 'block'));

CREATE TABLE package_scans (
    id                uuid PRIMARY KEY,
    tenant_id         uuid NOT NULL REFERENCES tenants (id),
    source_id         uuid NOT NULL,
    version           text NOT NULL,
    scanned_hash      text NOT NULL,
    scanner           text NOT NULL CHECK (scanner IN ('clamav', 'virustotal')),
    verdict           text NOT NULL CHECK (verdict IN ('clean', 'detected', 'unknown', 'error', 'pending')),
    names             text[] NOT NULL DEFAULT '{}',
    detections        bigint,
    engines           bigint,
    engine_version    text,
    signature_version text,
    report_url        text,
    detail            text,
    scanned_at        timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, source_id, version)
        REFERENCES app_upstream_versions (tenant_id, source_id, version) ON DELETE CASCADE
);
CREATE INDEX package_scans_version ON package_scans (tenant_id, source_id, version, scanned_at DESC);
