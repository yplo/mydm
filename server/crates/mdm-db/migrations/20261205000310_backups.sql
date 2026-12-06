-- Backups (docs/design/backup-upgrade-and-rollback.md, "First build"): one row per backup run.
-- Insert-only, except the row of a run still going, which is finished in place.

CREATE TABLE backups (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    -- Folder name in the target (UTC time, YYYYMMDDTHHMMSSZ).
    backup_id        text NOT NULL,
    kind             text NOT NULL DEFAULT 'full',
    target           text NOT NULL,
    actor            text NOT NULL,
    started_at       timestamptz NOT NULL DEFAULT now(),
    finished_at      timestamptz,
    -- running | done | failed | unverified | skipped
    status           text NOT NULL,
    size_bytes       bigint,
    files            integer,
    new_blobs        integer,
    manifest_sha256  text,
    kids             text[] NOT NULL DEFAULT '{}',
    verified_at      timestamptz,
    detail           jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX backups_tenant_started ON backups (tenant_id, started_at DESC);
