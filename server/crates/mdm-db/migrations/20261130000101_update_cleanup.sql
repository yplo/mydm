-- Nightly cleanup of replaced updates and old app versions (PLAN.md, "One place for apps and
-- updates": retention). Expand only.

-- Per app: how many approved versions to keep besides the current one (NULL = the server
-- setting `updates.keep_previous_approved`, 0 = the current version only).
ALTER TABLE app_sources ADD COLUMN keep_previous_approved integer
    CHECK (keep_previous_approved BETWEEN 0 AND 50);

-- 'retired': an approved version the cleanup replaced (kept for the history, no longer offered,
-- its installer may be removed from the content store after the grace period).
ALTER TABLE app_upstream_versions DROP CONSTRAINT IF EXISTS app_upstream_versions_status_check;
ALTER TABLE app_upstream_versions ADD CONSTRAINT app_upstream_versions_status_check
    CHECK (status IN ('quarantined', 'ready', 'approved', 'rejected', 'withdrawn', 'needs_review', 'retired'));

-- What each cleanup run did or would do (the preview), for the console.
CREATE TABLE cleanup_runs (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    triggered_by text NOT NULL,
    -- Files were only listed (preview) or deleted.
    deleted_files boolean NOT NULL DEFAULT false,
    summary     jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX cleanup_runs_tenant ON cleanup_runs (tenant_id, started_at DESC);
