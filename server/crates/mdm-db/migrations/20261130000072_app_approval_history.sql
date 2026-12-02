-- Automatic approval based on past approvals (PLAN.md, "App and update management in the
-- console"). Expand-only: a wider approval mode and a new column with a default.

ALTER TABLE app_sources DROP CONSTRAINT IF EXISTS app_sources_approval_check;
ALTER TABLE app_sources ADD CONSTRAINT app_sources_approval_check
    CHECK (approval IN ('manual', 'automatic', 'after_history'));

-- after_history: approve automatically once a person has approved at least this many versions
-- of the app and none was rejected or pulled upstream.
ALTER TABLE app_sources ADD COLUMN history_min_approvals integer NOT NULL DEFAULT 3
    CHECK (history_min_approvals BETWEEN 1 AND 50);
