-- Tracked apps (docs/design/app-lifecycle-and-internal-app-store.md, "Untracking" and "One app,
-- several platforms"). Untracking keeps the row, since rollouts and app list entries point at it:
-- a tracked app with `untracked_at` is no longer polled, approved or rolled out, and tracking the
-- package again clears it. `apps.family` is an admin's own grouping; NULL (every existing app)
-- means the server works the group out from the package and the name. Expand-only.
ALTER TABLE app_sources ADD COLUMN untracked_at timestamptz;
ALTER TABLE app_sources ADD COLUMN untracked_by text;
ALTER TABLE apps ADD COLUMN family text;
