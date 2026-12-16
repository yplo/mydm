-- When a feed asks staging to wait (HTTP 429 or GitHub's rate-limit 403 with `Retry-After` or
-- `X-RateLimit-Reset`), the tracked app is checked again after that wait instead of after the
-- feed's `poll_minutes` (mdm_db::app_updates::due_sources, mark_polled). NULL: the normal
-- schedule. Expand-only: the release before this one never reads the column and keeps polling
-- on its schedule.
ALTER TABLE app_sources ADD COLUMN next_poll_at timestamp with time zone;
