-- Icon and description of a tracked app, kept in step with its feed (PLAN.md, "Installed apps
-- linked to feed packages", details). Expand-only: new nullable columns and one with a default.

-- The icon is a content-store blob (PNG, JPEG, GIF, WebP or ICO, at most 256 KB), never a link.
ALTER TABLE apps ADD COLUMN icon_sha256 text;
ALTER TABLE apps ADD COLUMN icon_type text;
-- Where the icon came from, so it is fetched again only when the feed names another one.
ALTER TABLE apps ADD COLUMN icon_url text;
ALTER TABLE apps ADD COLUMN details_synced_at timestamptz;

-- Off: an admin keeps their own icon and description for this app.
ALTER TABLE app_sources ADD COLUMN sync_details boolean NOT NULL DEFAULT true;
