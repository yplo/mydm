-- Packages admins never want tracked (PLAN.md, "Installed apps linked to feed packages",
-- blocklist). Tracking one, linking an installed app to one and bulk import all refuse a match.
-- Expand-only: one new table.

CREATE TABLE package_blocklist (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    -- A package id, or a pattern with * (any characters), matched without regard to case:
    -- `utorrent`, `*.portable`, `adobe*`.
    pattern     text NOT NULL CHECK (length(pattern) BETWEEN 1 AND 200),
    -- NULL = on every feed.
    feed_id     uuid REFERENCES app_feeds (id) ON DELETE CASCADE,
    reason      text CHECK (length(reason) <= 500),
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX package_blocklist_unique
    ON package_blocklist (tenant_id, COALESCE(feed_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(pattern));
