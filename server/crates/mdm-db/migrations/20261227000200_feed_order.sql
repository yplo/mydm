-- The order of feeds (docs/design/app-lifecycle-and-internal-app-store.md, "Order of feeds"): which
-- feed goes first when several of one platform have the same app. NULL = no order was set: winget
-- goes before the other Windows feeds, then by name.
ALTER TABLE app_feeds ADD COLUMN "position" integer CHECK ("position" > 0);
