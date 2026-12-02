-- App names in package lists (F-Droid indexes name apps apart from their package names;
-- PLAN.md, "App catalog import from Google Play and F-Droid"). Additive: apt rows leave it empty.
ALTER TABLE feed_packages ADD COLUMN name text;
