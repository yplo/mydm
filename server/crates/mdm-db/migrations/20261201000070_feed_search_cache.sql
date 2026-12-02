-- Offline package search (PLAN.md, "Upstream updates", package browser and offline search
-- cache). Expand only.
--
-- Staging now also copies the whole catalog of Chocolatey (NuGet v2) and winget community
-- feeds into feed_packages, so the console finds packages by any part of their id or name,
-- their tags, or a near miss, without reaching the feed. pg_trgm is a trusted extension
-- shipped with PostgreSQL (contrib).
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Words that find a package besides its name: tags, winget monikers.
ALTER TABLE feed_packages ADD COLUMN keywords text;

-- Substring (LIKE '%…%') and fuzzy (word similarity) matching on id, name and keywords.
CREATE INDEX feed_packages_trgm ON feed_packages
    USING gin (lower(package_id || ' ' || coalesce(name, '') || ' ' || coalesce(keywords, '')) gin_trgm_ops);
