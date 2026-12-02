-- Package browser (PLAN.md, "Upstream updates", package browser and apt sources).
-- Expand only.
--
-- feed_packages: the full package list of feeds that publish one (apt repositories), newest
-- version per package, written by staging after it checked the index against the signed
-- Release. The console browses and suggests names from it without reaching the internet.
CREATE TABLE feed_packages (
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    feed_id      uuid NOT NULL,
    package_id   text NOT NULL,
    version      text NOT NULL,
    publisher    text,
    description  text,
    section      text,
    homepage     text,
    PRIMARY KEY (tenant_id, feed_id, package_id),
    FOREIGN KEY (tenant_id, feed_id) REFERENCES app_feeds (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX feed_packages_name ON feed_packages (tenant_id, lower(package_id) text_pattern_ops);

-- One row per feed with a full index: what staging last read, and refresh requests.
CREATE TABLE feed_indexes (
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    feed_id         uuid NOT NULL,
    release_sha256  text,
    release_date    timestamptz,
    signed          boolean NOT NULL DEFAULT false,
    packages        integer NOT NULL DEFAULT 0,
    refreshed_at    timestamptz,
    error           text,
    requested_at    timestamptz,
    PRIMARY KEY (tenant_id, feed_id),
    FOREIGN KEY (tenant_id, feed_id) REFERENCES app_feeds (tenant_id, id) ON DELETE CASCADE
);

-- Searches limited to one feed and paged (the browser), and browsing without a query.
ALTER TABLE feed_lookups ADD COLUMN feed_id uuid;
ALTER TABLE feed_lookups ADD COLUMN skip integer NOT NULL DEFAULT 0 CHECK (skip BETWEEN 0 AND 100000);
ALTER TABLE feed_lookups DROP CONSTRAINT feed_lookups_query_check;
ALTER TABLE feed_lookups ADD CONSTRAINT feed_lookups_query_length CHECK (length(query) <= 100);
