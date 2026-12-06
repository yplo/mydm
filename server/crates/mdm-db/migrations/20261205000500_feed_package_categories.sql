-- Category of each feed package, for the console's category filters (owner, 4 Dec 2026).
-- Filled by staging when it stores an index, and once for rows already stored by mdm-api
-- (mdm_db::feed_packages::fill_categories). '' = no category.
ALTER TABLE feed_packages ADD COLUMN category text;
CREATE INDEX feed_packages_category ON feed_packages (tenant_id, feed_id, category);
