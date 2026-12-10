-- Where an installed app came from (docs/design/app-provenance-tracing.md, "Step 1"): the install
-- channel the agent reports and, for what the MDM installed, the catalog app it was installed for.
-- NULL = not reported (older agents, or not known). `catalog_app_id` comes from the device, so it
-- is only ever read joined to `apps` of the device's tenant.
ALTER TABLE device_apps ADD COLUMN origin text;
ALTER TABLE device_apps ADD COLUMN catalog_app_id uuid;
CREATE INDEX device_apps_catalog_idx ON device_apps (catalog_app_id) WHERE catalog_app_id IS NOT NULL;
