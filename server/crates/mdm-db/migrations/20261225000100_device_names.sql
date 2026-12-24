-- Renaming a device (docs/design/device-names.md). `hostname` stays what every list and page reads:
-- the name shown, which is `custom_name` when an admin chose one, else `reported_hostname`.
ALTER TABLE devices ADD COLUMN reported_hostname text;
ALTER TABLE devices ADD COLUMN custom_name text;
UPDATE devices SET reported_hostname = hostname WHERE hostname IS NOT NULL;
