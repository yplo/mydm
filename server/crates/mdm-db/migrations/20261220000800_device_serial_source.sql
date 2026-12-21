-- Where a device's serial number comes from (docs/contracts/v1.md section 44.7): NULL is the system
-- serial number, `baseboard` the mainboard's, `system_uuid` the SMBIOS system UUID.
ALTER TABLE devices ADD COLUMN serial_source TEXT;

-- Placeholders a maker left in the firmware say nothing. The next inventory of an updated agent
-- fills in a number that identifies the hardware.
UPDATE devices SET serial = NULL
 WHERE lower(btrim(serial)) IN (
    '', 'default string', 'to be filled by o.e.m.', 'to be filled by o.e.m',
    'system serial number', 'not specified', 'not applicable', 'not available',
    'none', 'unknown', 'n/a', 'invalid', 'empty', 'null', 'o.e.m.', 'oem',
    'serial number', 'default', '0123456789', '1234567890', '123456789')
    OR btrim(serial) ~ '^[0 ]+$';
