-- Network boot: the IP configuration a machine reported at its last network boot (IPv4 and IPv6
-- address, prefix, gateway, DNS, and whether IPv4 came from DHCP), shown in the console.
-- Expand only: older code ignores the column.
ALTER TABLE boot_hosts ADD COLUMN IF NOT EXISTS network jsonb;
