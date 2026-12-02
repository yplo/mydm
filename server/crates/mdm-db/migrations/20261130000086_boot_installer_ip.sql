-- Network boot: the installed system or the OS installer often gets a different DHCP lease than
-- the boot loader (another DHCP client ID), so a session also accepts the one address that first
-- fetches its answer file (PLAN.md, Network boot installs and recovery: Security). Expand-only.
ALTER TABLE boot_sessions ADD COLUMN installer_ip text;
