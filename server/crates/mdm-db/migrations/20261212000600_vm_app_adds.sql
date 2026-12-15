-- A tracked app can wait to be added to a policy for virtual machines only (mode `vm`, setting
-- `windows.vm_guest_app@1`; docs/design/virtual-machine-guests.md). Only widens the check.
ALTER TABLE app_policy_adds DROP CONSTRAINT IF EXISTS app_policy_adds_mode_check;
ALTER TABLE app_policy_adds ADD CONSTRAINT app_policy_adds_mode_check
    CHECK (mode IN ('install', 'upgrade', 'store', 'vm'));
