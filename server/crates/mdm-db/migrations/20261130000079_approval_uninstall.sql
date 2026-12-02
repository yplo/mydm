-- Rolling back a Windows update (PLAN.md, "App and update management in the console", pause and
-- roll back): an approval can ask for removal. Expand-only: the action check gets a new value.
-- Readers that don't know `uninstall` (older wsus::offers) ignore the row.

ALTER TABLE update_approvals DROP CONSTRAINT IF EXISTS update_approvals_action_check;
ALTER TABLE update_approvals ADD CONSTRAINT update_approvals_action_check
    CHECK (action IN ('install', 'optional', 'uninstall'));
