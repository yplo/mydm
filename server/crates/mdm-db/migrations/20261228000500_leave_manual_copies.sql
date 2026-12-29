-- Leave copies installed by hand alone (docs/design/leave-manual-copies.md): remembered for an app
-- that waits for its first approved version. Expand-only; off for the adds that wait already.
ALTER TABLE app_policy_adds
    ADD COLUMN IF NOT EXISTS leave_manual_copies boolean NOT NULL DEFAULT false;
