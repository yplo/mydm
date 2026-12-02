-- Server-side signature check of driver files (PLAN.md, "Driver updates from Windows Update";
-- spec approved by the owner on 2 Dec 2026): who signed a kept driver file, when, and when the
-- server checked it; or why it failed (drivers kept before the check are checked once).
ALTER TABLE driver_updates
    ADD COLUMN signer               text,
    ADD COLUMN signed_at            timestamptz,
    ADD COLUMN signature_checked_at timestamptz,
    ADD COLUMN signature_error      text;
