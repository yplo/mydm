-- Credential vault checkout mode (PLAN.md, "Credential vault", Access: "a password is checked out
-- for a time window and rotated when it is checked back in or the window ends"). Expand only.
ALTER TABLE device_credentials ADD COLUMN checked_out_by text;
ALTER TABLE device_credentials ADD COLUMN checked_out_at timestamptz;
ALTER TABLE device_credentials ADD COLUMN checked_out_until timestamptz;
