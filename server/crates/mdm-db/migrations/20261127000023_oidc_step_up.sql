-- Step-up for single sign-on users (PLAN.md, "Credential vault", Access: "a fresh second factor"):
-- the identity provider signs the user in again (prompt=login, max_age=0) and the session is marked
-- stepped up for a few minutes, for one sensitive action. Expand only.
ALTER TABLE oidc_logins ADD COLUMN step_up_session uuid;
ALTER TABLE admin_sessions ADD COLUMN stepped_up_at timestamptz;
