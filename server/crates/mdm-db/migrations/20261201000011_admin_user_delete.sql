-- Deleting console accounts (PLAN.md, User management in the console). Expand only: a deleted
-- account keeps its row (factors and audit entries point at it), is renamed so the username is
-- free again, and is left out of lists and sign-in.
ALTER TABLE admin_users ADD COLUMN deleted_at timestamptz;
