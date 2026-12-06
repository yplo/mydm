-- Temporary admin rights: optional two-admin approval (setting admin_access.two_admin). The first
-- admin's approval is kept here while the request stays pending; a different admin's approval
-- issues the grant. Expand only: older code ignores the columns.
ALTER TABLE admin_access_requests
    ADD COLUMN first_approved_by text,
    ADD COLUMN first_approved_at timestamptz,
    ADD COLUMN first_note text,
    ADD COLUMN first_minutes integer CHECK (first_minutes BETWEEN 1 AND 1440);
