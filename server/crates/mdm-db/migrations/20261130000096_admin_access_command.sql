-- Temporary admin rights: the command a Linux user queued with a request (docs/contracts/v1.md
-- §18, queued commands). Expand only. argv and program hash as first reported (the approval is
-- bound to them); state, exit code and output tail as the device reports them later.
ALTER TABLE admin_access_requests ADD COLUMN command jsonb;
