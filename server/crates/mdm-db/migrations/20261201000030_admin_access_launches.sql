-- Windows Ask IT tile (desktop.temporary_admin@1 uac_tile, docs/contracts/v1.md §18): programs
-- the agent started from the administrator prompt during a grant, as the device reports them.
-- Additive: older agents never send any, so the list stays empty.
ALTER TABLE admin_access_requests ADD COLUMN launches jsonb NOT NULL DEFAULT '[]'::jsonb;
