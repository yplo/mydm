-- Row-level security on `backups` (docs/design/multi-tenancy.md, "Row-level security"). The
-- table comes from 20261205000310, numbered before 20261205000900_row_level_security; a
-- database that ran that migration before the backups one would otherwise miss the policy.
-- Idempotent and expand-only, the same policy as every other tenant table.
ALTER TABLE backups ENABLE ROW LEVEL SECURITY;
ALTER TABLE backups FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS mdm_tenant ON backups;
CREATE POLICY mdm_tenant ON backups
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);
