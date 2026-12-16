-- Signed group lists (`group_membership@1`, docs/contracts/v1.md §7): every full sync tells the
-- device, signed with the command key, which groups it is in now, and the agent drops the
-- manifests of any other group. The counter in each list only moves forward per tenant, so an
-- agent can refuse an older list replayed at it. Each list takes the larger of the last counter
-- plus one and the server's clock in microseconds, so a database restored from a backup still
-- moves on past the lists devices have seen. Expand-only.
CREATE TABLE group_membership_counters (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (id),
    counter bigint NOT NULL
);

ALTER TABLE group_membership_counters ENABLE ROW LEVEL SECURITY;
ALTER TABLE group_membership_counters FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON group_membership_counters
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE ON group_membership_counters TO mdm_app;
    END IF;
END
$$;
