-- Row-level security on the settings sync tables (docs/design/multi-tenancy.md, "Row-level
-- security"), as in 20261205000900_row_level_security. The tables come from
-- 20261206000400_user_sync and 20261206000410_user_sync_apps, written before row-level security
-- reached main. Expand-only; the same policy as every other tenant table.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['user_sync_links', 'user_sync_vaults', 'user_sync_items',
                             'user_sync_daily', 'user_sync_group_limits', 'user_sync_link_codes',
                             'user_sync_apps']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS mdm_tenant ON %I', t);
        EXECUTE format(
            'CREATE POLICY mdm_tenant ON %I USING ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = current_setting(''mdm.tenant_id'', true)::uuid'
            || ') WITH CHECK ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = current_setting(''mdm.tenant_id'', true)::uuid'
            || ')',
            t);
    END LOOP;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON user_sync_links, user_sync_vaults,
            user_sync_items, user_sync_daily, user_sync_group_limits, user_sync_link_codes,
            user_sync_apps TO mdm_app;
    END IF;
END
$$;
