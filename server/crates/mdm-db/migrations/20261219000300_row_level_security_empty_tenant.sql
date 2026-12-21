-- Row-level security (docs/design/multi-tenancy.md): the policies compared `tenant_id` with
-- `current_setting('mdm.tenant_id')::uuid`. PostgreSQL may evaluate that cast even while the
-- setting is empty and the first half of the condition already holds, which fails with
-- `invalid input syntax for type uuid: ""` for every login that isn't a superuser. nullif() makes
-- the cast harmless; what a row needs to be visible or writable stays the same.
DO $$
DECLARE
    t record;
    rule constant text := 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
        || 'OR tenant_id = nullif(current_setting(''mdm.tenant_id'', true), '''')::uuid';
BEGIN
    FOR t IN
        SELECT tablename FROM pg_policies
        WHERE schemaname = current_schema() AND policyname = 'mdm_tenant'
    LOOP
        EXECUTE format('ALTER POLICY mdm_tenant ON %I USING (%s) WITH CHECK (%s)',
                       t.tablename, rule, rule);
    END LOOP;
END
$$;
