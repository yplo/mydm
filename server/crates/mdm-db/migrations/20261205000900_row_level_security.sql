-- Row-level security on every tenant-owned table (docs/design/multi-tenancy.md, "Row-level
-- security"; owner, 5 Dec 2026). A row is visible and writable only while the connection's
-- `mdm.tenant_id` setting is empty (migrations, background engines, sign-in) or names the
-- row's tenant (requests, set by mdm_db::tenant_scope). FORCE applies the policy to the table
-- owner too. Expand-only: nothing is dropped.
DO $$
DECLARE
    t record;
BEGIN
    FOR t IN
        SELECT c.table_name
        FROM information_schema.columns c
        JOIN information_schema.tables tb
          ON tb.table_schema = c.table_schema AND tb.table_name = c.table_name
        WHERE c.table_schema = current_schema()
          AND c.column_name = 'tenant_id'
          AND tb.table_type = 'BASE TABLE'
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t.table_name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t.table_name);
        EXECUTE format('DROP POLICY IF EXISTS mdm_tenant ON %I', t.table_name);
        EXECUTE format(
            'CREATE POLICY mdm_tenant ON %I USING ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = current_setting(''mdm.tenant_id'', true)::uuid'
            || ') WITH CHECK ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = current_setting(''mdm.tenant_id'', true)::uuid'
            || ')',
            t.table_name);
    END LOOP;
END
$$;

-- Superusers and roles with BYPASSRLS skip every policy, and the services often log in as the
-- database's first (super)user. Requests therefore switch to `mdm_app` (SET ROLE in
-- mdm_db::tenant_scope): no login, no BYPASSRLS, the rights the services' queries need on this
-- database's tables. Where the migrating user may not create roles (a managed database), this
-- is skipped and the services fall back to the forced policy on the table owner, saying so.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        BEGIN
            CREATE ROLE mdm_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE NOTICE 'row-level security: cannot create role mdm_app (%), requests use the table owner', SQLERRM;
            RETURN;
        END;
    END IF;
    EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO mdm_app', current_database());
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO mdm_app', current_schema());
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %I TO mdm_app', current_schema());
    EXECUTE format('GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA %I TO mdm_app', current_schema());
    EXECUTE format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO mdm_app', current_schema());
    -- Tables, sequences and functions later migrations add.
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO mdm_app', current_schema());
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO mdm_app', current_schema());
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT EXECUTE ON FUNCTIONS TO mdm_app', current_schema());
END
$$;
