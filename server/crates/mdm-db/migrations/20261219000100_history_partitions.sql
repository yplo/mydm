-- The three history tables every device keeps adding to, split by month (docs/design/
-- scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: monthly partitions"):
-- device_reports and inventory_changes by received_at, compliance_results by checked_at. Old
-- months are dropped whole instead of row by row. No row is copied: today's table becomes the
-- partition of everything up to the end of this month.
--
-- Expand-only for the previous release: it reads and writes the split tables as before. Its nightly
-- cleanup picks rows by ctid alone, which on a split table would also delete rows of other months,
-- so the guards below refuse a delete unless the flag names the new way ('partitioned').

CREATE FUNCTION mdm_refuse_change_unless_partition_prune() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('mdm.history_prune', true) = 'partitioned' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$;

-- compliance_results was never guarded against updates and its rows go with their device
-- (ON DELETE CASCADE), so only the old cleanup's flag is refused there.
CREATE FUNCTION mdm_refuse_unpartitioned_prune() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF current_setting('mdm.history_prune', true) = 'on' THEN
        RAISE EXCEPTION '% is split by month: this release cannot prune it', TG_TABLE_NAME;
    END IF;
    RETURN OLD;
END;
$$;

-- Row-level security like every tenant table (20261205000900_row_level_security).
CREATE FUNCTION mdm_history_protect(rel regclass) RETURNS void
    LANGUAGE plpgsql
    SET search_path FROM CURRENT
    AS $$
BEGIN
    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', rel);
    EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', rel);
    EXECUTE format('DROP POLICY IF EXISTS mdm_tenant ON %s', rel);
    EXECUTE format(
        'CREATE POLICY mdm_tenant ON %s USING ('
        || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
        || 'OR tenant_id = nullif(current_setting(''mdm.tenant_id'', true), '''')::uuid'
        || ') WITH CHECK ('
        || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
        || 'OR tenant_id = nullif(current_setting(''mdm.tenant_id'', true), '''')::uuid'
        || ')', rel);
END;
$$;

-- The split tables, the column each is split by, and what always stays: the newest row per key.
CREATE FUNCTION mdm_history_tables() RETURNS TABLE (tbl text, col text, keep_key text)
    LANGUAGE sql IMMUTABLE
    AS $$
    VALUES ('device_reports', 'received_at', 'device_id'),
           ('inventory_changes', 'received_at', NULL),
           ('compliance_results', 'checked_at', 'device_id, setting_id, rule_id')
$$;

DO $$
DECLARE
    t record;
    i record;
    old_name text;
    bound timestamptz := date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
BEGIN
    bound := ((bound AT TIME ZONE 'UTC') + interval '1 month') AT TIME ZONE 'UTC';
    FOR t IN SELECT * FROM mdm_history_tables() LOOP
        old_name := t.tbl || '_before_split';
        EXECUTE format('LOCK TABLE %I IN ACCESS EXCLUSIVE MODE', t.tbl);
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', t.tbl || '_append_only', t.tbl);
        EXECUTE format('ALTER TABLE %I RENAME TO %I', t.tbl, old_name);
        EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', old_name, t.tbl || '_pkey');
        EXECUTE format('CREATE TABLE %I (LIKE %I INCLUDING DEFAULTS INCLUDING CONSTRAINTS)'
                       ' PARTITION BY RANGE (%I)', t.tbl, old_name, t.col);
        EXECUTE format('ALTER SEQUENCE %I OWNED BY %I.id', t.tbl || '_id_seq', t.tbl);
        EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I PRIMARY KEY (id, %I)',
                       t.tbl, t.tbl || '_pkey', t.col);
        -- The same foreign keys and indexes; attaching the old table takes over its own.
        FOR i IN SELECT conname, pg_get_constraintdef(oid) AS def FROM pg_constraint
                  WHERE conrelid = old_name::regclass AND contype = 'f' LOOP
            EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I %s', t.tbl, i.conname, i.def);
        END LOOP;
        FOR i IN SELECT c.relname, pg_get_indexdef(x.indexrelid) AS def
                   FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid
                  WHERE x.indrelid = old_name::regclass LOOP
            EXECUTE format('ALTER INDEX %I RENAME TO %I', i.relname, i.relname || '_before_split');
            EXECUTE replace(i.def, old_name || ' USING', t.tbl || ' USING');
        END LOOP;
        PERFORM mdm_history_protect(t.tbl::regclass);

        EXECUTE format('CREATE TABLE %I PARTITION OF %I DEFAULT', t.tbl || '_default', t.tbl);
        PERFORM mdm_history_protect((t.tbl || '_default')::regclass);
        -- Rows dated after this month (a device's wrong clock) go to the default partition.
        EXECUTE format('INSERT INTO %I SELECT * FROM %I WHERE %I >= $1',
                       t.tbl || '_default', old_name, t.col) USING bound;
        EXECUTE format('DELETE FROM %I WHERE %I >= $1', old_name, t.col) USING bound;
        EXECUTE format('ALTER TABLE %I ATTACH PARTITION %I FOR VALUES FROM (MINVALUE) TO (%L)',
                       t.tbl, old_name, bound);

        IF t.tbl = 'compliance_results' THEN
            EXECUTE format('CREATE TRIGGER %I BEFORE DELETE ON %I FOR EACH ROW'
                           ' EXECUTE FUNCTION mdm_refuse_unpartitioned_prune()',
                           t.tbl || '_prune_guard', t.tbl);
        ELSE
            EXECUTE format('CREATE TRIGGER %I BEFORE DELETE OR UPDATE ON %I FOR EACH ROW'
                           ' EXECUTE FUNCTION mdm_refuse_change_unless_partition_prune()',
                           t.tbl || '_append_only', t.tbl);
        END IF;
    END LOOP;
END
$$;

-- Makes the months from now to three ahead that are missing; returns how many it made. Runs as the
-- tables' owner, takes nothing from its caller, and gives up rather than hold up reports.
CREATE FUNCTION mdm_history_partitions() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path FROM CURRENT
    SET lock_timeout = '5s'
    SET mdm.tenant_id = ''
    SET mdm.history_prune = 'partitioned'
    AS $$
DECLARE
    t record;
    n integer;
    lo timestamptz;
    hi timestamptz;
    part text;
    made integer := 0;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('mdm_history_partitions'));
    FOR t IN SELECT * FROM mdm_history_tables() LOOP
        FOR n IN 0..3 LOOP
            lo := (date_trunc('month', now() AT TIME ZONE 'UTC') + make_interval(months => n)) AT TIME ZONE 'UTC';
            hi := ((lo AT TIME ZONE 'UTC') + interval '1 month') AT TIME ZONE 'UTC';
            part := t.tbl || '_y' || to_char(lo AT TIME ZONE 'UTC', 'YYYY"m"MM');
            CONTINUE WHEN to_regclass(part) IS NOT NULL;
            BEGIN
                EXECUTE format('CREATE TABLE %I (LIKE %I INCLUDING DEFAULTS INCLUDING CONSTRAINTS)', part, t.tbl);
                PERFORM mdm_history_protect(part::regclass);
                -- Rows of this month that waited in the default partition.
                EXECUTE format('WITH m AS (DELETE FROM %I WHERE %I >= $1 AND %I < $2 RETURNING *)'
                               ' INSERT INTO %I SELECT * FROM m',
                               t.tbl || '_default', t.col, t.col, part) USING lo, hi;
                EXECUTE format('ALTER TABLE %I ATTACH PARTITION %I FOR VALUES FROM (%L) TO (%L)',
                               t.tbl, part, lo, hi);
                made := made + 1;
            EXCEPTION WHEN invalid_object_definition THEN
                NULL; -- the table from before the split covers this month
            END;
        END LOOP;
    END LOOP;
    RETURN made;
END;
$$;

-- Drops the months of `p_table` that ended before `p_cutoff`, which the caller takes from the
-- longest limit of any tenant. The newest row per key that always stays (the cleanup's own rule)
-- moves to the default partition first. Returns the rows deleted per tenant.
CREATE FUNCTION mdm_history_drop_months(p_table text, p_cutoff timestamptz)
    RETURNS TABLE (tenant uuid, deleted bigint)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path FROM CURRENT
    SET lock_timeout = '5s'
    SET mdm.tenant_id = ''
    SET mdm.history_prune = 'partitioned'
    AS $$
DECLARE
    t record;
    p record;
    newer text;
BEGIN
    SELECT * INTO t FROM mdm_history_tables() h WHERE h.tbl = p_table;
    IF NOT FOUND THEN
        RAISE EXCEPTION '% is not split by month', p_table;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('mdm_history_partitions'));
    FOR p IN
        SELECT c.relname::text AS name
          FROM pg_inherits h JOIN pg_class c ON c.oid = h.inhrelid
         WHERE h.inhparent = t.tbl::regclass
           AND substring(pg_get_expr(c.relpartbound, c.oid) FROM 'TO \(''([^'']+)''\)')::timestamptz
               <= least(p_cutoff, now())
         ORDER BY 1
    LOOP
        EXECUTE format('LOCK TABLE %I IN SHARE ROW EXCLUSIVE MODE', p.name);
        CREATE TEMP TABLE mdm_history_keep (id bigint PRIMARY KEY) ON COMMIT DROP;
        IF t.keep_key IS NOT NULL THEN
            -- Newest of this month per key, and nothing newer in any other partition.
            SELECT string_agg(format('n.%1$I = k.%1$I', trim(x)), ' AND ') INTO newer
              FROM unnest(string_to_array(t.keep_key, ',')) x;
            EXECUTE format('INSERT INTO mdm_history_keep SELECT k.id FROM'
                           ' (SELECT DISTINCT ON (%s) %s, id FROM %I ORDER BY %s, id DESC) k'
                           ' WHERE NOT EXISTS (SELECT 1 FROM %I n WHERE %s AND n.id > k.id)',
                           t.keep_key, t.keep_key, p.name, t.keep_key, t.tbl, newer);
        END IF;
        RETURN QUERY EXECUTE format('SELECT r.tenant_id, count(*) FROM %I r WHERE NOT EXISTS'
                                    ' (SELECT 1 FROM mdm_history_keep k WHERE k.id = r.id)'
                                    ' GROUP BY r.tenant_id', p.name);
        EXECUTE format('ALTER TABLE %I DETACH PARTITION %I', t.tbl, p.name);
        EXECUTE format('INSERT INTO %I SELECT r.* FROM %I r JOIN mdm_history_keep k ON k.id = r.id',
                       t.tbl, p.name);
        EXECUTE format('DROP TABLE %I', p.name);
        DROP TABLE mdm_history_keep;
    END LOOP;
END;
$$;

-- Only the services' own logins drop months, never a request (role mdm_app).
REVOKE ALL ON FUNCTION mdm_history_protect(regclass) FROM PUBLIC;
REVOKE ALL ON FUNCTION mdm_history_partitions() FROM PUBLIC;
REVOKE ALL ON FUNCTION mdm_history_drop_months(text, timestamptz) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        REVOKE ALL ON FUNCTION mdm_history_protect(regclass) FROM mdm_app;
        REVOKE ALL ON FUNCTION mdm_history_partitions() FROM mdm_app;
        REVOKE ALL ON FUNCTION mdm_history_drop_months(text, timestamptz) FROM mdm_app;
    END IF;
END
$$;

SELECT mdm_history_partitions();
