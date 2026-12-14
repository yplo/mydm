-- device_reports and inventory_changes stay append-only, except for the nightly
-- history prune (mdm_db::cleanup::prune_history), which sets the transaction-local
-- flag mdm.history_prune before each batch. Updates are always refused, and
-- audit_log keeps its strict trigger. Expand-only: the previous release never
-- deletes from these tables, so it is unaffected.
CREATE FUNCTION mdm_refuse_change_unless_pruning() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('mdm.history_prune', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$;

DROP TRIGGER device_reports_append_only ON device_reports;
CREATE TRIGGER device_reports_append_only BEFORE DELETE OR UPDATE ON device_reports
    FOR EACH ROW EXECUTE FUNCTION mdm_refuse_change_unless_pruning();

DROP TRIGGER inventory_changes_append_only ON inventory_changes;
CREATE TRIGGER inventory_changes_append_only BEFORE DELETE OR UPDATE ON inventory_changes
    FOR EACH ROW EXECUTE FUNCTION mdm_refuse_change_unless_pruning();
