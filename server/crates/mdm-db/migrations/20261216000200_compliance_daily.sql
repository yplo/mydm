-- Daily compliance summary for the trend over time (docs/design/compliance-configuration.md,
-- "Fleet dashboard"): one row per tenant, day, device group, platform and profile, written once a
-- day by mdm-api (mdm_db::compliance_trend::record) and never changed. profile_id '' is the
-- devices' last policy report; any other value a compliance profile. `devices` counts the devices
-- that reported, `not_reporting` those that didn't, which the rate leaves out (AGENTS.md rule 5).
-- Pruned only by the nightly history prune (history.compliance_trend_days), which sets
-- mdm.history_prune. Expand-only: the previous release never reads it.
CREATE TABLE compliance_daily (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    day date NOT NULL,
    device_group_id uuid,
    platform text NOT NULL,
    profile_id text NOT NULL,
    devices integer NOT NULL,
    compliant integer NOT NULL,
    non_compliant integer NOT NULL,
    not_reporting integer NOT NULL,
    recorded_at timestamp with time zone NOT NULL DEFAULT now(),
    CONSTRAINT compliance_daily_counts CHECK (devices >= 0 AND compliant >= 0 AND non_compliant >= 0
        AND not_reporting >= 0 AND compliant + non_compliant <= devices),
    -- Writing the same day twice adds nothing (ON CONFLICT DO NOTHING); devices without a group
    -- are one row, not one per run.
    CONSTRAINT compliance_daily_one_per_day UNIQUE NULLS NOT DISTINCT
        (tenant_id, day, device_group_id, platform, profile_id)
);
-- The unique key also serves reads by tenant and day; this one serves the trend of one group.
CREATE INDEX compliance_daily_group_idx ON compliance_daily (tenant_id, device_group_id, day);

CREATE TRIGGER compliance_daily_append_only BEFORE DELETE OR UPDATE ON compliance_daily
    FOR EACH ROW EXECUTE FUNCTION mdm_refuse_change_unless_pruning();

ALTER TABLE compliance_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_daily FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON compliance_daily
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);
