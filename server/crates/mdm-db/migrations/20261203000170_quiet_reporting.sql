-- Quiet reporting (PLAN.md, "Quiet reporting: special handling for noisy apps"): observations and
-- events of a quiet group carry the group (`{rule, group, files, runs, why}`), observations of a
-- group are one row per group and day (identity key `quiet:<group>`), and what devices counted
-- without reporting arrives as a daily summary per rule. Expand only.
ALTER TABLE app_control_observations ADD COLUMN quiet jsonb;
ALTER TABLE app_control_events ADD COLUMN quiet jsonb;

CREATE TABLE app_control_quiet_summary (
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    device_id  uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    day        date NOT NULL,
    rule       text NOT NULL,
    groups     bigint NOT NULL DEFAULT 0,
    files      bigint NOT NULL DEFAULT 0,
    runs       bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, day, rule)
);
CREATE INDEX app_control_quiet_summary_day_idx ON app_control_quiet_summary (tenant_id, day);
