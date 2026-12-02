-- Compliance profile results (PLAN.md, Compliance configuration; docs/contracts/v1.md §20).
-- device_compliance: the latest result per device and compliance setting (upsert).
-- compliance_results: per-rule history, insert-only, written only when a device's result
-- changed (results_sha256), so daily unchanged runs only move checked_at. Expand only.
CREATE TABLE device_compliance (
    device_id        uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    tenant_id        uuid NOT NULL,
    setting_id       text NOT NULL,
    profile_id       text NOT NULL,
    profile_version  bigint NOT NULL,
    state            text NOT NULL,
    score            smallint,
    counts           jsonb NOT NULL,
    results_sha256   text NOT NULL,
    checked_at       timestamptz NOT NULL,
    received_at      timestamptz NOT NULL,
    PRIMARY KEY (device_id, setting_id)
);

CREATE INDEX device_compliance_profile_idx ON device_compliance (tenant_id, profile_id);

CREATE TABLE compliance_results (
    id               bigserial PRIMARY KEY,
    tenant_id        uuid NOT NULL,
    device_id        uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    setting_id       text NOT NULL,
    profile_id       text NOT NULL,
    profile_version  bigint NOT NULL,
    rule_id          text NOT NULL,
    outcome          text NOT NULL,
    actual           text,
    detail           text,
    checked_at       timestamptz NOT NULL
);

CREATE INDEX compliance_results_device_idx ON compliance_results (device_id, setting_id, checked_at DESC);
CREATE INDEX compliance_results_rule_idx ON compliance_results (tenant_id, profile_id, rule_id, checked_at DESC);
