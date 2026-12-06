-- Compliance by framework (PLAN.md, "Compliance configuration", Microsoft security baselines):
-- which framework controls each rule of a published compliance profile serves, read from the
-- rules' `references` when the policy version is published (insert-only, like the version).
CREATE TABLE compliance_rule_refs (
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    policy_id        uuid NOT NULL,
    policy_version   bigint NOT NULL,
    profile_id       text NOT NULL,
    profile_version  bigint NOT NULL,
    -- The profile's benchmark title and version (e.g. "Microsoft security baseline Windows 11 25H2"),
    -- else its name.
    release          text NOT NULL,
    rule_id          text NOT NULL,
    framework        text NOT NULL,
    ref_id           text NOT NULL,
    title            text NOT NULL,
    -- The check's expectation as JSON text, shown beside the value a device found.
    expected         text,
    PRIMARY KEY (tenant_id, policy_id, policy_version, profile_id, rule_id, framework, ref_id)
);

CREATE INDEX compliance_rule_refs_rule_idx
    ON compliance_rule_refs (tenant_id, profile_id, profile_version, rule_id);
CREATE INDEX compliance_rule_refs_framework_idx ON compliance_rule_refs (tenant_id, framework);

-- Policy versions already read into compliance_rule_refs (also those without any reference), so
-- the one-time backfill of versions published before this table knows what is left.
CREATE TABLE compliance_ref_indexed (
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    policy_id       uuid NOT NULL,
    policy_version  bigint NOT NULL,
    PRIMARY KEY (tenant_id, policy_id, policy_version)
);
