-- Compliance actions (docs/design/compliance-configuration.md, "Actions when a device isn't
-- compliant"): per device group, steps carried out after a device has been non-compliant for a
-- while (notify, quarantine, lock), and the current non-compliance and quarantine of each device.

CREATE TABLE compliance_action_plans (
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    device_group_id  uuid NOT NULL,
    enabled          boolean NOT NULL DEFAULT true,
    -- [{"after_hours": 0, "action": "notify"|"quarantine"|"lock", "message"?, "vlan"?}, …]
    steps            jsonb NOT NULL,
    updated_by       text NOT NULL,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, device_group_id)
);

-- One row per device that is non-compliant or quarantined now; deleted when it is compliant
-- again (plan quarantine) or released by hand.
CREATE TABLE device_noncompliance (
    device_id          uuid PRIMARY KEY REFERENCES devices (id),
    tenant_id          uuid NOT NULL REFERENCES tenants (id),
    -- When it was first seen non-compliant (NULL for a manual quarantine of a compliant device).
    since              timestamptz,
    -- Indexes into the plan's steps that were carried out.
    steps_done         jsonb NOT NULL DEFAULT '[]',
    quarantined_at     timestamptz,
    quarantine_vlan    text,
    -- 'plan' (released automatically once compliant) or 'manual' (released only by hand).
    quarantine_source  text CHECK (quarantine_source IN ('plan', 'manual')),
    quarantine_reason  text,
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX device_noncompliance_tenant ON device_noncompliance (tenant_id);
