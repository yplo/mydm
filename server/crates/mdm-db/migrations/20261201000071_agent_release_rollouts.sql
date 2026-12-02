-- Trial, A/B and gradual deployment of agent releases (PLAN.md, "Agent and server updates from
-- the console"). One row per release under automatic rollout, kept by mdm-api's rollout engine.
-- Expand only.
CREATE TABLE agent_release_rollouts (
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    version       text NOT NULL,
    -- waiting | trial | ab_test | awaiting_promotion | gradual | complete | halted
    phase         text NOT NULL,
    phase_started_at timestamptz NOT NULL,
    promoted_at   timestamptz,
    promoted_by   text,
    -- Last health numbers: updated, failed, trial_updated, and the A/B comparison.
    stats         jsonb NOT NULL DEFAULT '{}',
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, version)
);
