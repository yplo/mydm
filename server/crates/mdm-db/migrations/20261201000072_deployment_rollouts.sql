-- Trial, A/B and gradual deployment of approved app versions and Windows updates (PLAN.md,
-- "Agent and server updates from the console": the same phases as agent releases). One row per
-- item: kind 'app' (item_id = <source id>:<version>) or 'os_update' (item_id = update GUID).
-- Expand only.
CREATE TABLE deployment_rollouts (
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    kind          text NOT NULL,
    item_id       text NOT NULL,
    label         text,
    phase         text NOT NULL,
    phase_started_at timestamptz NOT NULL,
    promoted_at   timestamptz,
    promoted_by   text,
    stats         jsonb NOT NULL DEFAULT '{}',
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, kind, item_id)
);
