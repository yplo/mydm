-- One-time setup at the first start (mdm_db::setup): which steps ran for a tenant (default
-- feeds, demo data) and what they did, so a step never runs twice and deleting what it made
-- does not bring it back. Expand only.
CREATE TABLE setup_steps (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    step text NOT NULL,
    outcome text NOT NULL,
    done_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, step)
);
