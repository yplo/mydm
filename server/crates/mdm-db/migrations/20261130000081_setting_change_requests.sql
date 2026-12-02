-- Two-admin approval of security settings (PLAN.md, Global server settings page): with
-- `settings.two_admin` on, a change to an Owner-only setting waits here until a different Owner
-- approves it. Additive only.
CREATE TABLE setting_change_requests (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    -- key -> {"value": v} | {"reset": true} | {"sealed": "<kek kid>$..."} (secrets stay sealed)
    changes       jsonb NOT NULL,
    -- key -> version the requester saw; a newer version at approval makes the request stale
    versions      jsonb NOT NULL,
    -- what the approver is shown: [{key, title, old, new, secret, reset}], never secret values
    summary       jsonb NOT NULL,
    reason        text,
    requested_by  text NOT NULL,
    requested_at  timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    status        text NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending', 'applied', 'denied', 'stale', 'withdrawn')),
    decided_by    text,
    decided_at    timestamptz
);
CREATE INDEX setting_change_requests_open ON setting_change_requests (tenant_id, requested_at DESC);
