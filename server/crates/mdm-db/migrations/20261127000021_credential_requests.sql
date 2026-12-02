-- Four-eyes approval for viewing vault passwords (PLAN.md, "Credential vault", Access: "a second
-- admin's approval"). Expand only. Used when MDM_VAULT_APPROVAL=required.
CREATE TABLE credential_requests (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    device_id     uuid NOT NULL REFERENCES devices (id),
    account       text NOT NULL,
    counter       bigint,                 -- NULL: whatever is current when viewed
    reason        text NOT NULL,
    requested_by  text NOT NULL,
    requested_at  timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,   -- pending requests lapse; approved ones must be used before it
    -- pending | approved | denied | used
    status        text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'denied', 'used')),
    decided_by    text,
    decided_at    timestamptz,
    used_at       timestamptz
);

CREATE INDEX credential_requests_open ON credential_requests (tenant_id, status, requested_at);
