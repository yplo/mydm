-- Temporary admin rights (PLAN.md, "Temporary admin rights"; docs/contracts/v1.md §18).
-- Expand only. One row per request: its current state. Every change is also in the audit log.
CREATE TABLE admin_access_requests (
    id              uuid PRIMARY KEY,          -- made by the agent (user request) or the server (admin grant)
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    device_id       uuid NOT NULL REFERENCES devices (id),
    account_id      text,                      -- SID or uid:<n>; NULL until the device names it (admin grant by name)
    account_name    text NOT NULL,
    minutes         integer NOT NULL CHECK (minutes BETWEEN 1 AND 1440),   -- asked for
    reason          text,
    requested_at    timestamptz NOT NULL,      -- device clock for user requests
    received_at     timestamptz NOT NULL DEFAULT now(),
    request_expires_at timestamptz,            -- a pending request lapses then (NULL: received_at + 24 h)
    -- pending | approved | denied | granted | removed | failed | cancelled | expired
    status          text NOT NULL CHECK (status IN
                      ('pending', 'approved', 'denied', 'granted', 'removed', 'failed', 'cancelled', 'expired')),
    approval        text CHECK (approval IN ('auto', 'admin')),
    requested_by    text NOT NULL,             -- device:<id> or the admin who granted from the console
    decided_by      text,
    decided_at      timestamptz,
    decision_note   text,
    approved_minutes integer CHECK (approved_minutes BETWEEN 1 AND 1440),
    command_id      uuid,                      -- the grant_admin command
    revoke_command_id uuid,
    granted_at      timestamptz,
    expires_at      timestamptz,
    removed_at      timestamptz,
    removed_reason  text,
    detail          text,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX admin_access_requests_open ON admin_access_requests (tenant_id, status, requested_at);
CREATE INDEX admin_access_requests_device ON admin_access_requests (device_id, requested_at);
