-- API tokens for scripts and integrations (PLAN.md, "Role-based access control for admins"):
-- a role, an optional device-group scope, an expiry, revocation. Stored only as a
-- scheme-prefixed hash (`s1$...`), like every bearer secret. Expand-only.
CREATE TABLE api_tokens (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    name             text NOT NULL,
    token_hash       text NOT NULL UNIQUE,
    role             text NOT NULL,
    device_group_ids uuid[],               -- NULL = every device group
    expires_at       timestamptz NOT NULL,
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_used_at     timestamptz,
    revoked_at       timestamptz
);

CREATE INDEX api_tokens_tenant_idx ON api_tokens (tenant_id, created_at DESC);
