-- Signed desktop agent releases (agent_release@1, offline release key): what devices self-update to.
CREATE TABLE signed_agent_releases (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    version text NOT NULL,
    kid text NOT NULL,
    envelope jsonb NOT NULL,
    payload_sha256 text NOT NULL,
    expires_at timestamptz NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, version)
);
CREATE INDEX signed_agent_releases_tenant_idx ON signed_agent_releases (tenant_id, created_at DESC);
