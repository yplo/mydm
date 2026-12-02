-- OIDC sign-in for admins (PLAN.md, "OIDC user enrollment and group-based policies",
-- "Role-based access control for admins"). Expand-only.

-- One identity provider per tenant for now; the client secret is sealed under the KEK.
CREATE TABLE oidc_providers (
    tenant_id          uuid PRIMARY KEY REFERENCES tenants (id),
    issuer             text NOT NULL,
    client_id          text NOT NULL,
    client_secret_enc  text,
    redirect_uri       text NOT NULL,
    groups_claim       text NOT NULL DEFAULT 'groups',
    -- [{"group": "mdm-helpdesk", "role": "helpdesk", "device_group_ids": [..]}], first match wins
    role_mappings      jsonb NOT NULL DEFAULT '[]'::jsonb,
    updated_by         text NOT NULL,
    updated_at         timestamptz NOT NULL DEFAULT now()
);

-- Login attempts in flight (state, nonce, PKCE verifier), single use, short-lived.
CREATE TABLE oidc_logins (
    state          text PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    nonce          text NOT NULL,
    pkce_verifier  text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- Console sessions: bearer secret stored only as a scheme-prefixed hash.
CREATE TABLE admin_sessions (
    id                uuid PRIMARY KEY,
    tenant_id         uuid NOT NULL REFERENCES tenants (id),
    token_hash        text NOT NULL UNIQUE,
    subject           text NOT NULL,
    display           text NOT NULL,
    role              text NOT NULL,
    device_group_ids  uuid[],
    created_at        timestamptz NOT NULL DEFAULT now(),
    expires_at        timestamptz NOT NULL,
    revoked_at        timestamptz
);
