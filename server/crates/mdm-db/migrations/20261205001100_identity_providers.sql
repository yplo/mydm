-- Identity providers (docs/design/identity-sso-and-sign-in-security.md, "Server, database and
-- API", build step 1). `oidc_providers` becomes `identity_providers`, one row per tenant as
-- before, with the provider kind and the claims the console sign-in reads:
--   kind            'oidc' (every existing row) or 'saml' (later step; refused by the API for now)
--   subject_mode    'sub' (issuer's `sub`, as before) or 'entra_oid' (Microsoft Entra ID: the
--                   person is `tid` + `oid`, the same in every app registration)
--   roles_claim     claim holding app roles, matched against the role mappings like groups
--   graph_tenant_id optional: only look up overage groups for tokens of this Entra tenant
--   graph_base_url  Microsoft Graph, asked for a person's groups when the token left them out
-- The table keeps its row, its row-level security policy and its grants (they follow the table).
-- A view under the old name keeps the previous release's code working after a roll back
-- (expand-then-contract; the view is dropped once that release is out of support).
ALTER TABLE oidc_providers RENAME TO identity_providers;
ALTER TABLE identity_providers RENAME CONSTRAINT oidc_providers_pkey TO identity_providers_pkey;
ALTER TABLE identity_providers
    RENAME CONSTRAINT oidc_providers_tenant_id_fkey TO identity_providers_tenant_id_fkey;
ALTER TABLE identity_providers
    ADD COLUMN kind text NOT NULL DEFAULT 'oidc'
        CONSTRAINT identity_providers_kind_check CHECK (kind IN ('oidc', 'saml')),
    ADD COLUMN subject_mode text NOT NULL DEFAULT 'sub'
        CONSTRAINT identity_providers_subject_mode_check CHECK (subject_mode IN ('sub', 'entra_oid')),
    ADD COLUMN roles_claim text NOT NULL DEFAULT 'roles',
    ADD COLUMN graph_tenant_id text,
    ADD COLUMN graph_base_url text NOT NULL DEFAULT 'https://graph.microsoft.com';

-- The previous release's view of the table: same columns, writable (a simple view), and
-- checked with the caller's rights so row-level security still applies.
CREATE VIEW oidc_providers WITH (security_invoker = true) AS
    SELECT tenant_id, issuer, client_id, client_secret_enc, redirect_uri, groups_claim,
           role_mappings, updated_by, updated_at
      FROM identity_providers;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON oidc_providers TO mdm_app;
    END IF;
END
$$;
