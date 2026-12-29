-- The OpenID Connect provider's token endpoint with a client certificate instead of the client
-- secret (`private_key_jwt`, RFC 7523; docs/design/identity-sso-and-sign-in-security.md,
-- "Client certificate at the identity provider"). Existing providers keep their secret.
ALTER TABLE identity_providers
    ADD COLUMN client_auth text NOT NULL DEFAULT 'client_secret'
        CHECK (client_auth IN ('client_secret', 'private_key_jwt'));

-- The keys live in `secret_keys` with their certificate, purpose `oidc_client`.
ALTER TABLE secret_keys DROP CONSTRAINT secret_keys_purpose_check;
ALTER TABLE secret_keys ADD CONSTRAINT secret_keys_purpose_check
    CHECK (purpose IN ('kek', 'data', 'saml_sp', 'sso_oidc', 'oidc_client'));

-- One key signs at a time, one waits.
CREATE UNIQUE INDEX secret_keys_oidc_client_one ON secret_keys (tenant_id, status)
    WHERE purpose = 'oidc_client' AND status IN ('active', 'next');
