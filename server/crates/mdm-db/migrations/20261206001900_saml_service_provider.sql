-- SAML 2.0 service provider (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0",
-- build step 6). Expand-only: new columns with defaults, a wider check, a new table.
--
-- identity_providers: kind 'saml' reuses issuer (IdP entity ID), client_id (our entity ID),
-- redirect_uri (our ACS URL), groups_claim / roles_claim (attribute names) and role_mappings.
ALTER TABLE identity_providers
    ADD COLUMN saml_metadata_url text,
    ADD COLUMN saml_metadata_xml text,
    ADD COLUMN saml_sso_url text,
    -- [{"der": base64, "sha256", "subject", "not_after", "source": "metadata"|"manual"}]
    ADD COLUMN saml_idp_certs jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN saml_metadata_fetched_at timestamptz,
    ADD COLUMN saml_metadata_error text,
    -- Attribute with the person's ID; '' = the NameID.
    ADD COLUMN user_id_attribute text NOT NULL DEFAULT '',
    ADD COLUMN email_attribute text NOT NULL DEFAULT 'email',
    ADD COLUMN name_attribute text NOT NULL DEFAULT 'displayName';

-- Login state is shared by both protocols; the OIDC callback only takes OIDC rows.
ALTER TABLE oidc_logins
    ADD COLUMN protocol text NOT NULL DEFAULT 'oidc'
        CONSTRAINT oidc_logins_protocol_check CHECK (protocol IN ('oidc', 'saml'));

-- The SP signing key (RSA, PKCS #8 sealed under the KEK in wrapped_key) with its certificate.
ALTER TABLE secret_keys DROP CONSTRAINT secret_keys_purpose_check;
ALTER TABLE secret_keys ADD CONSTRAINT secret_keys_purpose_check
    CHECK (purpose IN ('kek', 'data', 'saml_sp'));
ALTER TABLE secret_keys
    ADD COLUMN certificate bytea,
    ADD COLUMN not_after timestamptz,
    ADD COLUMN activated_at timestamptz;

-- Replay cache: an assertion is accepted once, remembered until it could no longer be used.
CREATE TABLE saml_assertions_seen (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    issuer text NOT NULL,
    assertion_id text NOT NULL,
    expires_at timestamptz NOT NULL,
    seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, issuer, assertion_id)
);
CREATE INDEX saml_assertions_seen_expires ON saml_assertions_seen (expires_at);

ALTER TABLE saml_assertions_seen ENABLE ROW LEVEL SECURITY;
ALTER TABLE saml_assertions_seen FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON saml_assertions_seen
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON saml_assertions_seen TO mdm_app;
    END IF;
END
$$;
