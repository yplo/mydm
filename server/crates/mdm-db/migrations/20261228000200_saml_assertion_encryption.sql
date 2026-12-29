-- Encrypted SAML assertions (docs/design/identity-sso-and-sign-in-security.md, "Encrypted
-- assertions"): `accept` opens them when they come, `offer` also lists our encryption certificate in
-- the metadata, `require` also refuses assertions that aren't encrypted.
ALTER TABLE identity_providers ADD COLUMN saml_assertion_encryption text NOT NULL DEFAULT 'accept'
    CHECK (saml_assertion_encryption IN ('accept', 'offer', 'require'));
