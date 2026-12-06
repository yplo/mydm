-- Hardware OTP tokens for second factors at the OS sign-in (docs/design/identity-sso-and-sign-in-security.md,
-- "Registering and removing factors": "Add a hardware HOTP or TOTP token"; contract §35.8). Expand-only.
--
-- An admin imports token seeds (vendor CSV or PSKC) and assigns a token to a device user by serial
-- number; the person confirms it in the tray with one code, which makes a sign-in factor from it.
-- Whether a token is in use is read from its factor, never stored twice.
CREATE TABLE signin_tokens (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants(id),
    serial        text NOT NULL,
    kind          text NOT NULL CHECK (kind IN ('totp', 'hotp')),
    model         text NOT NULL DEFAULT '',
    -- The seed as base32, sealed under the KEK (`kid$...`, aad `signin_token:<id>`); erased when
    -- the token is retired.
    secret_sealed text,
    -- HOTP: the counter the token was shipped at (or the highest a factor of it reached).
    counter       bigint NOT NULL DEFAULT 0,
    end_user_id   uuid REFERENCES end_users(id),
    assigned_at   timestamptz,
    assigned_by   text,
    imported_at   timestamptz NOT NULL DEFAULT now(),
    imported_by   text NOT NULL,
    retired_at    timestamptz,
    retired_by    text,
    retired_reason text
);
CREATE UNIQUE INDEX signin_tokens_serial_idx ON signin_tokens (tenant_id, lower(serial))
    WHERE retired_at IS NULL;
CREATE INDEX signin_tokens_user_idx ON signin_tokens (end_user_id) WHERE end_user_id IS NOT NULL;

-- The token a factor was made from.
ALTER TABLE signin_factors ADD COLUMN token_id uuid REFERENCES signin_tokens(id);
CREATE INDEX signin_factors_token_idx ON signin_factors (token_id) WHERE token_id IS NOT NULL;

ALTER TABLE signin_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE signin_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON signin_tokens
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON signin_tokens TO mdm_app;
    END IF;
END
$$;
