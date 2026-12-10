-- MyDM as an OpenID Connect provider for web apps (docs/design/identity-sso-and-sign-in-security.md,
-- "MyDM as an identity provider (SSO for web apps)", build step 10). Expand-only: new tables, new
-- columns with defaults, and two more purposes for secret_keys (the token signing keys). Every new
-- table is tenant-owned with the forced mdm_tenant policy.

-- Token signing keys live in secret_keys (purpose 'sso_oidc', algorithm 'ES256' or 'RS256'), the
-- private key sealed under the KEK in wrapped_key. 'saml_sp' is listed too, for the SAML service
-- provider's keys of a later release.
ALTER TABLE secret_keys DROP CONSTRAINT secret_keys_purpose_check;
ALTER TABLE secret_keys ADD CONSTRAINT secret_keys_purpose_check
    CHECK (purpose IN ('kek', 'data', 'saml_sp', 'sso_oidc'));
-- The public half as a JWK (published in /sso/jwks), and when the key may start signing (publish
-- before use: apps see it in the JWKS first) and when it did.
ALTER TABLE secret_keys ADD COLUMN IF NOT EXISTS public_jwk jsonb;
ALTER TABLE secret_keys ADD COLUMN IF NOT EXISTS sign_from timestamptz;
ALTER TABLE secret_keys ADD COLUMN IF NOT EXISTS signing_since timestamptz;

-- A stable, random subject per device user for apps (never the username).
ALTER TABLE end_users ADD COLUMN IF NOT EXISTS sso_subject uuid NOT NULL DEFAULT gen_random_uuid();
CREATE UNIQUE INDEX IF NOT EXISTS end_users_sso_subject ON end_users (tenant_id, sso_subject);

-- An upstream sign-in started from the SSO sign-in page continues that sign-in.
ALTER TABLE oidc_logins ADD COLUMN IF NOT EXISTS sso_flow_id uuid;

-- Registered apps.
CREATE TABLE sso_apps (
    id                        uuid PRIMARY KEY,
    tenant_id                 uuid NOT NULL REFERENCES tenants(id),
    name                      text NOT NULL,
    description               text NOT NULL DEFAULT '',
    launch_url                text,
    template                  text,
    protocol                  text NOT NULL DEFAULT 'oidc' CHECK (protocol IN ('oidc', 'saml')),
    client_id                 text NOT NULL,
    client_type               text NOT NULL CHECK (client_type IN ('confidential', 'public')),
    -- client_secret_basic, client_secret_post, private_key_jwt, none (public clients)
    auth_method               text NOT NULL,
    jwks_url                  text,
    jwks                      jsonb,
    redirect_uris             text[] NOT NULL DEFAULT '{}',
    post_logout_uris          text[] NOT NULL DEFAULT '{}',
    backchannel_logout_uri    text,
    scopes                    text[] NOT NULL DEFAULT '{openid,profile,email,groups}',
    -- extra claims: {"department": "department", "roles": {"<group id>": "Admin"}, "groups_as": "names"}
    claims                    jsonb NOT NULL DEFAULT '{}',
    -- who may use it: people with a device in one of these device groups, or everyone
    allowed_groups            uuid[] NOT NULL DEFAULT '{}',
    allow_everyone            boolean NOT NULL DEFAULT false,
    paused                    boolean NOT NULL DEFAULT false,
    id_token_alg              text NOT NULL DEFAULT 'ES256' CHECK (id_token_alg IN ('ES256', 'RS256')),
    access_token_minutes      int NOT NULL DEFAULT 10,
    id_token_minutes          int NOT NULL DEFAULT 10,
    refresh_idle_minutes      int NOT NULL DEFAULT 480,
    refresh_max_days          int NOT NULL DEFAULT 30,
    require_second_factor     boolean NOT NULL DEFAULT false,
    consent                   text NOT NULL DEFAULT 'none' CHECK (consent IN ('none', 'ask')),
    created_by                text NOT NULL,
    created_at                timestamptz NOT NULL DEFAULT now(),
    updated_at                timestamptz NOT NULL DEFAULT now(),
    deleted_at                timestamptz
);
CREATE UNIQUE INDEX sso_apps_client_id ON sso_apps (tenant_id, client_id) WHERE deleted_at IS NULL;

-- Client secrets, hashed; two may be valid during a change.
CREATE TABLE sso_app_secrets (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants(id),
    app_id      uuid NOT NULL REFERENCES sso_apps(id),
    hash        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz,
    revoked_at  timestamptz
);
CREATE INDEX sso_app_secrets_app ON sso_app_secrets (app_id);

-- A sign-in in progress at /sso/authorize: the app's request, kept on the server while the person
-- signs in (password, second factor, upstream provider). Bound to the browser by a cookie hash.
CREATE TABLE sso_flows (
    id                 uuid PRIMARY KEY,
    tenant_id          uuid NOT NULL REFERENCES tenants(id),
    browser_hash       text NOT NULL,
    -- no app: a sign-in to the account page
    app_id             uuid REFERENCES sso_apps(id),
    redirect_uri       text NOT NULL DEFAULT '',
    scope              text NOT NULL DEFAULT '',
    state              text,
    nonce              text,
    code_challenge     text NOT NULL DEFAULT '',
    prompt             text,
    max_age            int,
    acr_values         text,
    end_user_id        uuid REFERENCES end_users(id),
    stage              text NOT NULL DEFAULT 'password',
    amr                text[] NOT NULL DEFAULT '{}',
    upstream           text,
    challenge          text,
    created_at         timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz NOT NULL
);
CREATE INDEX sso_flows_expires ON sso_flows (expires_at);

-- SSO sessions (cookie __Host-mydm_sso, stored as a hash).
CREATE TABLE sso_sessions (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants(id),
    end_user_id    uuid NOT NULL REFERENCES end_users(id),
    cookie_hash    text NOT NULL UNIQUE,
    amr            text[] NOT NULL,
    auth_time      timestamptz NOT NULL,
    upstream       text,
    user_agent     text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    ended_at       timestamptz,
    ended_reason   text
);
CREATE INDEX sso_sessions_user ON sso_sessions (tenant_id, end_user_id) WHERE ended_at IS NULL;

-- Which apps got tokens in a session (back-channel logout goes to each).
CREATE TABLE sso_session_apps (
    session_id   uuid NOT NULL REFERENCES sso_sessions(id),
    app_id       uuid NOT NULL REFERENCES sso_apps(id),
    tenant_id    uuid NOT NULL REFERENCES tenants(id),
    first_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (session_id, app_id)
);

-- Authorization codes (hashed, one use, 60 seconds, PKCE S256).
CREATE TABLE sso_codes (
    code_hash        text PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants(id),
    app_id           uuid NOT NULL REFERENCES sso_apps(id),
    session_id       uuid NOT NULL REFERENCES sso_sessions(id),
    end_user_id      uuid NOT NULL REFERENCES end_users(id),
    redirect_uri     text NOT NULL,
    scope            text NOT NULL,
    nonce            text,
    code_challenge   text NOT NULL,
    auth_time        timestamptz NOT NULL,
    amr              text[] NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    used_at          timestamptz,
    -- tokens issued from this code, revoked if the code is used again
    family_id        uuid
);

-- Refresh tokens, hashed, rotated on every use; a used token presented again revokes its family.
CREATE TABLE sso_refresh_tokens (
    id                 uuid PRIMARY KEY,
    tenant_id          uuid NOT NULL REFERENCES tenants(id),
    token_hash         text NOT NULL UNIQUE,
    family_id          uuid NOT NULL,
    app_id             uuid NOT NULL REFERENCES sso_apps(id),
    session_id         uuid REFERENCES sso_sessions(id),
    end_user_id        uuid NOT NULL REFERENCES end_users(id),
    scope              text NOT NULL,
    auth_time          timestamptz NOT NULL,
    amr                text[] NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz NOT NULL,
    family_expires_at  timestamptz NOT NULL,
    used_at            timestamptz,
    revoked_at         timestamptz,
    revoked_reason     text
);
CREATE INDEX sso_refresh_tokens_family ON sso_refresh_tokens (family_id);
CREATE INDEX sso_refresh_tokens_user ON sso_refresh_tokens (tenant_id, end_user_id) WHERE revoked_at IS NULL;

-- Access tokens are JWTs; their IDs are kept so revocation (sign-out, disabled person) reaches
-- userinfo before they expire.
CREATE TABLE sso_access_tokens (
    jti           uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants(id),
    app_id        uuid NOT NULL REFERENCES sso_apps(id),
    session_id    uuid REFERENCES sso_sessions(id),
    family_id     uuid,
    end_user_id   uuid NOT NULL REFERENCES end_users(id),
    expires_at    timestamptz NOT NULL,
    revoked_at    timestamptz
);
CREATE INDEX sso_access_tokens_expires ON sso_access_tokens (expires_at);

-- What a person agreed an app may have (apps with consent 'ask').
CREATE TABLE sso_consents (
    tenant_id     uuid NOT NULL REFERENCES tenants(id),
    end_user_id   uuid NOT NULL REFERENCES end_users(id),
    app_id        uuid NOT NULL REFERENCES sso_apps(id),
    scopes        text[] NOT NULL,
    granted_at    timestamptz NOT NULL DEFAULT now(),
    revoked_at    timestamptz,
    PRIMARY KEY (end_user_id, app_id)
);

-- One-time codes already used on the SSO page (TOTP steps, private_key_jwt assertion IDs), until
-- they could no longer be accepted anyway.
CREATE TABLE sso_used_once (
    tenant_id    uuid NOT NULL REFERENCES tenants(id),
    key          text NOT NULL,
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, key)
);

-- Browser passkeys of device users for the SSO page (WebAuthn binds a key to the server's address,
-- so the agent's security keys can't be used in a browser).
CREATE TABLE sso_passkeys (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants(id),
    end_user_id      uuid NOT NULL REFERENCES end_users(id),
    credential_id    text NOT NULL,
    public_key       bytea NOT NULL,
    sign_count       bigint NOT NULL DEFAULT 0,
    label            text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_used_at     timestamptz,
    removed_at       timestamptz
);
CREATE UNIQUE INDEX sso_passkeys_credential ON sso_passkeys (tenant_id, credential_id) WHERE removed_at IS NULL;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['sso_apps', 'sso_app_secrets', 'sso_flows', 'sso_sessions',
        'sso_session_apps', 'sso_codes', 'sso_refresh_tokens', 'sso_access_tokens', 'sso_consents',
        'sso_used_once', 'sso_passkeys']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format($p$CREATE POLICY mdm_tenant ON %I
            USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                   OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
            WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                        OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)$p$, t);
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO mdm_app', t);
        END IF;
    END LOOP;
END
$$;
