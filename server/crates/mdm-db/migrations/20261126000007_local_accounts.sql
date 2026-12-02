-- Local console accounts with second factors (PLAN.md, "Console sign-in: local accounts and second factors").
CREATE TABLE admin_users (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    username         text NOT NULL,
    display          text NOT NULL,
    password_hash    text NOT NULL,          -- scheme-prefixed (a2id$...)
    role             text NOT NULL,
    device_group_ids uuid[],
    require_phishing_resistant boolean NOT NULL DEFAULT false,
    failed_logins    integer NOT NULL DEFAULT 0,
    locked_until     timestamptz,
    disabled_at      timestamptz,
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, username)
);

CREATE TABLE user_factors (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    user_id       uuid NOT NULL REFERENCES admin_users (id),
    kind          text NOT NULL CHECK (kind IN ('totp', 'hotp', 'webauthn', 'recovery')),
    label         text NOT NULL,
    secret_enc    text,                      -- KEK-sealed (kid$...): OTP secret, or recovery code hashes
    counter       bigint NOT NULL DEFAULT 0, -- HOTP counter / WebAuthn sign count / last TOTP step used
    credential_id text,                      -- WebAuthn credential id (base64url)
    public_key    text,                      -- WebAuthn COSE public key (base64url)
    aaguid        text,
    confirmed     boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz
);
CREATE INDEX user_factors_user_idx ON user_factors (user_id);

CREATE TABLE login_challenges (
    token_hash  text PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    user_id     uuid NOT NULL REFERENCES admin_users (id),
    attempts    integer NOT NULL DEFAULT 0,
    webauthn_challenge text,
    created_at  timestamptz NOT NULL DEFAULT now()
);
