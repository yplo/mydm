-- Second factors at the OS sign-in (docs/design/identity-sso-and-sign-in-security.md, "Second
-- factors at the OS sign-in", build step 3; contract §35). Expand-only.
--
-- A holder owns factors: a device user (the same factors on every device they use) or, when no
-- device user is known, one local account on one device. Bindings say which local accounts on
-- which device a holder's factors cover; a device receives the factors of the holders bound to it.
CREATE TABLE signin_factor_holders (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants(id),
    end_user_id uuid REFERENCES end_users(id),
    device_id   uuid REFERENCES devices(id),
    account     text,
    -- Start of the time a holder without a factor has to add one (`required` mode), set when an
    -- admin reset their factors; devices otherwise count from when the setting arrived.
    grace_from  timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (end_user_id IS NOT NULL OR (device_id IS NOT NULL AND account IS NOT NULL))
);
CREATE UNIQUE INDEX signin_factor_holders_user_idx ON signin_factor_holders (tenant_id, end_user_id)
    WHERE end_user_id IS NOT NULL;
CREATE UNIQUE INDEX signin_factor_holders_local_idx ON signin_factor_holders (device_id, lower(account))
    WHERE end_user_id IS NULL;

CREATE TABLE signin_factor_bindings (
    tenant_id  uuid NOT NULL REFERENCES tenants(id),
    holder_id  uuid NOT NULL REFERENCES signin_factor_holders(id),
    device_id  uuid NOT NULL REFERENCES devices(id),
    account    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX signin_factor_bindings_account_idx
    ON signin_factor_bindings (device_id, lower(account));
CREATE INDEX signin_factor_bindings_holder_idx ON signin_factor_bindings (holder_id);

CREATE TABLE signin_factors (
    id                   uuid PRIMARY KEY,
    tenant_id            uuid NOT NULL REFERENCES tenants(id),
    holder_id            uuid NOT NULL REFERENCES signin_factor_holders(id),
    kind                 text NOT NULL CHECK (kind IN ('totp', 'hotp', 'security_key')),
    label                text NOT NULL DEFAULT '',
    status               text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'removed')),
    -- TOTP/HOTP secret sealed under the KEK (`kid$...`, aad `signin_factor:<id>`).
    secret_sealed        text,
    -- HOTP: highest counter any device reported (devices never accept codes below it).
    hotp_counter         bigint NOT NULL DEFAULT 0,
    credential_id        text,
    public_key           text,
    registered_device_id uuid REFERENCES devices(id),
    created_at           timestamptz NOT NULL DEFAULT now(),
    -- A registration not confirmed with a code by then is dropped.
    expires_at           timestamptz,
    confirmed_at         timestamptz,
    last_used_at         timestamptz,
    removed_at           timestamptz,
    removed_by           text,
    removed_reason       text
);
CREATE INDEX signin_factors_holder_idx ON signin_factors (holder_id, status);

CREATE TABLE signin_recovery_codes (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants(id),
    holder_id      uuid NOT NULL REFERENCES signin_factor_holders(id),
    -- Argon2id of the normalised code (`a2id$...`); devices receive it to check codes offline.
    hash           text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    used_at        timestamptz,
    used_device_id uuid REFERENCES devices(id),
    revoked_at     timestamptz
);
CREATE INDEX signin_recovery_codes_holder_idx ON signin_recovery_codes (holder_id);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['signin_factor_holders', 'signin_factor_bindings', 'signin_factors',
                             'signin_recovery_codes'] LOOP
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
