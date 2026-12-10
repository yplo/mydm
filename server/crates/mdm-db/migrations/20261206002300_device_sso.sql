-- Silent single sign-on on managed devices (contract §41;
-- docs/design/identity-sso-and-sign-in-security.md, "Silent SSO on managed devices
-- (device-bound)" and "The OS sign-in starts the SSO session", build step 13). Expand-only: new
-- tables, new columns with defaults and one function. Nothing is issued until an Owner turns
-- `sso.device_signin` on and a policy carries desktop.device_sso@1.

-- One row per OS session of an account that belongs to a device user: what the OS sign-in proved.
CREATE TABLE device_sso_sessions (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants(id),
    device_id      uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    end_user_id    uuid NOT NULL REFERENCES end_users(id) ON DELETE CASCADE,
    -- the local account, lower case, as the agent names it
    account        text NOT NULL,
    os_session     text NOT NULL,
    -- 'device', and what the server checked itself: 'pwd', 'fed', 'otp', 'hwk', 'rec', 'mfa';
    -- 'device_mfa' when only the device checked a second factor
    amr            text[] NOT NULL,
    auth_time      timestamptz NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    ended_at       timestamptz,
    ended_reason   text
);
CREATE UNIQUE INDEX device_sso_sessions_live ON device_sso_sessions (device_id, account)
    WHERE ended_at IS NULL;
CREATE INDEX device_sso_sessions_os ON device_sso_sessions (device_id, account, os_session);
CREATE INDEX device_sso_sessions_user ON device_sso_sessions (tenant_id, end_user_id)
    WHERE ended_at IS NULL;

-- Device-user certificates. Kept apart from issued_certs on purpose: a certificate listed there
-- signs a device in to the device API, and these must never do that.
CREATE TABLE device_sso_certificates (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants(id),
    device_id        uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    end_user_id      uuid NOT NULL REFERENCES end_users(id) ON DELETE CASCADE,
    account          text NOT NULL,
    ca_id            uuid NOT NULL,
    sha256           text NOT NULL UNIQUE,
    serial           text NOT NULL,
    key_protection   text NOT NULL CHECK (key_protection IN ('tpm', 'software')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    not_after        timestamptz NOT NULL,
    last_used_at     timestamptz,
    revoked_at       timestamptz,
    revoked_reason   text
);
CREATE INDEX device_sso_certificates_device ON device_sso_certificates (device_id, account)
    WHERE revoked_at IS NULL;
CREATE INDEX device_sso_certificates_user ON device_sso_certificates (tenant_id, end_user_id)
    WHERE revoked_at IS NULL;

-- What the server itself checked at an OS sign-in, used once by the next session start or
-- refresh of that account; a row with a challenge and no method waits for a security key.
CREATE TABLE device_sso_proofs (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants(id),
    device_id      uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    end_user_id    uuid NOT NULL REFERENCES end_users(id) ON DELETE CASCADE,
    account        text NOT NULL,
    challenge      text,
    method         text CHECK (method IN ('pwd', 'fed', 'otp', 'hwk', 'rec')),
    proved_at      timestamptz,
    used_at        timestamptz,
    expires_at     timestamptz NOT NULL
);
CREATE INDEX device_sso_proofs_account ON device_sso_proofs (device_id, account);
CREATE INDEX device_sso_proofs_expires ON device_sso_proofs (expires_at);

-- One-time tickets (hashed, 60 seconds) from the certificate address to the sign-in page.
CREATE TABLE device_sso_tickets (
    ticket_hash         text PRIMARY KEY,
    tenant_id           uuid NOT NULL REFERENCES tenants(id),
    flow_id             uuid NOT NULL,
    device_session_id   uuid NOT NULL REFERENCES device_sso_sessions(id) ON DELETE CASCADE,
    expires_at          timestamptz NOT NULL
);

-- A browser's session that came from a device ends with the device's. interactive_at: when the
-- person last signed in or confirmed a factor in the browser itself.
ALTER TABLE sso_sessions ADD COLUMN IF NOT EXISTS device_session_id uuid
    REFERENCES device_sso_sessions(id) ON DELETE CASCADE;
ALTER TABLE sso_sessions ADD COLUMN IF NOT EXISTS interactive_at timestamptz;
-- Ended outside mdm-api (a device told mdm-device): the apps still have to hear of it.
ALTER TABLE sso_sessions ADD COLUMN IF NOT EXISTS logout_pending boolean NOT NULL DEFAULT false;
CREATE INDEX sso_sessions_device ON sso_sessions (device_session_id) WHERE ended_at IS NULL;
CREATE INDEX sso_sessions_logout ON sso_sessions (tenant_id) WHERE logout_pending;
ALTER TABLE sso_flows ADD COLUMN IF NOT EXISTS device_session_id uuid;
ALTER TABLE sso_flows ADD COLUMN IF NOT EXISTS device_auth_time timestamptz;

-- Does a second factor only the device checked count for this app (decision 17)?
ALTER TABLE sso_apps ADD COLUMN IF NOT EXISTS accept_device_verified_mfa boolean NOT NULL DEFAULT true;

-- Deleting a device user removes their sign-on records (until now the references refused it).
DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT c.conname, c.conrelid::regclass::text AS tbl, pg_get_constraintdef(c.oid) AS def
               FROM pg_constraint c
              WHERE c.contype = 'f' AND c.confdeltype = 'a'
                AND c.confrelid IN ('end_users'::regclass, 'sso_sessions'::regclass)
                AND c.conrelid IN ('sso_flows'::regclass, 'sso_sessions'::regclass,
                    'sso_session_apps'::regclass, 'sso_codes'::regclass,
                    'sso_refresh_tokens'::regclass, 'sso_access_tokens'::regclass,
                    'sso_consents'::regclass, 'sso_passkeys'::regclass)
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', r.tbl, r.conname);
        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT %I %s ON DELETE CASCADE', r.tbl, r.conname, r.def);
    END LOOP;
END
$$;

-- An admin took the device away from this person: their account there gets no SSO until they
-- sign in with MyDM on it again or it is assigned to them again.
ALTER TABLE device_user_accounts ADD COLUMN IF NOT EXISTS sso_revoked_at timestamptz;

-- Whose account this is, from what the server itself recorded: an account MyDM sign-in made, or
-- the directory account (name@domain) of the device's assigned user, linked through the identity
-- provider. A device can't make an account belong to somebody by saying so.
CREATE FUNCTION device_sso_person(p_device uuid, p_account text) RETURNS uuid
LANGUAGE sql STABLE AS $$
    SELECT coalesce(
        (SELECT a.end_user_id FROM device_user_accounts a
          WHERE a.device_id = p_device AND lower(a.account_name) = lower(p_account)
            AND a.sso_revoked_at IS NULL
          ORDER BY a.last_signin_at DESC LIMIT 1),
        (SELECT u.id FROM devices d JOIN end_users u ON u.id = d.primary_user_id
          WHERE d.id = p_device AND position('@' in p_account) > 1
            AND u.idp_subject IS NOT NULL AND lower(u.upn) = lower(p_account)))
$$;

-- Whether a device and a person may use silent sign-on now. A device that reports no compliance
-- is never held back (AGENTS.md rule 5).
CREATE FUNCTION device_sso_allowed(p_device uuid, p_user uuid, p_account text) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM devices d
         WHERE d.id = p_device AND d.status <> 'retired'
           AND d.compliance IS DISTINCT FROM 'non_compliant'
           AND NOT EXISTS (SELECT 1 FROM device_compliance c
                            WHERE c.device_id = d.id AND c.state = 'non_compliant'))
       AND EXISTS (SELECT 1 FROM end_users u WHERE u.id = p_user AND u.disabled_at IS NULL)
       AND device_sso_person(p_device, p_account) IS NOT DISTINCT FROM p_user
$$;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['device_sso_sessions', 'device_sso_certificates', 'device_sso_proofs',
        'device_sso_tickets']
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
