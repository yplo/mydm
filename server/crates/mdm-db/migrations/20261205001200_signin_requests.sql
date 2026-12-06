-- Sign-in broker (docs/design/identity-sso-and-sign-in-security.md, "One web sign-in for every
-- device flow (the sign-in broker)", build step 2). A device asks for a sign-in request, the
-- person signs in on the web page /s/<code> through the tenant's identity provider and approves,
-- and the device collects a one-time ticket naming the person. Expand-only.
CREATE TABLE signin_requests (
    id                  uuid PRIMARY KEY,
    tenant_id           uuid NOT NULL REFERENCES tenants(id),
    -- 8 characters without look-alikes; unique while the request is open.
    code                text NOT NULL,
    purpose             text NOT NULL CHECK (purpose IN ('enroll', 'bind_user')),
    -- The enrolled device that asked (bind_user), or the token a device enrolls with (enroll).
    device_id           uuid REFERENCES devices(id),
    enrollment_token_id uuid REFERENCES enrollment_tokens(id),
    -- What the device said about itself, shown on the approval page.
    platform            text NOT NULL,
    hostname            text,
    os_version          text,
    serial              text,
    -- Hash of the poll key (pre-enrollment requests poll with it).
    poll_hash           text NOT NULL,
    -- Loopback address the browser goes back to after the decision (desktop agents).
    redirect_uri        text,
    status              text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'authenticated', 'approved', 'denied', 'expired', 'used')),
    -- Hash of the cookie of the browser that signed in; only it may decide.
    browser_hash        text,
    -- The person, once signed in at the identity provider.
    idp_subject         text,
    display_name        text,
    upn                 text,
    email               text,
    groups              text[] NOT NULL DEFAULT '{}',
    ticket_hash         text,
    ticket_expires_at   timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz NOT NULL,
    decided_at          timestamptz,
    used_at             timestamptz
);
CREATE UNIQUE INDEX signin_requests_open_code_idx ON signin_requests (code)
    WHERE status IN ('pending', 'authenticated');
CREATE UNIQUE INDEX signin_requests_ticket_idx ON signin_requests (ticket_hash)
    WHERE ticket_hash IS NOT NULL;
CREATE INDEX signin_requests_device_idx ON signin_requests (tenant_id, device_id);

ALTER TABLE signin_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE signin_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON signin_requests
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON signin_requests TO mdm_app;
    END IF;
END
$$;

-- An OIDC sign-in started from the broker page continues that request at the callback.
ALTER TABLE oidc_logins ADD COLUMN signin_request_id uuid;

-- Device users created or updated from an identity provider (just in time, at enrollment).
ALTER TABLE end_users
    ADD COLUMN idp_subject      text,
    ADD COLUMN upn              text,
    ADD COLUMN idp_groups       text[] NOT NULL DEFAULT '{}',
    ADD COLUMN groups_synced_at timestamptz;
CREATE UNIQUE INDEX end_users_idp_subject_idx ON end_users (tenant_id, idp_subject)
    WHERE idp_subject IS NOT NULL;
