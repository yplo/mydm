-- Changes of roles and accounts that need a second admin
-- (docs/design/role-based-access-control-for-admins.md, "Build spec: a second admin for roles";
-- setting `roles.two_admin`). `body` is what the approver sees. `held` is what they don't: hashes
-- of a new password or token, a client secret sealed under the KEK, never a secret in the clear.
CREATE TABLE role_requests (
    id                 uuid PRIMARY KEY,
    tenant_id          uuid NOT NULL REFERENCES tenants(id),
    -- What will be done (`role_approval::Op`) and to what, as in the audit log.
    operation          text NOT NULL,
    target             text NOT NULL,
    body               jsonb NOT NULL,
    -- Emptied once the request is decided or expired.
    held               jsonb,
    -- SHA-256 of the canonical JSON of {operation, body, held_sha256}.
    digest             text NOT NULL,
    -- The roles, account or provider the change depends on, as they were at the request. Any
    -- difference at the approval closes the request as stale.
    state              jsonb NOT NULL,
    -- What the approver reads: [{name, value}].
    summary            jsonb NOT NULL,
    requested_by       text NOT NULL,
    requested_subject  text,
    requested_at       timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz NOT NULL,
    status             text NOT NULL DEFAULT 'pending',
    decided_by         text,
    decided_at         timestamptz,
    -- Why it failed or went stale.
    result             text,
    -- `emergency`: done at once with the emergency account; the row is the record.
    CONSTRAINT role_requests_status_check CHECK (status IN
        ('pending', 'done', 'failed', 'stale', 'denied', 'withdrawn', 'expired', 'emergency')),
    CONSTRAINT role_requests_held_check CHECK (status = 'pending' OR held IS NULL)
);
CREATE INDEX role_requests_newest ON role_requests (tenant_id, requested_at DESC);
-- The same change waits once.
CREATE UNIQUE INDEX role_requests_waiting ON role_requests (tenant_id, digest) WHERE status = 'pending';

DO $$
BEGIN
    ALTER TABLE role_requests ENABLE ROW LEVEL SECURITY;
    ALTER TABLE role_requests FORCE ROW LEVEL SECURITY;
    CREATE POLICY mdm_tenant ON role_requests
        USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
               OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
        WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON role_requests TO mdm_app;
    END IF;
END
$$;
