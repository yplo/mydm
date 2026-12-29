-- Operations on signing keys and certificate authorities that need a second admin
-- (docs/design/key-inventory-and-rotation.md, "Build spec: two admins for key operations"; setting
-- `keys.two_admin`). A row holds exactly what will be done, never a private key or a secret:
-- certificates, public halves and signed manifests are public.
CREATE TABLE key_requests (
    id                 uuid PRIMARY KEY,
    tenant_id          uuid NOT NULL REFERENCES tenants(id),
    -- What will be done (`key_approval::Op`) and to which key or CA, as in the audit log.
    operation          text NOT NULL,
    target             text NOT NULL,
    body               jsonb NOT NULL,
    -- SHA-256 of the canonical JSON of {operation, body}.
    digest             text NOT NULL,
    -- The keys or CAs the operation depends on, as they were at the request. Any difference at the
    -- approval closes the request as stale.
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
    -- `emergency`: done at once by one admin; the row is the record, nobody approved it.
    CONSTRAINT key_requests_status_check CHECK (status IN
        ('pending', 'done', 'failed', 'stale', 'denied', 'withdrawn', 'expired', 'emergency'))
);
CREATE INDEX key_requests_newest ON key_requests (tenant_id, requested_at DESC);
-- The same operation waits once.
CREATE UNIQUE INDEX key_requests_waiting ON key_requests (tenant_id, digest) WHERE status = 'pending';

DO $$
BEGIN
    ALTER TABLE key_requests ENABLE ROW LEVEL SECURITY;
    ALTER TABLE key_requests FORCE ROW LEVEL SECURITY;
    CREATE POLICY mdm_tenant ON key_requests
        USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
               OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
        WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON key_requests TO mdm_app;
    END IF;
END
$$;
