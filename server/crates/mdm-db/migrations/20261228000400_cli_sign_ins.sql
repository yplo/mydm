-- Signing in the command line from the browser (`mydmctl login --sso`;
-- docs/design/role-based-access-control-for-admins.md, "Build spec: signing in the command line").
-- One row per request; it stays while the session made from it lives, to list and end that session.
CREATE TABLE cli_sign_ins (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants(id),
    -- Shown in the terminal and compared on the approval page. Names the request, proves nothing.
    code           text NOT NULL,
    -- SHA-256 of a secret only the command line process has: whoever collects must know it.
    verifier_hash  text NOT NULL,
    status         text NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending', 'approved', 'denied', 'collected')),
    -- What the command line says about itself; anyone can claim anything here.
    hostname       text,
    system         text,
    version        text,
    -- Where the request came from, as the server saw it.
    address        text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    decided_at     timestamptz,
    -- The console session that approved: it must still be live when the session is collected.
    approved_by    uuid REFERENCES admin_sessions(id) ON DELETE SET NULL,
    -- The session the command line got.
    session_id     uuid REFERENCES admin_sessions(id) ON DELETE CASCADE,
    UNIQUE (tenant_id, code)
);
CREATE INDEX cli_sign_ins_expiry ON cli_sign_ins (tenant_id, expires_at);
CREATE UNIQUE INDEX cli_sign_ins_session ON cli_sign_ins (session_id) WHERE session_id IS NOT NULL;

ALTER TABLE cli_sign_ins ENABLE ROW LEVEL SECURITY;
ALTER TABLE cli_sign_ins FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON cli_sign_ins
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON cli_sign_ins TO mdm_app;
    END IF;
END
$$;
