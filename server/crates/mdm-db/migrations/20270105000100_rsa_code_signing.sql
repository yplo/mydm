-- RSA 4096 code signing beside ECDSA (docs/design/rsa-code-signing.md; owner, 29 Dec 2026).
-- Expand-only. The release before this one ignores `key_family`: it retires the certificate in use
-- of either side and issues an ECDSA one.
ALTER TABLE signing_certs ADD COLUMN key_family text NOT NULL DEFAULT 'ecdsa'
    CHECK (key_family IN ('ecdsa', 'rsa'));
DROP INDEX signing_certs_one_active;
CREATE UNIQUE INDEX signing_certs_one_active ON signing_certs (tenant_id, purpose, key_family)
    WHERE status = 'active';

-- The side whose signatures are no longer trusted. One row per tenant, so never both sides.
CREATE TABLE codesign_stopped (
    tenant_id   uuid PRIMARY KEY REFERENCES tenants(id),
    key_family  text NOT NULL CHECK (key_family IN ('ecdsa', 'rsa')),
    stopped_at  timestamptz NOT NULL DEFAULT now(),
    stopped_by  text NOT NULL
);

-- Signed copies that were signed again: policies may still name the earlier one. The columns don't
-- end in sha256 on purpose: being listed here doesn't keep a file (mdm_db::cleanup).
CREATE TABLE replaced_signed_copies (
    tenant_id        uuid NOT NULL REFERENCES tenants(id),
    signed_copy      text NOT NULL,
    source_file      text NOT NULL,
    signing_cert_id  uuid NOT NULL REFERENCES signing_certs(id),
    replaced_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, signed_copy)
);

-- Row-level security like every tenant table (20261219000300_row_level_security_empty_tenant).
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['codesign_stopped', 'replaced_signed_copies'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY mdm_tenant ON %I USING ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = nullif(current_setting(''mdm.tenant_id'', true), '''')::uuid'
            || ') WITH CHECK ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = nullif(current_setting(''mdm.tenant_id'', true), '''')::uuid'
            || ')', t);
    END LOOP;
END;
$$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON codesign_stopped, replaced_signed_copies TO mdm_app;
    END IF;
END
$$;
