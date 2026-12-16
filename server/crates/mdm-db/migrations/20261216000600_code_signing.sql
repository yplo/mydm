-- Code signing (docs/design/code-signing.md; owner, 16 Dec 2026): a code-signing CA under the
-- root, the certificates it issues for Authenticode signatures and for the local RFC 3161
-- time-stamping authority, and which uploaded file was signed into which. Expand-only: the
-- release before this one never sees the new role or tables.
ALTER TABLE cert_authorities DROP CONSTRAINT cert_authorities_role_check;
ALTER TABLE cert_authorities ADD CONSTRAINT cert_authorities_role_check
    CHECK (role = ANY (ARRAY['root', 'device_identity', 'server_tls', 'network', 'edge', 'staging',
                             'code_signing']));

-- Certificates issued by the code-signing CA, with their keys wrapped under the KEK
-- (`signing_cert:<tenant>:<id>`). One active per purpose; a replaced one is `retired` and stays,
-- since files it signed (time-stamped) stay valid on devices.
CREATE TABLE signing_certs (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants(id),
    purpose      text NOT NULL CHECK (purpose IN ('code_signing', 'timestamping')),
    ca_id        uuid NOT NULL REFERENCES cert_authorities(id),
    cert_pem     text NOT NULL,
    sha256       text NOT NULL,
    serial_hex   text NOT NULL,
    subject      text NOT NULL,
    key_kek_kid  text NOT NULL,
    key_wrapped  text NOT NULL,
    not_before   timestamptz NOT NULL,
    not_after    timestamptz NOT NULL,
    status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired', 'revoked')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    created_by   text NOT NULL,
    retired_at   timestamptz
);
CREATE UNIQUE INDEX signing_certs_one_active ON signing_certs (tenant_id, purpose)
    WHERE status = 'active';

-- An uploaded file that arrived unsigned and the signed copy the catalog uses instead.
CREATE TABLE signed_content (
    tenant_id           uuid NOT NULL REFERENCES tenants(id),
    source_sha256       text NOT NULL,
    signed_sha256       text NOT NULL,
    signing_cert_id     uuid NOT NULL REFERENCES signing_certs(id),
    authenticode_sha256 text NOT NULL,
    -- `local` (MyDM's own TSA), `url` (the time-stamp server in the settings) or `none`.
    timestamp_source    text NOT NULL CHECK (timestamp_source IN ('local', 'url', 'none')),
    timestamped_at      timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    created_by          text NOT NULL,
    PRIMARY KEY (tenant_id, source_sha256)
);
CREATE INDEX signed_content_signed ON signed_content (tenant_id, signed_sha256);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['signing_certs', 'signed_content'] LOOP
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
