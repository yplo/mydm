-- The server certificates MyDM's services show right now (docs/design/root-ca-rotation.md,
-- "Certificate health"): public facts each service reports about its own, never a key. A row is
-- current state: updated by its service every few minutes, hidden and then deleted once it isn't.
-- Expand-only.
CREATE TABLE served_certs (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    -- device_api, mqtt, device_sso, reverse_proxy (mdm_db::served_certs); readers show others as is.
    service text NOT NULL,
    -- Where the service runs and listens (for reverse_proxy: the folder it writes), so two
    -- instances of a service each have their own rows.
    host text NOT NULL,
    address text NOT NULL,
    -- main, rsa (the chain for clients that take only RSA), or the name of a reverse proxy's file.
    slot text NOT NULL,
    source text NOT NULL CHECK (source IN ('ca', 'file')),
    names text[] NOT NULL DEFAULT '{}',
    issuer text,
    key_family text,
    -- SHA-256 of the certificate; null while the service has none. Not named `...sha256`: it names
    -- no file of the content store.
    fingerprint text,
    valid_from timestamptz,
    not_after timestamptz,
    -- When the service replaces it by itself; null for one from files.
    renews_at timestamptz,
    served_since timestamptz NOT NULL DEFAULT now(),
    -- Why getting or replacing it fails, and since when.
    error text,
    error_since timestamptz,
    reported_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, service, host, address, slot)
);

ALTER TABLE served_certs ENABLE ROW LEVEL SECURITY;
ALTER TABLE served_certs FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON served_certs
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON served_certs TO mdm_app;
    END IF;
END
$$;
