-- Root CA rotation (docs/design/root-ca-rotation.md, contract §50): a root is announced as `next`,
-- switched to, and the old one turns `retiring`, then `retired` or, when its key leaked, `revoked`.
-- Expand-only: the release before this one never reads the new statuses as `active`.
ALTER TABLE cert_authorities DROP CONSTRAINT cert_authorities_status_check;
ALTER TABLE cert_authorities ADD CONSTRAINT cert_authorities_status_check
    CHECK (status IN ('pending', 'next', 'active', 'retiring', 'retired', 'revoked'));
-- A root's name and key signed by the root before it: public, sent in the server's TLS chain.
ALTER TABLE cert_authorities ADD COLUMN cross_cert_pem text;

-- The signed lists of roots devices trust (`server_trust@1`), newest version served. Insert-only.
CREATE TABLE server_trust_versions (
    tenant_id   uuid NOT NULL REFERENCES tenants(id),
    version     bigint NOT NULL CHECK (version > 0),
    envelope    jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, version)
);
CREATE TRIGGER server_trust_versions_append_only BEFORE DELETE OR UPDATE ON server_trust_versions
    FOR EACH ROW EXECUTE FUNCTION mdm_refuse_change();

ALTER TABLE server_trust_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE server_trust_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON server_trust_versions
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON server_trust_versions TO mdm_app;
    END IF;
END
$$;

-- The list version a device finished taking; null: its agent doesn't say (older agents).
ALTER TABLE devices ADD COLUMN server_trust_version bigint;
