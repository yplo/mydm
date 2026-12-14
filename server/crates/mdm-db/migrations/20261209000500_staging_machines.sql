-- Paired remote staging machines (docs/design/network-edge-and-staging-sites.md, "Remote staging:
-- design (phase 2)"; owner's decisions of 5 Dec 2026). A staging machine joins with a one-time
-- token like an edge, signs in with a certificate from the `staging` intermediate (or its bearer
-- credential until that CA exists), and signs its results bundles with its own bundle keys.
-- Expand-only.

CREATE TABLE staging_machines (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    name text NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'revoked')),
    join_hash text,
    join_expires_at timestamptz,
    credential_hash text,
    next_credential_hash text,
    joined_at timestamptz,
    last_seen_at timestamptz,
    -- The highest results bundle imported from it, and the highest work bundle sent to it.
    last_results_number bigint NOT NULL DEFAULT 0,
    last_work_number bigint NOT NULL DEFAULT 0,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);
CREATE UNIQUE INDEX staging_machines_name ON staging_machines (tenant_id, name) WHERE status <> 'revoked';
CREATE INDEX staging_machines_join ON staging_machines (join_hash) WHERE join_hash IS NOT NULL;
CREATE INDEX staging_machines_credential ON staging_machines (credential_hash) WHERE credential_hash IS NOT NULL;
CREATE INDEX staging_machines_next ON staging_machines (next_credential_hash) WHERE next_credential_hash IS NOT NULL;

-- A staging machine's results bundle keys (Ed25519 public halves; the private halves never leave
-- the machine). Rotation: a key is announced `next`, made `active` (the previous active one turns
-- `retiring`, still accepted during the overlap), then `retired`; `revoked` at once in an emergency.
CREATE TABLE staging_keys (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    staging_id uuid NOT NULL REFERENCES staging_machines (id),
    kid text NOT NULL,
    public_key text NOT NULL,
    status text NOT NULL CHECK (status IN ('next', 'active', 'retiring', 'retired', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    activated_at timestamptz,
    retired_at timestamptz,
    PRIMARY KEY (staging_id, kid)
);
CREATE UNIQUE INDEX staging_keys_one_active ON staging_keys (staging_id) WHERE status = 'active';

ALTER TABLE cert_authorities DROP CONSTRAINT cert_authorities_role_check;
ALTER TABLE cert_authorities ADD CONSTRAINT cert_authorities_role_check
    CHECK (role = ANY (ARRAY['root', 'device_identity', 'server_tls', 'network', 'edge', 'staging']));
ALTER TABLE issued_certs ADD COLUMN staging_id uuid REFERENCES staging_machines (id);

-- Row-level security, as every tenant table (migration 20261205000900).
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['staging_machines', 'staging_keys'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY mdm_tenant ON %I USING ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = current_setting(''mdm.tenant_id'', true)::uuid'
            || ') WITH CHECK ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = current_setting(''mdm.tenant_id'', true)::uuid'
            || ')',
            t);
    END LOOP;
END
$$;
