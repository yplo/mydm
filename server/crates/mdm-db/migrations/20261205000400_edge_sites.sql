-- Network edge sites (docs/design/network-edge-and-staging-sites.md, phase 1; owner approved
-- 5 Dec 2026). A site is a branch location: the device groups it serves and its edges, the
-- content caches that devices there download from. Expand-only.

CREATE TABLE sites (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz
);
CREATE UNIQUE INDEX sites_name ON sites (tenant_id, name) WHERE deleted_at IS NULL;

CREATE TABLE site_groups (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    site_id uuid NOT NULL REFERENCES sites (id),
    group_id uuid NOT NULL REFERENCES device_groups (id),
    PRIMARY KEY (site_id, group_id)
);
-- A group is served by at most one site.
CREATE UNIQUE INDEX site_groups_group ON site_groups (tenant_id, group_id);

CREATE TABLE edges (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    site_id uuid NOT NULL REFERENCES sites (id),
    name text NOT NULL,
    -- The address devices at the site download from (http or https), given by the admin.
    url text NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'revoked')),
    -- One-time join token (hashed, scheme-prefixed like every bearer secret) and its expiry.
    join_hash text,
    join_expires_at timestamptz,
    -- The edge's credential and, during a rotation, the next one (both valid until the next one
    -- is first used). Interim until the edge certificate (spec "Joining").
    credential_hash text,
    next_credential_hash text,
    joined_at timestamptz,
    last_seen_at timestamptz,
    -- What the edge last reported (cache size, items, free space, version, WAN state).
    report jsonb NOT NULL DEFAULT '{}',
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);
CREATE UNIQUE INDEX edges_name ON edges (tenant_id, name) WHERE status <> 'revoked';
CREATE INDEX edges_join ON edges (join_hash) WHERE join_hash IS NOT NULL;
CREATE INDEX edges_credential ON edges (credential_hash) WHERE credential_hash IS NOT NULL;
CREATE INDEX edges_next_credential ON edges (next_credential_hash) WHERE next_credential_hash IS NOT NULL;

-- Row-level security, as every tenant table (migration 20261205000300 on
-- feature/row-level-security; harmless before it: the policy shows every row while
-- mdm.tenant_id is empty).
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['sites', 'site_groups', 'edges'] LOOP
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
