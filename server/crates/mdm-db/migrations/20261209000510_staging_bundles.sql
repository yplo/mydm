-- Remote staging bundles (docs/design/network-edge-and-staging-sites.md, "Remote staging: design
-- (phase 2)"): one row per work bundle the server made and per results bundle it imported, so the
-- console can show the exchange and the import can tell what staging had seen when it acted.
CREATE TABLE staging_bundles (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    staging_id uuid NOT NULL REFERENCES staging_machines (id),
    kind text NOT NULL CHECK (kind IN ('work', 'results')),
    number bigint NOT NULL,
    -- The other kind's number this bundle acknowledged.
    acknowledged bigint NOT NULL DEFAULT 0,
    -- When the sender made it (from the manifest).
    created timestamptz NOT NULL,
    manifest_sha256 text NOT NULL,
    -- Rows per table, files and bytes, and for results what was taken or dropped.
    summary jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- `kid` of the key that signed it.
    kid text NOT NULL,
    by_actor text NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (staging_id, kind, number)
);
CREATE INDEX staging_bundles_tenant ON staging_bundles (tenant_id, staging_id, at DESC);

-- Row-level security, as every tenant table (migration 20261205000900).
ALTER TABLE staging_bundles ENABLE ROW LEVEL SECURITY;
ALTER TABLE staging_bundles FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON staging_bundles
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);
