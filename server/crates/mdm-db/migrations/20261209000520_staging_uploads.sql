-- Results bundles sent in fixed-size parts (docs/design/network-edge-and-staging-sites.md,
-- "Multipart transfers"): one row per unfinished upload. The part size is fixed when the upload
-- starts (setting `staging.bundle_part_mb`), every part but the last is exactly that size, and the
-- parts received are listed so a broken transfer resumes with the missing ones. The parts
-- themselves wait in the content store's temporary folder; the row and its parts go once the
-- bundle is imported, discarded or past `expires_at`.
CREATE TABLE staging_uploads (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    staging_id uuid NOT NULL REFERENCES staging_machines (id),
    size bigint NOT NULL CHECK (size > 0),
    -- Optional: the whole bundle's SHA-256, checked once the parts are joined.
    sha256 text CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    filename text,
    part_size bigint NOT NULL CHECK (part_size > 0),
    parts integer NOT NULL CHECK (parts > 0),
    received integer[] NOT NULL DEFAULT '{}',
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX staging_uploads_machine ON staging_uploads (tenant_id, staging_id);
CREATE INDEX staging_uploads_expiry ON staging_uploads (expires_at);

-- The MyDM version each staging machine last reported (at join and in its results bundles), so the
-- console can say when it needs an update.
ALTER TABLE staging_machines ADD COLUMN version text;

-- Row-level security, as every tenant table (migration 20261205000900).
ALTER TABLE staging_uploads ENABLE ROW LEVEL SECURITY;
ALTER TABLE staging_uploads FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON staging_uploads
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);
