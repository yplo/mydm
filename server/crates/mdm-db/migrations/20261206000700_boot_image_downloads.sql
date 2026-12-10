-- Boot images downloaded by staging (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md,
-- "Demo mode"): a bundled Linux preset (schema/boot-images/presets.json) or an extra ISO an admin
-- names, queued by mdm-api, downloaded and checked by mdm-staging against a signed checksum list
-- (or a given SHA-256), then added as a boot image by mdm-api. Expand-only.
CREATE TABLE boot_image_downloads (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    -- The preset's id, or NULL for an extra image.
    preset_id text,
    name text NOT NULL,
    os_family text NOT NULL,
    -- Extra images: the ISO's https:// URL and its check (a SHA-256 or a signed checksum list URL).
    source_url text,
    source_check text,
    status text DEFAULT 'queued' NOT NULL
        CHECK (status IN ('queued', 'downloading', 'stored', 'added', 'failed')),
    -- What staging resolved and stored.
    file_name text,
    iso_url text,
    checksums_url text,
    sha256 text CHECK (sha256 IS NULL OR sha256 ~ '^[0-9a-f]{64}$'),
    size bigint,
    error text,
    image_id uuid REFERENCES boot_images(id) ON DELETE SET NULL,
    requested_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

-- One live download per preset or URL.
CREATE UNIQUE INDEX boot_image_downloads_live
    ON boot_image_downloads (tenant_id, coalesce(preset_id, source_url))
    WHERE status IN ('queued', 'downloading', 'stored');

ALTER TABLE boot_image_downloads ENABLE ROW LEVEL SECURITY;
ALTER TABLE boot_image_downloads FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON boot_image_downloads USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON boot_image_downloads TO mdm_app;
    END IF;
END
$$;
