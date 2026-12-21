-- Icons read from app packages (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec:
-- app icons from packages"): one row per package mdm-api looked at. Expand-only.
CREATE TABLE package_icons (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    -- The package's SHA-256. Not named `...sha256`: the nightly cleanup takes every column with
    -- such a name for a file in use, and looking at a package must not keep it.
    package text NOT NULL,
    -- The icon as a PNG in the content store; empty when the package has none.
    icon_sha256 text CHECK (icon_sha256 ~ '^[0-9a-f]{64}$'),
    -- Empty while the package is read. It stays empty when reading it ended the server, so such a
    -- package is never read twice.
    checked_at timestamp with time zone,
    PRIMARY KEY (tenant_id, package),
    FOREIGN KEY (tenant_id, package) REFERENCES content_blobs (tenant_id, sha256) ON DELETE CASCADE
);

ALTER TABLE package_icons ENABLE ROW LEVEL SECURITY;
ALTER TABLE package_icons FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON package_icons USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON package_icons TO mdm_app;
    END IF;
END
$$;
