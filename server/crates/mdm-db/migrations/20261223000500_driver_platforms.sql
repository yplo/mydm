-- Driver updates on Linux and FreeBSD (docs/design/driver-updates-on-every-platform.md): rules
-- per platform, never across. Expand-only: Windows rows keep working unchanged.
--
-- driver_package_hardware: the hardware a feed package's kernel modules declare (Debian
-- `Modaliases:`, rpm `Provides: modalias(...)`), the newest version of each package of a feed,
-- written by staging with the feed's package list. `style` is how the feed's packages install
-- (deb, rpm, pkg) and `release` the distribution release it is for (`noble`, `el10`;
-- absent: unknown, then any release of that style): a device only gets packages of its own.
-- driver_package_links: a package linked by hand to a reported hardware ID, for packages that
-- declare nothing (FreeBSD's, some vendors').
-- driver_package_options: what an admin says about a package, so far whether its kernel modules
-- are signed with a key the devices' firmware trusts (Secure Boot).
-- driver_blocks.platform and .package: a block holds on one platform only; on Linux and FreeBSD
-- it may name a package, which the agent then holds.

CREATE TABLE driver_package_hardware (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    feed_id uuid NOT NULL,
    package_id text NOT NULL,
    version text NOT NULL,
    patterns text[] NOT NULL,
    style text NOT NULL,
    release text,
    PRIMARY KEY (tenant_id, feed_id, package_id),
    CONSTRAINT driver_package_hardware_style_check CHECK (style IN ('deb', 'rpm', 'pkg')),
    CONSTRAINT driver_package_hardware_patterns_check
        CHECK (cardinality(patterns) BETWEEN 1 AND 2000)
);

CREATE TABLE driver_package_links (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    platform text NOT NULL,
    feed_id uuid NOT NULL,
    package_id text NOT NULL,
    hardware_id text NOT NULL,
    style text NOT NULL,
    release text,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT driver_package_links_platform_check CHECK (platform IN ('linux', 'freebsd')),
    CONSTRAINT driver_package_links_style_check CHECK (style IN ('deb', 'rpm', 'pkg')),
    CONSTRAINT driver_package_links_hardware_id_check
        CHECK (length(hardware_id) BETWEEN 5 AND 256)
);
CREATE UNIQUE INDEX driver_package_links_once
    ON driver_package_links (tenant_id, feed_id, package_id, hardware_id);

CREATE TABLE driver_package_options (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    feed_id uuid NOT NULL,
    package_id text NOT NULL,
    signed_for_secure_boot boolean NOT NULL DEFAULT false,
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, feed_id, package_id)
);

ALTER TABLE driver_blocks ADD COLUMN platform text NOT NULL DEFAULT 'windows';
ALTER TABLE driver_blocks ADD COLUMN package text;
ALTER TABLE driver_blocks ADD CONSTRAINT driver_blocks_platform_check
    CHECK (platform IN ('windows', 'linux', 'freebsd'));
ALTER TABLE driver_blocks ADD CONSTRAINT driver_blocks_package_windows
    CHECK (package IS NULL OR (platform <> 'windows' AND update_id IS NULL));
DROP INDEX driver_blocks_once;
CREATE UNIQUE INDEX driver_blocks_once ON driver_blocks
    (tenant_id, platform, coalesce(device_group_id, '00000000-0000-0000-0000-000000000000'::uuid),
     lower(coalesce(driver_class, '')), lower(coalesce(provider, '')), coalesce(update_id, ''),
     coalesce(package, ''));

ALTER TABLE driver_package_hardware ENABLE ROW LEVEL SECURITY;
ALTER TABLE driver_package_hardware FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON driver_package_hardware
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

ALTER TABLE driver_package_options ENABLE ROW LEVEL SECURITY;
ALTER TABLE driver_package_options FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON driver_package_options
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

ALTER TABLE driver_package_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE driver_package_links FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON driver_package_links
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON driver_package_hardware, driver_package_links, driver_package_options TO mdm_app;
    END IF;
END
$$;
