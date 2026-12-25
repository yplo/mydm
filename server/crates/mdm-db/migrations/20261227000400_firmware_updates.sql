-- Firmware updates on Linux (docs/design/linux-firmware-updates-fwupd.md). Expand-only.
--
-- firmware_lookups: the GUIDs of parts the fleet's devices report, which is all staging needs to
-- pick releases from the Linux Vendor Firmware Service's list.
-- firmware_releases: what the signed list says about firmware for those parts. `cab_digest` is the
-- hash it gives for the file; `file_sha256` is set once the file is kept, so an approved release
-- without its file doesn't count as using anything.
-- firmware_catalog_status: when the list was last read, how old it is, and what went wrong.
-- update_approvals: item kind `firmware`, action `downgrade` with the versions it goes back from.

CREATE TABLE firmware_lookups (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    guid text NOT NULL,
    first_seen timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, guid),
    CONSTRAINT firmware_lookups_guid_check CHECK (length(guid) = 36)
);

CREATE TABLE firmware_releases (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    release_id text NOT NULL,
    component_id text NOT NULL,
    name text NOT NULL,
    vendor text,
    guids text[] NOT NULL,
    needs_guids text[] NOT NULL DEFAULT '{}',
    version text NOT NULL,
    version_format text NOT NULL,
    protocol text,
    urgency text,
    released_at timestamptz,
    notes text,
    issues text[] NOT NULL DEFAULT '{}',
    requires text[] NOT NULL DEFAULT '{}',
    url text,
    cab_digest text NOT NULL,
    size bigint NOT NULL,
    source text NOT NULL DEFAULT 'lvfs',
    listed boolean NOT NULL DEFAULT true,
    first_seen timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    file_sha256 text,
    fetched_at timestamptz,
    fetch_error text,
    PRIMARY KEY (tenant_id, release_id),
    CONSTRAINT firmware_releases_id_check CHECK (length(release_id) BETWEEN 1 AND 200),
    CONSTRAINT firmware_releases_guids_check CHECK (cardinality(guids) BETWEEN 1 AND 200),
    CONSTRAINT firmware_releases_digest_check CHECK (cab_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT firmware_releases_size_check CHECK (size > 0),
    CONSTRAINT firmware_releases_source_check CHECK (source IN ('lvfs', 'upload'))
);
CREATE INDEX firmware_releases_guids ON firmware_releases USING gin (guids);

CREATE TABLE firmware_catalog_status (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (id),
    checked_at timestamptz,
    ok_at timestamptz,
    newest_release_at timestamptz,
    components integer NOT NULL DEFAULT 0,
    signer text,
    error text,
    downloads_day date,
    downloads integer NOT NULL DEFAULT 0
);

ALTER TABLE update_approvals ADD COLUMN from_versions text[];
ALTER TABLE update_approvals DROP CONSTRAINT update_approvals_item_kind_check;
ALTER TABLE update_approvals ADD CONSTRAINT update_approvals_item_kind_check
    CHECK (item_kind IN ('os_update', 'app_version', 'driver', 'firmware'));
ALTER TABLE update_approvals DROP CONSTRAINT update_approvals_action_check;
ALTER TABLE update_approvals ADD CONSTRAINT update_approvals_action_check
    CHECK (action IN ('install', 'optional', 'uninstall')
           OR (action = 'downgrade' AND item_kind = 'firmware'
               AND coalesce(cardinality(from_versions), 0) BETWEEN 1 AND 100));

ALTER TABLE firmware_lookups ENABLE ROW LEVEL SECURITY;
ALTER TABLE firmware_lookups FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON firmware_lookups
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

ALTER TABLE firmware_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE firmware_releases FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON firmware_releases
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

ALTER TABLE firmware_catalog_status ENABLE ROW LEVEL SECURITY;
ALTER TABLE firmware_catalog_status FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON firmware_catalog_status
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON firmware_lookups, firmware_releases, firmware_catalog_status TO mdm_app;
    END IF;
END
$$;
