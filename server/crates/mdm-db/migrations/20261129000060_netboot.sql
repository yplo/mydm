-- Network boot installs and recovery (PLAN.md "Network boot installs and recovery (PXE)";
-- README phase 15). Expand-only: new tables, and nullable columns on enrollment_tokens.

-- Vendor installation media in the content store (an ISO), indexed by the server.
CREATE TABLE boot_images (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    name         text NOT NULL,
    os_family    text NOT NULL,                 -- ubuntu | rocky | debian | windows | other
    version      text,
    sha256       text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size         bigint NOT NULL,
    -- Paths inside the ISO; defaults per OS family when null.
    kernel_path  text,
    initrd_path  text,
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    retired_at   timestamptz,
    UNIQUE (tenant_id, id)
);

-- What to install and where the device enrolls (`boot_profile@1` in `settings`).
CREATE TABLE boot_profiles (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    name             text NOT NULL,
    image_id         uuid NOT NULL REFERENCES boot_images (id),
    device_group_id  uuid REFERENCES device_groups (id),
    format           text NOT NULL DEFAULT 'boot_profile@1',
    settings         jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    retired_at       timestamptz,
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);

-- Hardware seen at the boot menu or registered in advance. Matched by SMBIOS UUID, then a
-- meaningful serial, then MAC.
CREATE TABLE boot_hosts (
    id                    uuid PRIMARY KEY,
    tenant_id             uuid NOT NULL REFERENCES tenants (id),
    smbios_uuid           text,
    serial                text,
    macs                  text[] NOT NULL DEFAULT '{}',
    manufacturer          text,
    product               text,
    asset_tag             text,
    arch                  text,
    platform              text,                 -- iPXE ${platform}: pcbios | efi
    registered            boolean NOT NULL DEFAULT false,
    profile_id            uuid REFERENCES boot_profiles (id),
    hostname              text,
    device_id             uuid REFERENCES devices (id),
    -- Armed reinstall: the next boot installs with this profile (single use).
    reinstall_profile_id  uuid REFERENCES boot_profiles (id),
    reinstall_until       timestamptz,
    reinstall_by          text,
    last_boot_at          timestamptz,
    last_ip               text,
    created_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX boot_hosts_uuid_idx ON boot_hosts (tenant_id, smbios_uuid) WHERE smbios_uuid IS NOT NULL;
CREATE INDEX boot_hosts_serial_idx ON boot_hosts (tenant_id, serial) WHERE serial IS NOT NULL;
CREATE INDEX boot_hosts_macs_idx ON boot_hosts USING gin (macs);

-- A machine waiting at the menu for an admin to approve it.
CREATE TABLE boot_pairings (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    host_id      uuid NOT NULL REFERENCES boot_hosts (id),
    key_hash     text NOT NULL UNIQUE,          -- the polling URL's secret, hashed
    number       text NOT NULL,                 -- shown on screen; not a secret
    kind         text NOT NULL CHECK (kind IN ('new', 'reinstall')),
    client_ip    text NOT NULL,
    status       text NOT NULL DEFAULT 'waiting'
                   CHECK (status IN ('waiting', 'approved', 'rejected', 'expired', 'used')),
    profile_id   uuid REFERENCES boot_profiles (id),
    hostname     text,
    decided_by   text,
    decided_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX boot_pairings_tenant_idx ON boot_pairings (tenant_id, status, created_at DESC);

-- Enrolment codes typed at the boot menu.
CREATE TABLE boot_codes (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    code_hash    text NOT NULL UNIQUE,
    description  text,
    profile_id   uuid NOT NULL REFERENCES boot_profiles (id),
    max_uses     integer NOT NULL CHECK (max_uses > 0),
    use_count    integer NOT NULL DEFAULT 0,
    expires_at   timestamptz NOT NULL,
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    revoked_at   timestamptz
);

-- One install, from the menu decision to the first compliance report.
CREATE TABLE boot_sessions (
    id                    uuid PRIMARY KEY,
    tenant_id             uuid NOT NULL REFERENCES tenants (id),
    host_id               uuid NOT NULL REFERENCES boot_hosts (id),
    profile_id            uuid NOT NULL REFERENCES boot_profiles (id),
    image_id              uuid NOT NULL REFERENCES boot_images (id),
    image_sha256          text NOT NULL,
    kind                  text NOT NULL CHECK (kind IN ('install', 'recover')),
    started_via           text NOT NULL,        -- armed | registered | pairing | code
    approved_by           text,
    key_hash              text NOT NULL UNIQUE, -- the session URL's secret, hashed
    client_ip             text NOT NULL,
    hostname              text,
    device_group_id       uuid REFERENCES device_groups (id),
    replaces_device_id    uuid REFERENCES devices (id),
    enrollment_token_id   uuid REFERENCES enrollment_tokens (id),
    device_id             uuid REFERENCES devices (id),
    status                text NOT NULL DEFAULT 'approved'
                            CHECK (status IN ('approved', 'installing', 'first_boot', 'enrolled',
                                              'compliant', 'failed', 'expired', 'cancelled')),
    fetches               integer NOT NULL DEFAULT 0,
    last_message          text,
    created_at            timestamptz NOT NULL DEFAULT now(),
    expires_at            timestamptz NOT NULL,
    finished_at           timestamptz
);
CREATE INDEX boot_sessions_tenant_idx ON boot_sessions (tenant_id, created_at DESC);

-- Insert-only progress from the installers.
CREATE TABLE boot_session_events (
    id          bigserial PRIMARY KEY,
    session_id  uuid NOT NULL REFERENCES boot_sessions (id),
    at          timestamptz NOT NULL DEFAULT now(),
    kind        text NOT NULL,
    message     text,
    data        jsonb
);
CREATE INDEX boot_session_events_idx ON boot_session_events (session_id, id);

-- Tokens made for a network install: bound to the session's hardware, and naming the device a
-- recovery replaces. Null for every other token, so existing enrollments are unchanged.
ALTER TABLE enrollment_tokens
    ADD COLUMN boot_session_id     uuid REFERENCES boot_sessions (id),
    ADD COLUMN bound_serial        text,
    ADD COLUMN replaces_device_id  uuid REFERENCES devices (id);
