-- Content store index, app catalog and agent releases (PLAN.md "Offline content",
-- "App lifecycle and internal app store"; README phase 4). Expand-only.

-- Blobs are files named by SHA-256 under MDM_CONTENT_DIR, shared across tenants on disk;
-- this table says which tenant may use which blob.
CREATE TABLE content_blobs (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    sha256      text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size        bigint NOT NULL CHECK (size >= 0),
    media_type  text NOT NULL,
    filename    text,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, sha256)
);

CREATE TABLE apps (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    platform      text NOT NULL CHECK (platform IN ('windows', 'linux', 'android')),
    identifier    text NOT NULL,          -- Android package name, Windows product code, Linux package
    name          text NOT NULL,
    description   text,
    created_by    text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, platform, identifier),
    UNIQUE (tenant_id, id)
);

-- Every uploaded version is kept (insert-only).
CREATE TABLE app_versions (
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    app_id         uuid NOT NULL,
    version_code   bigint NOT NULL,
    version_name   text,
    sha256         text NOT NULL,
    size           bigint NOT NULL,
    signing_cert_sha256 text,             -- Android: first signing certificate
    min_sdk        integer,
    metadata       jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_by     text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, app_id, version_code),
    FOREIGN KEY (tenant_id, app_id) REFERENCES apps (tenant_id, id),
    FOREIGN KEY (tenant_id, sha256) REFERENCES content_blobs (tenant_id, sha256)
);

CREATE TRIGGER app_versions_append_only BEFORE UPDATE OR DELETE ON app_versions
    FOR EACH ROW EXECUTE FUNCTION mdm_refuse_change();

-- The agent build devices download at enrollment (QR provisioning, one-liners).
CREATE TABLE agent_releases (
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    platform       text NOT NULL CHECK (platform IN ('windows', 'linux', 'android')),
    flavour        text NOT NULL DEFAULT 'offline',
    version        text NOT NULL,
    sha256         text NOT NULL,
    signature_checksum text,              -- Android: base64url SHA-256 of the signing cert, for the QR
    is_current     boolean NOT NULL DEFAULT false,
    created_by     text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, platform, flavour, version),
    FOREIGN KEY (tenant_id, sha256) REFERENCES content_blobs (tenant_id, sha256)
);

CREATE UNIQUE INDEX agent_releases_one_current ON agent_releases (tenant_id, platform, flavour) WHERE is_current;

-- QR provisioning extras on enrollment tokens (PLAN.md "QR provisioning").
ALTER TABLE enrollment_tokens
    ADD COLUMN management_mode text,
    ADD COLUMN wifi_ssid text;
