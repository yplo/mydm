-- Phase 1 core schema: tenants, device groups, enrollment, devices,
-- inventory (current copy + append-only change log) and the audit log.
-- See PLAN.md "Database structure" and "Device inventory and change history".
--
-- Every table carries tenant_id (directly or through devices). Row-level
-- security policies are added together with per-service database roles.

CREATE TABLE tenants (
    id          uuid PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    created_at  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO tenants (id, name) VALUES ('00000000-0000-0000-0000-000000000001', 'default');

CREATE TABLE device_groups (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    name        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE TABLE enrollment_tokens (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    token_hash       text NOT NULL UNIQUE,
    description      text,
    platform         text CHECK (platform IN ('windows', 'linux', 'android')),
    device_group_id  uuid REFERENCES device_groups (id),
    max_uses         integer NOT NULL DEFAULT 1 CHECK (max_uses > 0),
    use_count        integer NOT NULL DEFAULT 0 CHECK (use_count >= 0),
    expires_at       timestamptz NOT NULL,
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    used_at          timestamptz,
    revoked_at       timestamptz
);

CREATE INDEX enrollment_tokens_tenant_idx ON enrollment_tokens (tenant_id, created_at DESC);

CREATE TABLE devices (
    id                   uuid PRIMARY KEY,           -- UUIDv7: ordered by enrollment time
    tenant_id            uuid NOT NULL REFERENCES tenants (id),
    platform             text NOT NULL CHECK (platform IN ('windows', 'linux', 'android')),
    status               text NOT NULL DEFAULT 'active'
                           CHECK (status IN ('pending', 'active', 'lost', 'retired')),
    hostname             text,
    serial               text,
    os_version           text,
    agent_version        text,
    device_group_id      uuid REFERENCES device_groups (id),
    enrollment_token_id  uuid REFERENCES enrollment_tokens (id),
    -- Interim bearer credential, stored as a versioned hash (`s1$<sha256>`).
    -- Replaced by cert_fingerprint once mdm-pki issues device certificates.
    -- Rotation keeps the previous credential valid for a grace period, or
    -- until the device first uses the new one.
    credential_hash                text UNIQUE,
    previous_credential_hash       text UNIQUE,
    previous_credential_expires_at timestamptz,
    credential_rotated_at          timestamptz,
    cert_fingerprint     text UNIQUE,
    enrollment_detected  jsonb,                     -- platform/distro the install script detected
    enrolled_at          timestamptz NOT NULL DEFAULT now(),
    last_seen            timestamptz
);

CREATE INDEX devices_tenant_idx ON devices (tenant_id, id);
CREATE INDEX devices_serial_idx ON devices (tenant_id, serial) WHERE serial IS NOT NULL;

-- Current copy: one row per device per section.
CREATE TABLE device_inventory (
    device_id    uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    section      text NOT NULL,
    data         jsonb NOT NULL,
    sha256       text NOT NULL,
    observed_at  timestamptz NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, section)
);

-- Current copy of installed apps, one row per app.
CREATE TABLE device_apps (
    device_id   uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    app_key     text NOT NULL,
    name        text NOT NULL,
    version     text,
    publisher   text,
    source      text,
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    PRIMARY KEY (device_id, app_key)
);

CREATE INDEX device_apps_key_idx ON device_apps (app_key, version);

-- Append-only change log. Monthly partitioning and retention come with the
-- storage-limits work; the columns already match it.
CREATE TABLE inventory_changes (
    id           bigserial PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    device_id    uuid NOT NULL REFERENCES devices (id),
    section      text NOT NULL,
    item         text NOT NULL,
    change       text NOT NULL CHECK (change IN ('added', 'removed', 'changed')),
    old_value    jsonb,
    new_value    jsonb,
    observed_at  timestamptz NOT NULL,    -- device time
    received_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX inventory_changes_device_idx ON inventory_changes (device_id, id DESC);
CREATE INDEX inventory_changes_item_idx ON inventory_changes (tenant_id, section, item, observed_at);

-- Hash-chained audit log: hash = sha256(canonical JSON of the entry incl.
-- prev_hash). hash_version names the hashing scheme, so it can be rolled:
-- new entries use the new scheme and the chain check handles each version.
CREATE TABLE audit_log (
    id         bigserial PRIMARY KEY,
    hash_version smallint NOT NULL DEFAULT 1,
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    at         timestamptz NOT NULL,
    actor      text NOT NULL,
    action     text NOT NULL,
    target     text NOT NULL,
    detail     jsonb NOT NULL DEFAULT '{}'::jsonb,
    prev_hash  text,
    hash       text NOT NULL UNIQUE
);

CREATE INDEX audit_log_tenant_idx ON audit_log (tenant_id, id);

-- Key inventory (PLAN.md, "Key inventory and rotation"). Every key has a
-- version and a kid; rotation is staged next -> active -> retiring -> retired,
-- with revoked as the emergency path. Private halves never sit here: key_ref
-- names where the owning service (mdm-signer, mdm-pki) or the offline
-- ceremony keeps them.
CREATE TABLE signing_keys (
    id                 uuid PRIMARY KEY,
    tenant_id          uuid NOT NULL REFERENCES tenants (id),
    role               text NOT NULL CHECK (role IN ('trust_root', 'policy', 'command', 'release')),
    version            integer NOT NULL CHECK (version > 0),
    kid                text NOT NULL,
    algorithm          text NOT NULL DEFAULT 'ed25519',
    public_key         text NOT NULL,                 -- base64
    key_ref            text,                          -- e.g. pkcs11:slot=1 or offline:token-a
    status             text NOT NULL DEFAULT 'next'
                         CHECK (status IN ('next', 'active', 'retiring', 'retired', 'revoked')),
    valid_from         timestamptz NOT NULL,
    valid_until        timestamptz NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    activated_at       timestamptz,
    retiring_at        timestamptz,
    retired_at         timestamptz,
    revoked_at         timestamptz,
    revocation_reason  text,
    UNIQUE (tenant_id, kid),
    UNIQUE (tenant_id, role, version)
);

-- At most one active key per tenant and role.
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (tenant_id, role) WHERE status = 'active';

-- Signed, versioned key manifests. Agents refuse a lower version than they hold.
CREATE TABLE key_manifests (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    version     bigint NOT NULL CHECK (version > 0),
    format      text NOT NULL,               -- e.g. key_manifest@1
    body        jsonb NOT NULL,              -- the signed document (RFC 8785 canonical form)
    kid         text NOT NULL,               -- trust-root kid that signed it
    signature   text NOT NULL,               -- base64
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, version)
);

-- Envelope encryption for secrets at rest: data keys wrapped by a versioned
-- key-encryption key, re-wrapped in the background when the KEK rolls.
CREATE TABLE secret_keys (
    id              uuid PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    kid             text NOT NULL,
    purpose         text NOT NULL CHECK (purpose IN ('kek', 'data')),
    algorithm       text NOT NULL,
    wrapped_key     bytea,                   -- NULL for a KEK held outside the database
    wrapped_by_kid  text,                    -- KEK kid that wrapped this data key
    status          text NOT NULL DEFAULT 'active' CHECK (status IN ('next', 'active', 'retiring', 'retired')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    retired_at      timestamptz,
    UNIQUE (tenant_id, kid)
);

-- Append-only tables refuse updates and deletes.
CREATE FUNCTION mdm_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$;

CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION mdm_refuse_change();
CREATE TRIGGER inventory_changes_append_only BEFORE UPDATE OR DELETE ON inventory_changes
    FOR EACH ROW EXECUTE FUNCTION mdm_refuse_change();
