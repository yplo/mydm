-- Phase 1: online signing key material, policies, group manifests,
-- commands, compliance reports and offline secrets.
-- See docs/contracts/v1.md §3-7, PLAN.md "Policy model" and
-- "Key inventory and rotation". Expand-only.

-- Private halves of ONLINE signing keys (policy, command), wrapped by a
-- versioned key-encryption key. Trust-root and release keys never appear
-- here: they stay offline (mdm-keytool). Interim: read in-process by the API
-- service until mdm-signer owns this table behind its own socket and role.
CREATE TABLE signing_key_material (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    kid         text NOT NULL,
    kek_kid     text NOT NULL,
    wrapped     text NOT NULL,             -- base64url(nonce || ciphertext)
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, kid),
    FOREIGN KEY (tenant_id, kid) REFERENCES signing_keys (tenant_id, kid)
);

CREATE TABLE policies (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    name         text NOT NULL,
    description  text,
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);

-- Published versions: immutable, signed once.
CREATE TABLE policy_versions (
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    policy_id     uuid NOT NULL,
    version       bigint NOT NULL CHECK (version > 0),
    payload_sha256 text NOT NULL,
    envelope      jsonb NOT NULL,          -- envelope@1 as served to devices
    kid           text NOT NULL,
    published_by  text NOT NULL,
    published_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, policy_id, version),
    FOREIGN KEY (tenant_id, policy_id) REFERENCES policies (tenant_id, id)
);

-- Current assignment of policy versions to device groups (one row per pair).
CREATE TABLE group_policy_assignments (
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    group_id   uuid NOT NULL REFERENCES device_groups (id),
    policy_id  uuid NOT NULL,
    version    bigint NOT NULL,
    priority   integer NOT NULL,
    PRIMARY KEY (tenant_id, group_id, policy_id),
    FOREIGN KEY (tenant_id, policy_id, version) REFERENCES policy_versions (tenant_id, policy_id, version)
);

-- Signed group manifests, one per revision; devices get the latest.
CREATE TABLE group_manifests (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    group_id    uuid NOT NULL REFERENCES device_groups (id),
    revision    bigint NOT NULL CHECK (revision > 0),
    envelope    jsonb NOT NULL,
    kid         text NOT NULL,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, group_id, revision)
);

-- Per-device command outbox. Envelope is signed when the command is created.
CREATE TABLE device_commands (
    id             uuid PRIMARY KEY,         -- command_id inside the envelope
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    device_id      uuid NOT NULL REFERENCES devices (id),
    type           text NOT NULL,
    params         jsonb NOT NULL DEFAULT '{}'::jsonb,
    envelope       jsonb NOT NULL,
    kid            text NOT NULL,
    issued_at      timestamptz NOT NULL,
    expires_at     timestamptz NOT NULL,
    created_by     text NOT NULL,
    status         text NOT NULL DEFAULT 'queued'
                     CHECK (status IN ('queued', 'pending', 'done', 'failed', 'rejected', 'unsupported', 'unknown', 'expired')),
    result_detail  text,
    result_at      timestamptz,
    acked_at       timestamptz
);

CREATE INDEX device_commands_outbox_idx ON device_commands (device_id, issued_at)
    WHERE status IN ('queued', 'pending');

-- Compliance reports: append-only.
CREATE TABLE device_reports (
    id                    bigserial PRIMARY KEY,
    tenant_id             uuid NOT NULL REFERENCES tenants (id),
    device_id             uuid NOT NULL REFERENCES devices (id),
    observed_at           timestamptz NOT NULL,
    received_at           timestamptz NOT NULL DEFAULT now(),
    merged_policy_sha256  text,
    settings              jsonb NOT NULL DEFAULT '[]'::jsonb,
    events                jsonb NOT NULL DEFAULT '[]'::jsonb
);

CREATE INDEX device_reports_device_idx ON device_reports (device_id, id DESC);

CREATE TRIGGER device_reports_append_only BEFORE UPDATE OR DELETE ON device_reports
    FOR EACH ROW EXECUTE FUNCTION mdm_refuse_change();

-- Current per-device state (one row per device, by upsert) and secrets.
ALTER TABLE devices
    ADD COLUMN management_mode       text,
    ADD COLUMN merged_policy_sha256  text,
    ADD COLUMN compliance            text,
    ADD COLUMN last_report_at        timestamptz,
    ADD COLUMN offline_secret_enc    text,     -- <kek_kid>$<base64url(nonce||ct)>
    ADD COLUMN offline_secret_prev_enc text,
    ADD COLUMN offline_secret_rotated_at timestamptz;
