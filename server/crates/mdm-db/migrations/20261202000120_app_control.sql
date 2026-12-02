-- Application allow and block lists (PLAN.md, "Application allow and block lists (app control)").
-- Additive only: new tables, nothing existing changes.

-- A list: allow or block, for one platform. Its entries are the editable draft; publishing makes
-- an immutable version that policies refer to.
CREATE TABLE app_lists (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    name         text NOT NULL,
    platform     text NOT NULL CHECK (platform IN ('windows', 'linux', 'android')),
    kind         text NOT NULL CHECK (kind IN ('allow', 'block')),
    description  text,
    -- Automatic approvals: collected into the draft (manual, the default) or published at once.
    publish_mode text NOT NULL DEFAULT 'manual' CHECK (publish_mode IN ('manual', 'auto')),
    -- Look newly approved apps up in the feeds (Chocolatey, winget, apt…) to keep them updated.
    auto_link    boolean NOT NULL DEFAULT true,
    created_at   timestamptz NOT NULL DEFAULT now(),
    created_by   text NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    deleted_at   timestamptz
);
CREATE UNIQUE INDEX app_lists_name_idx ON app_lists (tenant_id, lower(name)) WHERE deleted_at IS NULL;

-- The draft: one row per entry.
CREATE TABLE app_list_entries (
    list_id         uuid NOT NULL REFERENCES app_lists (id),
    id              text NOT NULL,
    name            text NOT NULL,
    action          text NOT NULL CHECK (action IN ('allow', 'block')),
    rule            jsonb NOT NULL,
    app_key         text,
    notify_on_use   boolean NOT NULL DEFAULT false,
    notify_on_block boolean NOT NULL DEFAULT true,
    -- manual, suggestion, inventory, event, request, catalog, auto:<rule>
    source          text NOT NULL DEFAULT 'manual',
    -- Further identities linked to this entry (x86/x64 builds, a renamed file, a new signer).
    links           jsonb NOT NULL DEFAULT '[]',
    -- The tracked feed package that keeps it updated (app_sources.id), if any.
    app_source_id   uuid,
    created_at      timestamptz NOT NULL DEFAULT now(),
    created_by      text NOT NULL,
    PRIMARY KEY (list_id, id)
);

-- Published versions (insert-only). `entries` is exactly what goes into policies.
CREATE TABLE app_list_versions (
    list_id    uuid NOT NULL REFERENCES app_lists (id),
    version    integer NOT NULL,
    entries    jsonb NOT NULL,
    note       text,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL,
    PRIMARY KEY (list_id, version)
);

-- Auto-approve rules of a list (mdm_core::app_control::AutoRule).
CREATE TABLE app_list_rules (
    id         uuid PRIMARY KEY,
    list_id    uuid NOT NULL REFERENCES app_lists (id),
    rule       jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by text NOT NULL
);
CREATE INDEX app_list_rules_list_idx ON app_list_rules (list_id);

-- Approval state per program and list (insert-only history; the newest row is current).
CREATE TABLE app_list_decisions (
    id           bigserial PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    list_id      uuid NOT NULL REFERENCES app_lists (id),
    identity_key text NOT NULL,
    state        text NOT NULL CHECK (state IN ('pending', 'approved', 'blocked', 'ignored')),
    rule         jsonb,
    -- manual, or the auto-approve rule that decided (`auto:publisher`, …)
    via          text NOT NULL,
    decided_by   text NOT NULL,
    at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX app_list_decisions_key_idx ON app_list_decisions (list_id, identity_key, id DESC);

-- What training and audit saw: runs per device, program and day (upserted, counts added).
CREATE TABLE app_control_observations (
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    device_id      uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    day            date NOT NULL,
    identity_key   text NOT NULL,
    program        jsonb NOT NULL,
    runs           bigint NOT NULL DEFAULT 0,
    blocked        bigint NOT NULL DEFAULT 0,
    installed_only boolean NOT NULL DEFAULT false,
    first_seen     timestamptz NOT NULL,
    last_seen      timestamptz NOT NULL,
    PRIMARY KEY (device_id, day, identity_key)
);
CREATE INDEX app_control_observations_key_idx ON app_control_observations (tenant_id, identity_key);
CREATE INDEX app_control_observations_day_idx ON app_control_observations (tenant_id, day);

-- Blocks, would-blocks and watched uses (insert-only; the id is the device's).
CREATE TABLE app_control_events (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    device_id   uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    at          timestamptz NOT NULL,
    kind        text NOT NULL,
    identity_key text NOT NULL,
    program     jsonb NOT NULL,
    entry       text,
    reason      jsonb NOT NULL,
    count       integer NOT NULL DEFAULT 1,
    mode        text NOT NULL,
    user_name   text,
    mechanism   text,
    received_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX app_control_events_device_idx ON app_control_events (tenant_id, device_id, at DESC);
CREATE INDEX app_control_events_at_idx ON app_control_events (tenant_id, at DESC);

-- Per-device training runs started from the console (`app_control_train`).
CREATE TABLE app_control_training (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    device_id   uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    started_at  timestamptz NOT NULL DEFAULT now(),
    until       timestamptz NOT NULL,
    note        text,
    created_by  text NOT NULL,
    command_id  uuid,
    stopped_at  timestamptz,
    stopped_by  text
);
CREATE INDEX app_control_training_device_idx ON app_control_training (tenant_id, device_id, started_at DESC);

-- Users' approval requests from the notification, dialog box or tray (the id is the device's).
CREATE TABLE app_control_requests (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    device_id      uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    requested_at   timestamptz NOT NULL,
    received_at    timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    identity_key   text NOT NULL,
    program        jsonb NOT NULL,
    reason         text,
    minutes        integer NOT NULL,
    user_name      text,
    status         text NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    decided_by     text,
    decided_at     timestamptz,
    decision_note  text,
    until          timestamptz,
    -- approved for this device (`app_control_allow` command), or added to a list
    command_id     uuid,
    list_id        uuid REFERENCES app_lists (id)
);
CREATE INDEX app_control_requests_open_idx ON app_control_requests (tenant_id, status, requested_at DESC);
