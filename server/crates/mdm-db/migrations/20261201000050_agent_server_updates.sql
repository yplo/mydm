-- Agent and server updates from the console (PLAN.md, "Agent and server updates from the console").
-- Expand only: new tables and one nullable column.

-- The publisher's signed agent index as staging last verified it (one row per tenant).
CREATE TABLE agent_source_state (
    tenant_id     uuid PRIMARY KEY REFERENCES tenants (id),
    url           text NOT NULL,
    serial        bigint,
    kid           text,
    index_json    jsonb,
    checked_at    timestamptz,
    fetched_at    timestamptz,
    error         text,
    -- An admin asked for a check now (staging clears it).
    refresh_requested_at timestamptz
);

-- Every package the index lists, and whether it is in the content store yet.
-- state: available (listed, not downloaded) -> wanted (needed: download it) -> cached | failed.
CREATE TABLE agent_source_packages (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    sha256      text NOT NULL,
    version     text NOT NULL,
    flavour     text NOT NULL,
    size        bigint NOT NULL,
    url         text NOT NULL,
    os          jsonb NOT NULL DEFAULT '[]',
    state       text NOT NULL DEFAULT 'available',
    wanted_by   text,
    wanted_at   timestamptz,
    cached_at   timestamptz,
    error       text,
    attempts    int NOT NULL DEFAULT 0,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, sha256)
);
CREATE INDEX agent_source_packages_state_idx ON agent_source_packages (tenant_id, state);

-- How each device group takes new agent releases (no row = the global settings).
CREATE TABLE agent_update_groups (
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    device_group_id uuid NOT NULL,
    mode            text,            -- automatic | manual | paused; NULL = global setting
    extra_delay_hours int NOT NULL DEFAULT 0,
    pin_version     text,
    updated_by      text NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, device_group_id)
);

-- "Update now": a version sent to a device or a whole group by an admin. Insert-only.
CREATE TABLE agent_update_targets (
    id              uuid PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    version         text NOT NULL,
    device_id       uuid,
    device_group_id uuid,
    created_by      text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CHECK ((device_id IS NULL) <> (device_group_id IS NULL))
);
CREATE INDEX agent_update_targets_device_idx ON agent_update_targets (tenant_id, device_id);
CREATE INDEX agent_update_targets_group_idx ON agent_update_targets (tenant_id, device_group_id);

-- A halted release is offered to no device (already updated devices keep it).
ALTER TABLE signed_agent_releases ADD COLUMN halted_at timestamptz;
ALTER TABLE signed_agent_releases ADD COLUMN halted_by text;

-- Server (container) updates: what an Owner approved, and what the host updater reported.
CREATE TABLE server_update_requests (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    version      text NOT NULL,
    image        text NOT NULL,
    digest       text NOT NULL,
    from_version text NOT NULL,
    -- approved -> started -> done | failed | rolled_back; cancelled before started.
    status       text NOT NULL DEFAULT 'approved',
    message      text,
    automatic    boolean NOT NULL DEFAULT false,
    created_by   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX server_update_requests_tenant_idx ON server_update_requests (tenant_id, created_at DESC);
