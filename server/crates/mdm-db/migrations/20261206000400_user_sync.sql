-- User settings sync, end-to-end encrypted (docs/design/user-settings-sync.md; contract
-- docs/contracts/v1.md §31). The server keeps only ciphertext, sizes and versions: it never holds
-- a key that opens anything here.

-- Which device user an OS account on a device syncs as.
CREATE TABLE user_sync_links (
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    device_id    uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    os_account   text NOT NULL,
    end_user_id  uuid NOT NULL REFERENCES end_users (id) ON DELETE CASCADE,
    -- 'signin' (the account user sign-in made), 'password', 'code' or 'admin:<actor>'.
    linked_by    text NOT NULL,
    linked_at    timestamptz NOT NULL DEFAULT now(),
    last_sync_at timestamptz,
    PRIMARY KEY (device_id, os_account)
);
CREATE INDEX user_sync_links_user ON user_sync_links (tenant_id, end_user_id);

-- One vault per device user. A reset clears the header and the items but keeps the row, so
-- header_version and seq only move forward and a device holding the old vault is refused.
CREATE TABLE user_sync_vaults (
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    end_user_id    uuid PRIMARY KEY REFERENCES end_users (id) ON DELETE CASCADE,
    header         jsonb,
    header_version bigint NOT NULL DEFAULT 0,
    -- Bytes counted against the limits (items and tombstones as stored, plus the header).
    bytes          bigint NOT NULL DEFAULT 0,
    items          integer NOT NULL DEFAULT 0,
    -- Change counter: every stored change takes the next value; pulls page by it.
    seq            bigint NOT NULL DEFAULT 0,
    -- Changes before this were dropped (expired tombstones, a reset): a device whose cursor is
    -- older compares everything.
    complete_since bigint NOT NULL DEFAULT 0,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX user_sync_vaults_tenant ON user_sync_vaults (tenant_id);

-- One row per item, replaced on every change (compare-and-set on version).
CREATE TABLE user_sync_items (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    end_user_id uuid NOT NULL REFERENCES user_sync_vaults (end_user_id) ON DELETE CASCADE,
    item_id     text NOT NULL CHECK (item_id ~ '^[0-9a-f]{64}$'),
    version     bigint NOT NULL,
    ciphertext  bytea NOT NULL,
    size        bigint NOT NULL,
    tombstone   boolean NOT NULL DEFAULT false,
    device_id   uuid,
    seq         bigint NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (end_user_id, item_id)
);
CREATE INDEX user_sync_items_seq ON user_sync_items (end_user_id, seq);
CREATE INDEX user_sync_items_tombstones ON user_sync_items (updated_at) WHERE tombstone;

-- One-time codes an admin gives a person to link an OS account (stored hashed, used once).
CREATE TABLE user_sync_link_codes (
    code_hash   text PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    end_user_id uuid NOT NULL REFERENCES end_users (id) ON DELETE CASCADE,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    used_by_device uuid
);
CREATE INDEX user_sync_link_codes_user ON user_sync_link_codes (tenant_id, end_user_id);

-- Storage limit for people whose devices are in a group (the largest of their groups applies).
CREATE TABLE user_sync_group_limits (
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    device_group_id uuid NOT NULL REFERENCES device_groups (id) ON DELETE CASCADE,
    max_mb          integer NOT NULL CHECK (max_mb >= 0),
    updated_by      text NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, device_group_id)
);

-- One person's own limit, which wins over the group and server values.
ALTER TABLE end_users ADD COLUMN user_sync_max_mb integer CHECK (user_sync_max_mb >= 0);

-- Daily counts per person (items are not audited one by one).
CREATE TABLE user_sync_daily (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    end_user_id uuid NOT NULL REFERENCES end_users (id) ON DELETE CASCADE,
    day         date NOT NULL,
    pushed      integer NOT NULL DEFAULT 0,
    pulled      integer NOT NULL DEFAULT 0,
    conflicts   integer NOT NULL DEFAULT 0,
    refused     integer NOT NULL DEFAULT 0,
    PRIMARY KEY (end_user_id, day)
);
