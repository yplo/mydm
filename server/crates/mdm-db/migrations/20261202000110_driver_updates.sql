-- Driver updates delivered from the MDM's cache (PLAN.md, "Driver updates from Windows Update").
-- Devices never contact Microsoft for drivers: staging looks up the fleet's hardware IDs in the
-- Microsoft Update Catalog (metadata only), admins approve per group, staging downloads only
-- approved drivers into the content store, and a managed policy per group carries them.

-- Approvals: drivers join Windows updates and app versions (expand only).
ALTER TABLE update_approvals DROP CONSTRAINT IF EXISTS update_approvals_item_kind_check;
ALTER TABLE update_approvals ADD CONSTRAINT update_approvals_item_kind_check
    CHECK (item_kind IN ('os_update', 'app_version', 'driver'));

-- One catalog lookup per hardware ID the fleet reports (staging's work list and its results).
CREATE TABLE driver_lookups (
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    hardware_id  text NOT NULL CHECK (length(hardware_id) BETWEEN 3 AND 400),
    first_seen   timestamptz NOT NULL DEFAULT now(),
    checked_at   timestamptz,
    found        integer NOT NULL DEFAULT 0,
    error        text,
    PRIMARY KEY (tenant_id, hardware_id)
);

-- Candidate drivers from the catalog (one row per catalog update ID), and the cached file once an
-- approved driver was fetched.
CREATE TABLE driver_updates (
    tenant_id          uuid NOT NULL REFERENCES tenants (id),
    update_id          text NOT NULL CHECK (update_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    title              text NOT NULL,
    driver_class       text,
    provider           text,
    company            text,
    manufacturer       text,
    version            text,
    version_date       date,
    last_modified      date,
    architectures      text[] NOT NULL DEFAULT '{}',
    products           text[] NOT NULL DEFAULT '{}',
    hardware_ids       text[] NOT NULL DEFAULT '{}',
    restart_behavior   text,
    user_input         boolean,
    size               bigint,
    found_for          text NOT NULL,
    found_at           timestamptz NOT NULL DEFAULT now(),
    checked_at         timestamptz NOT NULL DEFAULT now(),
    -- The cached file (staging, after approval).
    file_url           text,
    file_sha1          text CHECK (file_sha1 ~ '^[0-9a-f]{40}$'),
    file_sha256        text CHECK (file_sha256 ~ '^[0-9a-f]{64}$'),
    file_size          bigint,
    fetched_at         timestamptz,
    fetch_error        text,
    PRIMARY KEY (tenant_id, update_id)
);

CREATE INDEX driver_updates_hwids ON driver_updates USING gin (hardware_ids);

-- The managed policy per device group that carries the group's approved drivers
-- (`Drivers: <group>`, one `windows.driver_updates@1` setting).
CREATE TABLE driver_managed_policies (
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    device_group_id  uuid NOT NULL REFERENCES device_groups (id),
    policy_id        uuid NOT NULL REFERENCES policies (id),
    value            jsonb,
    PRIMARY KEY (tenant_id, device_group_id),
    UNIQUE (policy_id)
);
