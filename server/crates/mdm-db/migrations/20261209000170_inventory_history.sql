-- Inventory history (docs/contracts/v1.md §44; PLAN.md "Device inventory and change history").
-- Expand only.

-- Every changed section's full value, so a device's inventory on any past date is exact
-- (the as-of view). Pruned by the nightly cleanup after `inventory.retention_days`, always
-- keeping the newest version older than the limit.
CREATE TABLE inventory_section_versions (
    id           bigserial PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    device_id    uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    section      text NOT NULL,
    data         jsonb NOT NULL,
    sha256       text NOT NULL,
    observed_at  timestamptz NOT NULL,     -- device time
    received_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX inventory_section_versions_asof_idx
    ON inventory_section_versions (device_id, section, received_at DESC, id DESC);

-- The current copies become each section's first version (as-of answers start here).
INSERT INTO inventory_section_versions (tenant_id, device_id, section, data, sha256, observed_at, received_at)
SELECT d.tenant_id, i.device_id, i.section, i.data, i.sha256, i.observed_at, i.updated_at
  FROM device_inventory i JOIN devices d ON d.id = i.device_id;

-- Hardware components (memory modules, disks, monitors, batteries, GPUs, TPM, adapters).
CREATE TABLE device_hardware (
    id          bigserial PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    device_id   uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    kind        text NOT NULL,
    identity    text NOT NULL,
    slot        text,
    model       text,
    serial      text,
    capacity    bigint,
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    removed_at  timestamptz
);

CREATE UNIQUE INDEX device_hardware_present_idx
    ON device_hardware (device_id, identity) WHERE removed_at IS NULL;
CREATE INDEX device_hardware_device_idx ON device_hardware (device_id, kind);

-- Device timeline: audit rows about one device.
CREATE INDEX audit_log_target_idx ON audit_log (tenant_id, target, id DESC);
-- Timeline paging by received time.
CREATE INDEX inventory_changes_received_idx ON inventory_changes (device_id, received_at DESC);

-- Row-level security like every tenant table (migration 20261205000900_row_level_security).
ALTER TABLE inventory_section_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventory_section_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON inventory_section_versions USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
);

-- Row-level security like every tenant table (migration 20261205000900_row_level_security).
ALTER TABLE device_hardware ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_hardware FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON device_hardware USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
);
