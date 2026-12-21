-- Blocked driver updates (docs/design/windows-updates-from-the-wsus-catalog.md, "Blocking driver
-- updates"): drivers no device of a group (or of any group) gets, whatever is approved. A row with
-- neither class, provider nor update ID blocks every driver. `for_block` marks a group's Drivers
-- policy that exists only because of a block, so lifting the last block lets Windows Update
-- install drivers again there. Expand-only.
CREATE TABLE driver_blocks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    device_group_id uuid REFERENCES device_groups (id),
    driver_class text,
    provider text,
    update_id text,
    reason text,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT driver_blocks_one_kind
        CHECK (update_id IS NULL OR (driver_class IS NULL AND provider IS NULL))
);
CREATE UNIQUE INDEX driver_blocks_once ON driver_blocks
    (tenant_id, coalesce(device_group_id, '00000000-0000-0000-0000-000000000000'::uuid),
     lower(coalesce(driver_class, '')), lower(coalesce(provider, '')), coalesce(update_id, ''));

ALTER TABLE driver_managed_policies ADD COLUMN for_block boolean NOT NULL DEFAULT false;

ALTER TABLE driver_blocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE driver_blocks FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON driver_blocks
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON driver_blocks TO mdm_app;
    END IF;
END
$$;
