-- Erasing Windows and Linux devices (docs/contracts/v1.md §53). One row per device whose erase
-- began: `back_at` is set when the device calls in again afterwards, so the erase didn't finish.
-- A replacement may name the boot profile its old Linux computer is reinstalled with. Expand-only.
CREATE TABLE device_erases (
    device_id uuid PRIMARY KEY REFERENCES devices (id),
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    command_id uuid NOT NULL,
    how text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    back_at timestamptz
);

ALTER TABLE device_replacements ADD COLUMN erase_profile_id uuid REFERENCES boot_profiles (id);

ALTER TABLE device_erases ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_erases FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON device_erases
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON device_erases TO mdm_app;
    END IF;
END
$$;
