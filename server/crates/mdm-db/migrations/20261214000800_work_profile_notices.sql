-- Work profile notices (docs/design/android-work-profile-follow-ups.md, parts 1 and 3): the personal
-- side of a work-profile phone tells the server that work apps were turned off or on, or that the
-- profile was removed, with a key that can do nothing else. Expand-only.
ALTER TABLE devices ADD COLUMN work_off_since timestamptz;
-- Set when a notice retired the device; a later sync of the work side is then audited as disputed.
ALTER TABLE devices ADD COLUMN work_profile_removed_at timestamptz;
ALTER TABLE devices ADD COLUMN work_profile_removal_disputed_at timestamptz;
-- A personal phone silent longer than devices.byod_removed_after_days (part 3, not told).
ALTER TABLE devices ADD COLUMN work_profile_likely_removed_at timestamptz;

CREATE TABLE work_profile_notice_keys (
    tenant_id   uuid NOT NULL REFERENCES tenants(id),
    device_id   uuid NOT NULL REFERENCES devices(id),
    kid         integer NOT NULL CHECK (kid > 0),
    -- mdm_core::secrets::hash_secret of the key (scheme-prefixed); the key itself is never stored.
    key_hash    text NOT NULL UNIQUE,
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    PRIMARY KEY (device_id, kid)
);
CREATE INDEX work_profile_notice_keys_tenant ON work_profile_notice_keys (tenant_id);

ALTER TABLE work_profile_notice_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_profile_notice_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON work_profile_notice_keys
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON work_profile_notice_keys TO mdm_app;
    END IF;
END
$$;

-- Enrollment links that need a sign-in (part 5): such a token enrolls only with a sign-in ticket.
ALTER TABLE enrollment_tokens ADD COLUMN require_signin boolean NOT NULL DEFAULT false;
