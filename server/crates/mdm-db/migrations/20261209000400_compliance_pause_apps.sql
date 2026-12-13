-- Compliance plans can pause work apps on Android (docs/design/compliance-configuration.md):
-- when a plan's pause step ran, so the engine resumes the apps once the device is compliant
-- again, even if the plan changed or was deleted meanwhile.
ALTER TABLE device_noncompliance ADD COLUMN apps_paused_at timestamptz;
