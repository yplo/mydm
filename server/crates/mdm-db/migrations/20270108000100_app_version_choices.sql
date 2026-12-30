-- What a policy does with an older version, a newer version and an uninstalled copy of an app
-- (docs/design/app-version-choices.md): remembered for an app that waits for its first approved
-- version. Expand-only; the adds that wait already keep their mode's defaults.
ALTER TABLE app_policy_adds
    ADD COLUMN IF NOT EXISTS choices jsonb NOT NULL DEFAULT '{}'::jsonb;
