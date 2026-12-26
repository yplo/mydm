-- Tracked apps can follow the setting updates.approval instead of keeping the rule they got when
-- they were added (docs/design/app-lifecycle-and-internal-app-store.md, "Approval rule").
-- `approval` always holds the rule in force, so the previous release reads it as before.
-- Apps tracked before keep their own rule: which of them were given it on purpose isn't known.
ALTER TABLE app_sources
    ADD COLUMN approval_follows boolean NOT NULL DEFAULT false;
