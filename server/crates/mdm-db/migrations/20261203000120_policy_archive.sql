-- Deleting unused policies (TODO "Test runs clean up after themselves"; PLAN.md "Policy model"):
-- a deleted policy is archived, not removed, because signed versions, group manifests, rollouts
-- and reports keep pointing at it. Its name is freed by renaming it on deletion, so the existing
-- UNIQUE (tenant_id, name) stays as it is for older releases. Expand only.
ALTER TABLE policies ADD COLUMN deleted_at timestamptz;
ALTER TABLE policies ADD COLUMN deleted_by text;
