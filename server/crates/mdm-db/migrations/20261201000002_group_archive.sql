-- Deleting device groups (TODO "Test runs clean up after themselves"; PLAN.md "Device groups"):
-- a deleted group is archived, not removed, because signed manifests, rollouts, approvals and
-- retired devices keep pointing at it. Its name is freed by renaming it on deletion, so the
-- existing UNIQUE (tenant_id, name) stays as it is for older releases. Expand only.
ALTER TABLE device_groups ADD COLUMN deleted_at timestamptz;
ALTER TABLE device_groups ADD COLUMN deleted_by text;
