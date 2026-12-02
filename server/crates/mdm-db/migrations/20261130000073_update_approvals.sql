-- Approvals with delivery for Windows updates and app versions (PLAN.md, "App and update
-- management in the console"). Read by the WSUS endpoint (`wsus::offers`) and, for app
-- versions, by the rollout. Expand-only; insert-only history: a change revokes the active row and
-- inserts a new one.

CREATE TABLE update_approvals (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    -- os_update: the Microsoft update ID (GUID, lower case); app_version: "<source_id>/<version>".
    item_kind    text NOT NULL CHECK (item_kind IN ('os_update', 'app_version')),
    item_id      text NOT NULL CHECK (length(item_id) BETWEEN 1 AND 200),
    -- NULL = every group.
    group_id     uuid REFERENCES device_groups (id),
    -- install: required, by the deadline if one is set; optional: offered (Windows Update's
    -- optional updates, or the company portal), never forced.
    action       text NOT NULL CHECK (action IN ('install', 'optional')),
    -- auto: WSUS where the item and group can use it, otherwise the agent; wsus: only through
    -- WSUS (the agent leaves it alone); agent: never offered through WSUS.
    route        text NOT NULL DEFAULT 'auto' CHECK (route IN ('auto', 'wsus', 'agent')),
    deadline     timestamptz,
    approved_by  text NOT NULL,
    approved_at  timestamptz NOT NULL DEFAULT now(),
    rule         text,
    revoked_by   text,
    revoked_at   timestamptz
);

-- One active approval per item and group (NULL group counts as one "all groups" value).
CREATE UNIQUE INDEX update_approvals_active
    ON update_approvals (tenant_id, item_kind, item_id, COALESCE(group_id, '00000000-0000-0000-0000-000000000000'::uuid))
    WHERE revoked_at IS NULL;

CREATE INDEX update_approvals_group ON update_approvals (tenant_id, group_id) WHERE revoked_at IS NULL;

-- Only revocation may change a row.
CREATE FUNCTION update_approvals_revoke_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'update_approvals rows are never deleted';
    END IF;
    IF OLD.revoked_at IS NOT NULL
       OR (NEW.id, NEW.tenant_id, NEW.item_kind, NEW.item_id, NEW.group_id, NEW.action, NEW.route,
           NEW.deadline, NEW.approved_by, NEW.approved_at, NEW.rule)
          IS DISTINCT FROM
          (OLD.id, OLD.tenant_id, OLD.item_kind, OLD.item_id, OLD.group_id, OLD.action, OLD.route,
           OLD.deadline, OLD.approved_by, OLD.approved_at, OLD.rule) THEN
        RAISE EXCEPTION 'update_approvals rows can only be revoked';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER update_approvals_revoke_only BEFORE UPDATE OR DELETE ON update_approvals
    FOR EACH ROW EXECUTE FUNCTION update_approvals_revoke_only();
