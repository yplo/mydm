-- Automatic approval rules for Windows updates (PLAN.md, "App and update management in the
-- console"): by classification, severity and product after a delay, or for updates that
-- supersede one already approved. Applied by the engine; every approval it makes is an
-- update_approvals row naming the rule. Expand-only.

CREATE TABLE approval_rules (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    name             text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    enabled          boolean NOT NULL DEFAULT true,
    -- Lower runs first; the first matching rule decides for an update and group.
    priority         integer NOT NULL DEFAULT 100,
    item_kind        text NOT NULL DEFAULT 'os_update' CHECK (item_kind IN ('os_update')),
    -- Empty = any. Classification and product: names or GUIDs as the catalog has them.
    classifications  text[] NOT NULL DEFAULT '{}',
    severities       text[] NOT NULL DEFAULT '{}',
    products         text[] NOT NULL DEFAULT '{}',
    -- Only updates that supersede an update already approved for the same target.
    superseding_only boolean NOT NULL DEFAULT false,
    delay_days       integer NOT NULL DEFAULT 0 CHECK (delay_days BETWEEN 0 AND 365),
    -- What the approval says.
    group_id         uuid REFERENCES device_groups (id),
    action           text NOT NULL DEFAULT 'install' CHECK (action IN ('install', 'optional')),
    route            text NOT NULL DEFAULT 'auto' CHECK (route IN ('auto', 'wsus', 'agent')),
    deadline_days    integer CHECK (deadline_days BETWEEN 0 AND 365),
    created_by       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_by       text NOT NULL,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
