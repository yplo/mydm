-- Apps found on devices, linked to feed packages (PLAN.md, "Installed apps linked to feed
-- packages"). Expand-only: two new tables.

-- An installed app (as the inventory names it: platform + app_key) linked to a tracked app.
-- Several installed entries may link to one tracked app (x86 and x64); one entry links once.
CREATE TABLE app_inventory_links (
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    platform    text NOT NULL,
    app_key     text NOT NULL CHECK (length(app_key) BETWEEN 1 AND 300),
    source_id   uuid NOT NULL REFERENCES app_sources (id) ON DELETE CASCADE,
    -- What the inventory called it when linked (shown, and used to recognise it on devices).
    name        text NOT NULL,
    publisher   text,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, platform, app_key)
);
CREATE INDEX app_inventory_links_source ON app_inventory_links (tenant_id, source_id);

-- Package searches mdm-api asks staging to run (only staging may reach the feeds). Staging
-- answers on its next round, woken by NOTIFY mdm_feed_lookup.
CREATE TABLE feed_lookups (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    query         text NOT NULL CHECK (length(query) BETWEEN 1 AND 100),
    publisher     text,
    platform      text,
    app_key       text,
    status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done', 'failed')),
    -- [{feed_id, feed_name, feed_kind, id, name, latest_version, publisher, description, score}]
    results       jsonb,
    error         text,
    requested_by  text NOT NULL,
    requested_at  timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz
);
CREATE INDEX feed_lookups_pending ON feed_lookups (tenant_id, requested_at) WHERE status = 'pending';
