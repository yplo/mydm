-- Upstream app updates: feeds, tracked apps, versions in quarantine, per-group rollout rules
-- (PLAN.md "Upstream updates: quarantine, then automatic or manual approval"). Expand-only.

-- Configured feeds. Credentials are sealed under the KEK (`<kek_kid>$…`); the previous value
-- is kept while a change is in progress and tried on 401/403.
CREATE TABLE app_feeds (
    id                  uuid PRIMARY KEY,
    tenant_id           uuid NOT NULL REFERENCES tenants (id),
    name                text NOT NULL,
    kind                text NOT NULL,          -- nuget_v2, nuget_v3, winget_github, winget_rest
    url                 text NOT NULL,
    options             jsonb NOT NULL DEFAULT '{}'::jsonb,
    credential_enc      text,
    credential_prev_enc text,
    poll_minutes        integer NOT NULL DEFAULT 360 CHECK (poll_minutes BETWEEN 15 AND 10080),
    trust_dates         boolean NOT NULL DEFAULT true,
    enabled             boolean NOT NULL DEFAULT true,
    created_by          text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);

-- A catalog app linked to one package on one feed.
CREATE TABLE app_sources (
    id                  uuid PRIMARY KEY,
    tenant_id           uuid NOT NULL REFERENCES tenants (id),
    feed_id             uuid NOT NULL,
    package_id          text NOT NULL,
    app_id              uuid NOT NULL,          -- catalog app (apps.id); policies name it in mdm.app_id
    approval            text NOT NULL DEFAULT 'manual' CHECK (approval IN ('manual', 'automatic')),
    quarantine_days     integer NOT NULL DEFAULT 7 CHECK (quarantine_days BETWEEN 0 AND 90),
    min_watch_hours     integer NOT NULL DEFAULT 24 CHECK (min_watch_hours BETWEEN 0 AND 720),
    include_prerelease  boolean NOT NULL DEFAULT false,
    prefs               jsonb NOT NULL DEFAULT '{}'::jsonb,   -- architectures, allow_user_scope
    keep_versions       integer NOT NULL DEFAULT 20 CHECK (keep_versions BETWEEN 1 AND 200),
    baseline_done       boolean NOT NULL DEFAULT false,
    halted_reason       text,                   -- set when an approved version is withdrawn upstream
    halted_at           timestamptz,
    last_poll_at        timestamptz,
    last_error          text,
    created_by          text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, feed_id, package_id),
    UNIQUE (tenant_id, app_id),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, feed_id) REFERENCES app_feeds (tenant_id, id),
    FOREIGN KEY (tenant_id, app_id) REFERENCES apps (tenant_id, id)
);

-- Every version staging has seen. Status changes are audited.
CREATE TABLE app_upstream_versions (
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    source_id       uuid NOT NULL,
    version         text NOT NULL,
    published_at    timestamptz,
    first_seen_at   timestamptz NOT NULL DEFAULT now(),
    baseline        boolean NOT NULL DEFAULT false,
    listed          boolean NOT NULL DEFAULT true,
    moderated_ok    boolean,
    prerelease      boolean NOT NULL DEFAULT false,
    last_checked_at timestamptz NOT NULL DEFAULT now(),
    status          text NOT NULL DEFAULT 'quarantined'
                      CHECK (status IN ('quarantined', 'ready', 'approved', 'rejected', 'withdrawn', 'needs_review')),
    status_reason   text,
    ready_at        timestamptz,
    converted_at    timestamptz,
    convert_error   text,
    review          jsonb NOT NULL DEFAULT '[]'::jsonb,       -- reasons for manual review
    resolved        jsonb,                                    -- mdm_feeds::Resolved (script, metadata)
    setting         jsonb,                                    -- desktop.applications@1 value
    sha256          text,
    size            bigint,
    approved_by     text,
    approved_at     timestamptz,
    approval_rule   text,
    PRIMARY KEY (tenant_id, source_id, version),
    FOREIGN KEY (tenant_id, source_id) REFERENCES app_sources (tenant_id, id),
    FOREIGN KEY (tenant_id, sha256) REFERENCES content_blobs (tenant_id, sha256)
);

CREATE INDEX app_upstream_versions_open ON app_upstream_versions (tenant_id, status)
    WHERE status IN ('quarantined', 'ready');

-- Per device group: roll out approved versions automatically (after extra_days) or on a click,
-- or hold on a pinned version. No row = automatic, no extra delay.
CREATE TABLE app_update_rules (
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    source_id       uuid NOT NULL,
    group_id        uuid NOT NULL REFERENCES device_groups (id),
    rollout         text NOT NULL DEFAULT 'automatic' CHECK (rollout IN ('automatic', 'manual')),
    extra_days      integer NOT NULL DEFAULT 0 CHECK (extra_days BETWEEN 0 AND 90),
    pinned_version  text,
    updated_by      text NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, source_id, group_id),
    FOREIGN KEY (tenant_id, source_id) REFERENCES app_sources (tenant_id, id)
);

-- History of what each group was moved to (insert-only).
CREATE TABLE app_rollouts (
    id              bigserial PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES tenants (id),
    source_id       uuid NOT NULL,
    group_id        uuid NOT NULL REFERENCES device_groups (id),
    version         text NOT NULL,
    policy_id       uuid NOT NULL,
    policy_version  bigint NOT NULL,
    rolled_by       text NOT NULL,
    rolled_at       timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, source_id) REFERENCES app_sources (tenant_id, id)
);

CREATE TRIGGER app_rollouts_append_only BEFORE UPDATE OR DELETE ON app_rollouts
    FOR EACH ROW EXECUTE FUNCTION mdm_refuse_change();
