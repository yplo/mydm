-- Global server settings (PLAN.md, Configurable settings -> Global server settings page).
-- Additive only: two new tables and one nullable column.

-- Current value per tenant and key. A key with no row, or a row with neither value nor secret
-- (reset), uses the registry default; the row keeps the version counter across resets.
-- Keys this release doesn't know (written by a newer one) are kept and ignored.
CREATE TABLE server_settings (
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    key            text NOT NULL CHECK (length(key) BETWEEN 1 AND 100),
    value          jsonb,          -- NULL for secret settings, and for both NULL after a reset to the default
    secret_sealed  text,           -- secret settings: `<kek kid>$<sealed>` under the KEK, never returned
    version        integer NOT NULL CHECK (version > 0),
    updated_by     text NOT NULL,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, key),
    CHECK (value IS NULL OR secret_sealed IS NULL)
);

-- Insert-only history. Secret values are never stored here, only that they changed.
CREATE TABLE server_setting_versions (
    id          bigserial PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    key         text NOT NULL,
    version     integer NOT NULL,
    value       jsonb,             -- NULL for a secret or a reset
    secret      boolean NOT NULL DEFAULT false,
    reset       boolean NOT NULL DEFAULT false,
    changed_by  text NOT NULL,
    changed_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, key, version)
);
CREATE INDEX server_setting_versions_key ON server_setting_versions (tenant_id, key, id DESC);

-- Idle timeout for console sessions (`auth.idle_minutes`): last request seen, touched at most once a minute.
ALTER TABLE admin_sessions ADD COLUMN last_seen_at timestamptz;
