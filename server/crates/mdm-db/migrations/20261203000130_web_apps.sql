-- Web apps as installable apps (docs/contracts/v1.md §28; PLAN.md "Web apps as installable apps").
-- One row per catalogue entry. The id is the web app's app_id, set once and never changed, so a
-- renamed app updates in place on devices. `version` is raised on every change. Deleting archives
-- the row (deleted_at). Icons are content-store blobs listed in `icons`. Expand only.
CREATE TABLE web_apps (
    id                  uuid PRIMARY KEY,
    tenant_id           uuid NOT NULL REFERENCES tenants (id),
    version             bigint NOT NULL DEFAULT 1,
    name                text NOT NULL,
    short_name          text,
    description         text,
    publisher           text,
    category            text,
    start_url           text NOT NULL,
    scope               text NOT NULL,
    display             text NOT NULL DEFAULT 'standalone',
    theme_color         text,
    background_color    text,
    icon_source_sha256  text,
    icons               jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_by          text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    deleted_at          timestamptz,
    deleted_by          text,
    UNIQUE (tenant_id, id)
);
CREATE INDEX web_apps_tenant_name ON web_apps (tenant_id, lower(name)) WHERE deleted_at IS NULL;
