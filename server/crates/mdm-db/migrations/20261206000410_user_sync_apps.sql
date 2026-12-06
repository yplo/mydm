-- Settings sync app definitions uploaded by admins (docs/design/user-settings-sync.md, "Adding
-- apps"). Insert-only: every upload and every removal is a new row; the current definition of
-- an app is its newest row unless that row removes it. Built-in definitions ship with the server
-- and are not stored here; an upload with a built-in's id and a higher version replaces it.
CREATE TABLE user_sync_apps (
    id         bigserial PRIMARY KEY,
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    app_id     text NOT NULL,
    version    integer NOT NULL,
    -- The whole user_sync_app@1 definition; NULL on a removal row.
    definition jsonb,
    removed    boolean NOT NULL DEFAULT false,
    actor      text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX user_sync_apps_current ON user_sync_apps (tenant_id, app_id, id DESC);
