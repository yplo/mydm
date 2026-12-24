-- Icons of installed apps, as devices report them (docs/design/console-look-and-feel-icons-and-
-- layout.md, "Build spec: icons of installed apps"). Expand-only.

-- SHA-256 of the app's icon as the agent worked it out; empty: not reported.
ALTER TABLE device_apps ADD COLUMN icon text;
CREATE INDEX device_apps_icon ON device_apps (icon) WHERE icon IS NOT NULL;

-- One row per icon the server asked for. The pictures stay here and never go into the content
-- store, so no policy, catalog app or App Store can name a picture that a device sent.
CREATE TABLE reported_icons (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    -- SHA-256 of the picture as the device has it.
    icon text NOT NULL CHECK (icon ~ '^[0-9a-f]{64}$'),
    -- wanted: asked of a device; uploaded: here, not read yet; ready: drawn again in `png`;
    -- unreadable: never asked for again.
    state text NOT NULL DEFAULT 'wanted'
        CHECK (state IN ('wanted', 'uploaded', 'ready', 'unreadable')),
    -- The device asked for it, and when; after a day another one may be asked.
    asked_of uuid,
    asked_at timestamp with time zone NOT NULL DEFAULT now(),
    -- What the device sent, until it is read.
    upload bytea,
    -- The server's own drawing of it.
    png bytea,
    -- When a device last named it, as the nightly cleanup saw it.
    named_at timestamp with time zone NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, icon)
);
CREATE INDEX reported_icons_uploaded ON reported_icons (tenant_id) WHERE state = 'uploaded';

ALTER TABLE reported_icons ENABLE ROW LEVEL SECURITY;
ALTER TABLE reported_icons FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON reported_icons USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON reported_icons TO mdm_app;
    END IF;
END
$$;
