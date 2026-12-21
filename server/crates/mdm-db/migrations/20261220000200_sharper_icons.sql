-- Sharper app icons (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: sharper
-- icons"): how large each icon is, and what an app shows instead of a small one.
CREATE TABLE icon_sizes (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    -- The icon's SHA-256. Not named `...sha256`: measuring an icon must not keep it in use.
    icon text NOT NULL,
    -- The shorter side in pixels; 0 when its header doesn't say.
    px integer NOT NULL CHECK (px >= 0),
    PRIMARY KEY (tenant_id, icon),
    FOREIGN KEY (tenant_id, icon) REFERENCES content_blobs (tenant_id, sha256) ON DELETE CASCADE
);

ALTER TABLE icon_sizes ENABLE ROW LEVEL SECURITY;
ALTER TABLE icon_sizes FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON icon_sizes USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON icon_sizes TO mdm_app;
    END IF;
END
$$;

ALTER TABLE apps
    -- Shown instead of the app's own small icon.
    ADD COLUMN better_icon_sha256 text CHECK (better_icon_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN better_icon_type text,
    -- The app's own icon is too small to show and there is no better one: it gets MyDM's drawing.
    ADD COLUMN icon_too_small boolean NOT NULL DEFAULT false;
