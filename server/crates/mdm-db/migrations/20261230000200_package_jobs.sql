-- App icons in every size, and the queue of packages to read (docs/design/console-look-and-feel-
-- icons-and-layout.md, "Build spec: icon queue, sizes and refresh"). Expand-only.

-- The sizes of an icon. The largest is also a file in the content store, where devices fetch it;
-- this copy is in every database backup, and the file is made again from it when it is missing.
CREATE TABLE icon_pictures (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    -- The SHA-256 of the largest picture. Not named `...sha256`: keeping the smaller sizes must not
    -- keep the icon in use.
    icon text NOT NULL,
    -- The shorter side in pixels; 0 when its header doesn't say.
    px integer NOT NULL CHECK (px >= 0),
    media_type text NOT NULL,
    picture bytea NOT NULL,
    PRIMARY KEY (tenant_id, icon, px),
    FOREIGN KEY (tenant_id, icon) REFERENCES content_blobs (tenant_id, sha256) ON DELETE CASCADE
);

-- Packages whose icon is to be read. A row goes away when it was.
CREATE TABLE package_jobs (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    -- The package's SHA-256; not named `...sha256` (see package_icons).
    package text NOT NULL,
    queued_at timestamp with time zone NOT NULL DEFAULT now(),
    -- queued: its turn will come; busy: the server has other work; memory: too little is free;
    -- reading: being read; retry: storage failed, tried again.
    state text NOT NULL DEFAULT 'queued'
        CHECK (state IN ('queued', 'busy', 'memory', 'reading', 'retry')),
    -- Not taken before; while it is read, when another server may take it over.
    not_before timestamp with time zone NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    -- An admin asked for it now: it no longer waits for a quiet server.
    asked boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, package),
    FOREIGN KEY (tenant_id, package) REFERENCES content_blobs (tenant_id, sha256) ON DELETE CASCADE
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['icon_pictures', 'package_jobs'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format($p$CREATE POLICY mdm_tenant ON %I USING (
            coalesce(current_setting('mdm.tenant_id', true), '') = ''
            OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
        ) WITH CHECK (
            coalesce(current_setting('mdm.tenant_id', true), '') = ''
            OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
        )$p$, t);
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO mdm_app', t);
        END IF;
    END LOOP;
END
$$;

-- When staging last fetched the app's icon from its feed (setting app_icons.refresh_days).
ALTER TABLE apps ADD COLUMN icon_checked_at timestamp with time zone;

ALTER TABLE package_icons
    -- Which version of the reader looked (mdm_pkgicon::READER). Older ones are read again.
    ADD COLUMN reader integer NOT NULL DEFAULT 1,
    -- Reading it was cut short (time or memory), so the periodic refresh tries again.
    ADD COLUMN again boolean NOT NULL DEFAULT false;
