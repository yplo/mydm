-- Icons of web apps found on their sites (docs/contracts/v1.md §28.3). Where an entry's icon comes
-- from, and a lookup per entry: queued by mdm-api, read from the site by mdm-staging, made into an
-- icon set by mdm-api. Expand-only.
ALTER TABLE web_apps
    ADD COLUMN icon_origin text DEFAULT 'drawn' NOT NULL
        CHECK (icon_origin IN ('drawn', 'detected', 'uploaded')),
    -- The icon changed and the assigned policies that use the web app still carry the old one.
    ADD COLUMN icon_publish boolean DEFAULT false NOT NULL;
UPDATE web_apps SET icon_origin = 'uploaded' WHERE icon_source_sha256 IS NOT NULL;

CREATE TABLE web_app_icon_lookups (
    web_app_id uuid NOT NULL PRIMARY KEY REFERENCES web_apps(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    -- New with every request, so an answer to an older one is dropped.
    request_id uuid DEFAULT gen_random_uuid() NOT NULL,
    start_url text NOT NULL,
    status text DEFAULT 'queued' NOT NULL
        CHECK (status IN ('queued', 'fetching', 'found', 'applied', 'failed')),
    attempts integer DEFAULT 0 NOT NULL,
    not_before timestamp with time zone DEFAULT now() NOT NULL,
    -- Icon files in the content store, best first: [{url, sha256}].
    candidates jsonb DEFAULT '[]'::jsonb NOT NULL,
    found_url text,
    error text,
    -- Put the icon into the assigned policies once it is made (the requester may publish).
    publish boolean DEFAULT false NOT NULL,
    requested_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE INDEX web_app_icon_lookups_open ON web_app_icon_lookups (tenant_id, not_before)
    WHERE status IN ('queued', 'fetching', 'found');

ALTER TABLE web_app_icon_lookups ENABLE ROW LEVEL SECURITY;
ALTER TABLE web_app_icon_lookups FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON web_app_icon_lookups USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON web_app_icon_lookups TO mdm_app;
    END IF;
END
$$;

-- Web apps from before this release that still show the drawn icon get one too.
INSERT INTO web_app_icon_lookups (web_app_id, tenant_id, start_url, publish, requested_by)
SELECT id, tenant_id, start_url, true, 'system:upgrade'
  FROM web_apps
 WHERE deleted_at IS NULL AND icon_source_sha256 IS NULL AND start_url LIKE 'https://%';
