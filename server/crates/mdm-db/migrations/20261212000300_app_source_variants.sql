-- Several tracked lines of one package (docs/design/runtime-templates.md): the runtime templates
-- keep the last Visual C++ for Windows 7 beside the newest, and the x86 and x64 installers of one
-- winget package, as tracked apps of their own. `variant` names the line; '' (every existing row)
-- is the package as it always was. Expand-only: the older unique key is replaced by a wider one
-- that every existing row already satisfies.
ALTER TABLE app_sources ADD COLUMN variant text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX app_sources_feed_package_variant
    ON app_sources (tenant_id, feed_id, package_id, variant);
ALTER TABLE app_sources DROP CONSTRAINT app_sources_tenant_id_feed_id_package_id_key;
