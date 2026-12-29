-- Descriptions taken from the same app elsewhere, and release notes on demand
-- (docs/design/app-lifecycle-and-internal-app-store.md, "Descriptions from elsewhere" and
-- "Release notes"). Expand-only.

-- For an app whose own `description` is empty: one from the same app elsewhere, and which app or
-- package that is ("VLC media player · F-Droid"). The app's own description always goes first.
ALTER TABLE apps
    ADD COLUMN borrowed_description text,
    ADD COLUMN borrowed_from text;

-- A question to staging about one tracked app: what each of its versions changed.
ALTER TABLE feed_lookups
    ADD COLUMN source_id uuid;
CREATE INDEX feed_lookups_source ON feed_lookups (tenant_id, source_id, requested_at)
    WHERE source_id IS NOT NULL;

-- Which packages with a description have one of these names or ids (lower case). Only keys, as in
-- mdm_feed_package_search: the caller reads the packages under its own row-level security, which
-- alone would read every package here, since lower() isn't leakproof.
CREATE FUNCTION mdm_feed_packages_described(p_tenant uuid, p_names text[], p_ids text[])
    RETURNS TABLE (feed_id uuid, package_id text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path FROM CURRENT
    AS $$
BEGIN
    PERFORM mdm_feed_packages_guard(p_tenant);
    RETURN QUERY
        SELECT p.feed_id, p.package_id FROM feed_packages p
         WHERE p.tenant_id = p_tenant AND lower(coalesce(p.name, p.package_id)) = ANY (p_names)
           AND p.description <> ''
        UNION
        SELECT p.feed_id, p.package_id FROM feed_packages p
         WHERE p.tenant_id = p_tenant AND lower(p.package_id) = ANY (p_ids)
           AND p.description <> '';
END;
$$;
