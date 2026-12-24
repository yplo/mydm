-- Faster search of the feeds' package lists (docs/design/app-lifecycle-and-internal-app-store.md,
-- "Search speed and progress").
--
-- Row-level security keeps a request from using the trigram index: LIKE and word similarity could
-- leak a row's text through an error, so PostgreSQL checks the tenant on every row first and reads
-- the whole table (700,000 packages, several seconds). These functions run as the table's owner and
-- hold the caller to its tenant themselves, before they read anything.
--
-- They are the first of two layers. They only say which packages match (feed and package id, how
-- well, how many) and never return what a package holds. The caller reads the packages from
-- feed_packages itself, under its own row-level security, so a mistake here shows no other tenant's
-- packages.

-- Descriptions are searched too; without this every search read all of them.
CREATE INDEX feed_packages_description_trgm ON feed_packages
    USING gin (lower(coalesce(description, '')) gin_trgm_ops);

-- The first page of every feed's list at once, in the order the browser shows it.
CREATE INDEX feed_packages_browse ON feed_packages (tenant_id, length(package_id), lower(package_id));

-- The same for one category: without it a rare one reads every package.
CREATE INDEX feed_packages_browse_category ON feed_packages
    (tenant_id, category, length(package_id), lower(package_id));

-- The App Store's list of a feed's packages by name, asked for by devices.
CREATE INDEX feed_packages_by_name ON feed_packages
    (tenant_id, lower(coalesce(name, package_id)), package_id);

-- Refuses a tenant that isn't the request's, and a role that may not read the table.
CREATE FUNCTION mdm_feed_packages_guard(p_tenant uuid) RETURNS void
    LANGUAGE plpgsql STABLE
    AS $$
DECLARE
    held text := coalesce(current_setting('mdm.tenant_id', true), '');
    asking text := coalesce(nullif(current_setting('role', true), 'none'), session_user);
BEGIN
    IF p_tenant IS NULL OR (held <> '' AND held::uuid <> p_tenant) THEN
        RAISE EXCEPTION 'feed packages of another tenant' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT has_table_privilege(asking, 'feed_packages', 'SELECT') THEN
        RAISE EXCEPTION 'permission denied for table feed_packages' USING ERRCODE = 'insufficient_privilege';
    END IF;
END;
$$;

-- Packages that hold every one of `p_words` (LIKE patterns, lower case) in the id, name or
-- keywords, or in the description when `p_descriptions`; or that come close to the whole
-- `p_query`. One page, best first, each row with how many there are. `p_feeds` NULL: every feed.
CREATE FUNCTION mdm_feed_package_search(
    p_tenant uuid, p_feeds uuid[], p_category text, p_words text[], p_query text,
    p_descriptions boolean, p_skip bigint, p_limit bigint)
    RETURNS TABLE (feed_id uuid, package_id text, place integer, similarity real, total bigint)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path FROM CURRENT
    SET plan_cache_mode = force_custom_plan
    AS $$
DECLARE
    -- The longest word narrows the lists through the index, the others filter what it leaves.
    anchor text := (SELECT w FROM unnest(p_words) w ORDER BY length(w) DESC LIMIT 1);
    near boolean := length(p_query) >= 3;
    plain text := replace(replace(replace(p_query, '\', '\\'), '%', '\%'), '_', '\_');
BEGIN
    PERFORM mdm_feed_packages_guard(p_tenant);
    RETURN QUERY
    WITH hit AS (
        SELECT p.feed_id AS f, p.package_id AS id, p.name AS n, p.description AS d,
               lower(p.package_id || ' ' || coalesce(p.name, '') || ' ' || coalesce(p.keywords, '')) AS txt
          FROM feed_packages p
         WHERE p.tenant_id = p_tenant
           AND (p_feeds IS NULL OR p.feed_id = ANY (p_feeds))
           AND (p_category IS NULL OR coalesce(p.category, '') = p_category)
           AND (lower(p.package_id || ' ' || coalesce(p.name, '') || ' ' || coalesce(p.keywords, '')) LIKE anchor
                OR (p_descriptions AND lower(coalesce(p.description, '')) LIKE anchor)
                OR (near AND p_query <% lower(p.package_id || ' ' || coalesce(p.name, '') || ' ' || coalesce(p.keywords, ''))))
    ), judged AS (
        SELECT h.*, (SELECT bool_and(h.txt LIKE w OR (p_descriptions AND lower(coalesce(h.d, '')) LIKE w))
                       FROM unnest(p_words) w) AS all_words
          FROM hit h
    ), ranked AS (
        SELECT j.f, j.id,
               CASE WHEN lower(j.id) = p_query OR lower(j.n) = p_query THEN 0
                    WHEN lower(j.id) LIKE plain || '%' OR lower(j.n) LIKE plain || '%' THEN 1
                    WHEN j.txt LIKE '%' || plain || '%' THEN 2
                    WHEN j.all_words THEN 3
                    ELSE 4 END AS pl,
               word_similarity(p_query, j.txt) AS sim
          FROM judged j
         WHERE j.all_words OR (near AND p_query <% j.txt)
    )
    SELECT r.f, r.id, r.pl, r.sim, count(*) OVER ()
      FROM ranked r
     ORDER BY r.pl, r.sim DESC, length(r.id), lower(r.id), r.f
    OFFSET p_skip LIMIT p_limit;
END;
$$;

-- Packages of the enabled feeds with one of `p_ids` (lower case), or whose id, name or keywords
-- match `p_like` (NULL: ids only); the ids first, then the shortest names.
CREATE FUNCTION mdm_feed_package_candidates(p_tenant uuid, p_ids text[], p_like text, p_limit bigint)
    RETURNS TABLE (feed_id uuid, package_id text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path FROM CURRENT
    SET plan_cache_mode = force_custom_plan
    AS $$
BEGIN
    PERFORM mdm_feed_packages_guard(p_tenant);
    RETURN QUERY
    SELECT c.f, c.id
      FROM (SELECT p.feed_id AS f, p.package_id AS id, p.name AS n, 0 AS o FROM feed_packages p
             WHERE p.tenant_id = p_tenant AND lower(p.package_id) = ANY (p_ids)
            UNION ALL
            SELECT p.feed_id, p.package_id, p.name, 1 FROM feed_packages p
             WHERE p.tenant_id = p_tenant AND p_like IS NOT NULL
               AND lower(p.package_id || ' ' || coalesce(p.name, '') || ' ' || coalesce(p.keywords, '')) LIKE p_like
               AND lower(p.package_id) <> ALL (p_ids)) c
      JOIN app_feeds a ON a.tenant_id = p_tenant AND a.id = c.f AND a.enabled
     ORDER BY c.o, length(coalesce(c.n, c.id)), c.id, a.name
     LIMIT p_limit;
END;
$$;

-- The id of a feed's package as the feed writes it, given in any case; NULL: no such package.
-- lower() isn't leakproof either, so a request would read every package of the feed for one.
CREATE FUNCTION mdm_feed_package_named(p_tenant uuid, p_feed uuid, p_id text) RETURNS text
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path FROM CURRENT
    AS $$
BEGIN
    PERFORM mdm_feed_packages_guard(p_tenant);
    RETURN (SELECT p.package_id FROM feed_packages p
             WHERE p.tenant_id = p_tenant AND p.feed_id = p_feed AND lower(p.package_id) = lower(p_id)
             ORDER BY p.package_id <> p_id, p.package_id LIMIT 1);
END;
$$;

-- A search says how far each feed is while it runs, so its row is no longer locked meanwhile:
-- `started_at` is the claim. `live_only`: only feeds whose list the server doesn't hold.
ALTER TABLE feed_lookups
    ADD COLUMN started_at timestamptz,
    ADD COLUMN live_only boolean NOT NULL DEFAULT false;

-- What the winget index says about a package beyond its name: `product` (the keys its installers
-- leave in Windows' list of installed programs, lower case) and `maker` (the publisher they write
-- there, reduced to letters and digits). They tell which package an installed app is, and whether
-- packages of two feeds are the same app (design, "The same app in several feeds").
CREATE TABLE feed_package_ids (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    feed_id uuid NOT NULL,
    package_id text NOT NULL,
    kind text NOT NULL,
    value text NOT NULL,
    PRIMARY KEY (tenant_id, feed_id, package_id, kind, value),
    FOREIGN KEY (tenant_id, feed_id) REFERENCES app_feeds (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT feed_package_ids_kind_check CHECK (kind IN ('product', 'maker'))
);
CREATE INDEX feed_package_ids_value ON feed_package_ids (tenant_id, kind, value);
ALTER TABLE feed_package_ids ENABLE ROW LEVEL SECURITY;
ALTER TABLE feed_package_ids FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON feed_package_ids
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON feed_package_ids TO mdm_app;
    END IF;
END
$$;

-- The next catalog refresh reads the winget index again even if it hasn't changed, so the new
-- table fills.
UPDATE feed_indexes i SET release_sha256 = NULL
  FROM app_feeds f
 WHERE f.tenant_id = i.tenant_id AND f.id = i.feed_id AND f.kind = 'winget_github';
