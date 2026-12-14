-- App dependencies (docs/design/app-dependencies.md). Expand-only.
--
-- track_dependencies: the engine tracks what the app needs by itself. Off for apps tracked before
-- this release, so an upgrade never starts tracking anything.
-- ignored_dependencies: package IDs an admin marked "Not needed".
-- dependency_of: the app an admin tracked that brought this one in; NULL for apps tracked by hand.
ALTER TABLE app_sources ADD COLUMN track_dependencies boolean NOT NULL DEFAULT false;
ALTER TABLE app_sources ADD COLUMN ignored_dependencies text[] NOT NULL DEFAULT '{}';
ALTER TABLE app_sources ADD COLUMN dependency_of uuid;
-- packages_requested_at: an admin asked staging to work out what an apt or dnf version needs
-- again; NULL once done.
ALTER TABLE app_upstream_versions ADD COLUMN packages_requested_at timestamptz;

-- "depends on X: track it as its own app first" was a review note frozen at conversion, so such a
-- version never left review. What a version needs is worked out when it is looked at now. A version
-- that waited for nothing else goes back to quarantine and from there the usual way.
UPDATE app_upstream_versions v
   SET review = n.notes,
       status = CASE WHEN v.status = 'needs_review' AND n.notes = '[]'::jsonb AND v.setting IS NOT NULL
                     THEN 'quarantined' ELSE v.status END,
       status_reason = CASE WHEN v.status = 'needs_review' AND n.notes = '[]'::jsonb AND v.setting IS NOT NULL
                            THEN NULL ELSE v.status_reason END
  FROM (SELECT u.tenant_id, u.source_id, u.version,
               COALESCE((SELECT jsonb_agg(x ORDER BY o)
                           FROM jsonb_array_elements(u.review) WITH ORDINALITY AS t(x, o)
                          WHERE NOT (jsonb_typeof(x) = 'string'
                                     AND x #>> '{}' LIKE 'depends on %: track it as its own app first')),
                        '[]'::jsonb) AS notes
          FROM app_upstream_versions u
         WHERE jsonb_typeof(u.review) = 'array'
           AND u.review::text LIKE '%track it as its own app first%') n
 WHERE v.tenant_id = n.tenant_id AND v.source_id = n.source_id AND v.version = n.version;
