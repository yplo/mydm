-- App details owned by the app (docs/design/app-lifecycle-and-internal-app-store.md, "App details"):
-- the catalog app keeps its category and publisher beside its name and description, and the
-- policy settings that name the app take all four from it at publish. `details_edited_*` record
-- an admin's edit, after which feed refreshes no longer change the details. A detail the app
-- doesn't hold stays as the setting has it. Expand-only.
ALTER TABLE apps ADD COLUMN category text;
ALTER TABLE apps ADD COLUMN publisher text;
ALTER TABLE apps ADD COLUMN details_edited_by text;
ALTER TABLE apps ADD COLUMN details_edited_at timestamptz;

-- Fill category and publisher of tracked apps from their feed's index (newest version row).
UPDATE apps a SET
    category = COALESCE(a.category, NULLIF(CASE f.category
        WHEN '' THEN NULL WHEN 'apps' THEN NULL WHEN 'ai' THEN 'AI'
        ELSE initcap(f.category) END, '')),
    publisher = COALESCE(a.publisher, NULLIF(left(btrim(f.publisher), 100), ''))
  FROM (SELECT DISTINCT ON (s.app_id) s.app_id, s.tenant_id, p.category, p.publisher
          FROM app_sources s
          JOIN feed_packages p ON p.tenant_id = s.tenant_id AND p.feed_id = s.feed_id
                              AND p.package_id = s.package_id
         ORDER BY s.app_id, p.version DESC) f
 WHERE a.id = f.app_id AND a.tenant_id = f.tenant_id;
