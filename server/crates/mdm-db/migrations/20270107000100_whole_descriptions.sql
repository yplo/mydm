-- Feeds' long descriptions are kept too, not only their summaries (docs/design/
-- app-lifecycle-and-internal-app-store.md, "Descriptions on devices"). Apps that take their details
-- from a feed get them at its next check; what an admin wrote stays.
UPDATE apps a SET details_synced_at = NULL
  FROM app_sources s
 WHERE s.tenant_id = a.tenant_id AND s.app_id = a.id AND s.sync_details
   AND s.untracked_at IS NULL AND a.details_edited_at IS NULL;
