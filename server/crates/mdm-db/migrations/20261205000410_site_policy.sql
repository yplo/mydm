-- Each site's managed policy "Edges: <site>" (docs/design/network-edge-and-staging-sites.md,
-- "How devices find it"): the policy holding mdm.content_sources@1 for the site's groups, and the
-- value last published, so a change publishes a new version only when the list changed.
-- Expand-only.
ALTER TABLE sites ADD COLUMN policy_id uuid REFERENCES policies (id);
ALTER TABLE sites ADD COLUMN published_sources jsonb;
