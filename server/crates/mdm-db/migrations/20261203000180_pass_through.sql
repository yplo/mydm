-- Pass-through downloads (PLAN.md, "Pass-through downloads (proxy instead of storing)"): a blob
-- may live upstream instead of in the content store. Staging checked it once (hash, size,
-- signatures, scan) and keeps only where to fetch it again. Expand only.
ALTER TABLE content_blobs ADD COLUMN location text NOT NULL DEFAULT 'stored'
    CHECK (location IN ('stored', 'upstream'));
-- Where to fetch it: a feed package (`feed`, with the feed for its network rules and credential)
-- or a driver file from the Microsoft Update Catalog (`driver`).
ALTER TABLE content_blobs ADD COLUMN upstream_kind text CHECK (upstream_kind IN ('feed', 'driver'));
ALTER TABLE content_blobs ADD COLUMN upstream_url text;
ALTER TABLE content_blobs ADD COLUMN upstream_feed_id uuid;
-- NULL while fine; `changed` (hash or size no longer match) or `failed` (download failed).
ALTER TABLE content_blobs ADD COLUMN upstream_status text CHECK (upstream_status IN ('changed', 'failed'));
ALTER TABLE content_blobs ADD COLUMN upstream_error text;
ALTER TABLE content_blobs ADD COLUMN upstream_checked_at timestamptz;
-- An admin asked to keep a copy again (Store), or the server stores it by itself once space is back.
ALTER TABLE content_blobs ADD COLUMN store_requested boolean NOT NULL DEFAULT false;
CREATE INDEX content_blobs_upstream_idx ON content_blobs (tenant_id) WHERE location = 'upstream';

-- Whether pass-through switched itself on for lack of space (one row per tenant, staging's).
CREATE TABLE content_pass_through_state (
    tenant_id   uuid PRIMARY KEY REFERENCES tenants (id),
    auto_on     boolean NOT NULL DEFAULT false,
    free_gb     double precision,
    changed_at  timestamptz NOT NULL DEFAULT now()
);
