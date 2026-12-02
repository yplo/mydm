-- App store requests for unapproved apps (PLAN.md, "App lifecycle and internal app store":
-- full-screen store, unapproved apps). A person on a device asks for a package from the server's
-- feed catalogues that the device's store doesn't offer; an admin approves (the package is
-- tracked) or denies it. Insert-only apart from the decision; one open request per device and
-- package.
CREATE TABLE store_requests (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    device_id     uuid NOT NULL,
    feed_id       uuid NOT NULL,
    package_id    text NOT NULL,
    name          text NOT NULL,
    reason        text,
    user_name     text,
    state         text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'denied')),
    requested_at  timestamptz NOT NULL DEFAULT now(),
    decided_at    timestamptz,
    decided_by    text,
    note          text,
    app_id        uuid,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, feed_id) REFERENCES app_feeds (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX store_requests_open ON store_requests (tenant_id, device_id, feed_id, lower(package_id))
    WHERE state = 'pending';
CREATE INDEX store_requests_device ON store_requests (tenant_id, device_id, requested_at DESC);
CREATE INDEX store_requests_state ON store_requests (tenant_id, state, requested_at DESC);
