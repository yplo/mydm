-- How far the audit log has been handed to the organization's log server
-- (docs/design/syslog-and-siem-forwarding.md). One row per tenant that ever forwarded.
-- Expand-only.
CREATE TABLE syslog_forwarding (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (id),
    -- The last audit entry handed over; the next batch starts after it.
    last_id bigint NOT NULL DEFAULT 0,
    -- Since when forwarding is on; NULL while it is off, so turning it on starts afresh.
    started_at timestamptz,
    sent_total bigint NOT NULL DEFAULT 0,
    last_sent_at timestamptz,
    last_error text,
    -- Since when it fails without a success in between.
    error_since timestamptz,
    -- The API process that sends; another one takes over once this has passed.
    holder uuid,
    lease_until timestamptz,
    CHECK ((last_error IS NULL) = (error_since IS NULL))
);

ALTER TABLE syslog_forwarding ENABLE ROW LEVEL SECURITY;
ALTER TABLE syslog_forwarding FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON syslog_forwarding USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON syslog_forwarding TO mdm_app;
    END IF;
END
$$;
