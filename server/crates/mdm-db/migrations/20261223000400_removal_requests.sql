-- Removal requests (docs/design/removal-requests.md): a person asks on the device to take it out
-- of management, an admin approves or declines it. Expand-only.
CREATE TABLE unenroll_requests (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants(id),
    device_id     uuid NOT NULL REFERENCES devices(id),
    -- The device account the request came from, as the agent named it (shown, gives no rights).
    user_name     text,
    reason        text,
    state         text NOT NULL DEFAULT 'pending' CHECK (state IN
        ('pending', 'withdrawn', 'declined', 'approved', 'cancelled', 'completed', 'failed', 'closed')),
    -- From the device's policy when it asked: approve without an admin (personal phones only),
    -- and how long the device shows its notice before it unenrolls.
    automatic     boolean NOT NULL DEFAULT false,
    notice_secs   integer NOT NULL DEFAULT 300 CHECK (notice_secs BETWEEN 0 AND 3600),
    note          text,
    -- The options of the unenroll command the approval queued.
    options       jsonb,
    command_id    uuid REFERENCES device_commands(id),
    requested_at  timestamptz NOT NULL DEFAULT now(),
    decided_at    timestamptz,
    decided_by    text,
    finished_at   timestamptz
);
CREATE UNIQUE INDEX unenroll_requests_open ON unenroll_requests (tenant_id, device_id)
    WHERE state IN ('pending', 'approved');
CREATE INDEX unenroll_requests_list ON unenroll_requests (tenant_id, requested_at DESC);
CREATE INDEX unenroll_requests_device ON unenroll_requests (device_id, requested_at DESC);
CREATE INDEX unenroll_requests_command ON unenroll_requests (command_id) WHERE command_id IS NOT NULL;

ALTER TABLE unenroll_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE unenroll_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON unenroll_requests
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON unenroll_requests TO mdm_app;
    END IF;
END
$$;
