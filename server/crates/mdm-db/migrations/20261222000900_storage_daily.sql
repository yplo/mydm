-- What the content store held and what its volume had free, one row per tenant and day
-- (docs/design/storage-limits-and-logging-controls.md, "Projection"; mdm_db::storage_trend): the
-- Storage panel's answer to when pruning will start. Expand-only: the previous release never
-- reads it.
CREATE TABLE storage_daily (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    day date NOT NULL,
    content_bytes bigint NOT NULL CHECK (content_bytes >= 0),
    free_bytes bigint NOT NULL CHECK (free_bytes >= 0),
    PRIMARY KEY (tenant_id, day)
);

ALTER TABLE storage_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage_daily FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON storage_daily USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON storage_daily TO mdm_app;
    END IF;
END
$$;
