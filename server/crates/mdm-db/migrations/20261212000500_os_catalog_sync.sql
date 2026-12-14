-- Downloads of the Windows update catalog (wsusscn2.cab): one row per tenant with what runs now,
-- how the last run ended and which file is imported (docs/design/
-- windows-updates-from-the-wsus-catalog.md, "Downloading the catalog"). mdm-staging moves it from
-- queued to downloaded, mdm-api imports the file and sets it back to idle.
CREATE TABLE os_catalog_sync (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (id),
    status text NOT NULL DEFAULT 'idle'
        CHECK (status IN ('idle', 'queued', 'downloading', 'verifying', 'downloaded', 'importing')),
    started_by text CHECK (started_by IN ('schedule', 'admin')),
    requested_by text,
    requested_at timestamptz,
    -- Bytes while downloading, updates while importing.
    progress_done bigint,
    progress_total bigint,
    updated_at timestamptz NOT NULL DEFAULT now(),
    -- The file this run downloaded, until it is imported.
    download_sha256 text,
    etag text,
    last_modified text,
    size bigint,
    signer text,
    signed_at timestamptz,
    -- The last file imported (or found to be imported already), to skip it next time.
    imported_sha256 text,
    imported_etag text,
    imported_last_modified text,
    imported_size bigint,
    -- How the last run ended.
    last_result text CHECK (last_result IN ('imported', 'unchanged', 'failed')),
    last_error text,
    last_finished_at timestamptz,
    last_success_at timestamptz,
    last_updates integer,
    -- Failed runs since the last success.
    failures integer NOT NULL DEFAULT 0,
    -- When staging last looked here: says whether a staging service runs.
    staging_seen_at timestamptz
);

ALTER TABLE os_catalog_sync ENABLE ROW LEVEL SECURITY;
ALTER TABLE os_catalog_sync FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON os_catalog_sync USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
);
