-- VirusTotal's answer about files devices report and no app list approves yet (docs/design/
-- app-provenance-tracing.md, "Quarantine and malware scan"). mdm-api asks by adding a row or moving
-- `wanted_at`; staging looks the hash up (never the file) and writes the answer.
CREATE TABLE file_lookups (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    sha256 text NOT NULL,
    wanted_at timestamptz NOT NULL DEFAULT now(),
    checked_at timestamptz,
    -- clean, detected, unknown, error or pending; null: not looked up yet
    verdict text,
    names jsonb NOT NULL DEFAULT '[]',
    PRIMARY KEY (tenant_id, sha256)
);

ALTER TABLE file_lookups ENABLE ROW LEVEL SECURITY;
ALTER TABLE file_lookups FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON file_lookups USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
);
