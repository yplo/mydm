-- Imported Administrative Templates (ADMX with its ADML files), for windows.admin_templates@1
-- (docs/contracts/v1.md §16). Current state per file, replaced on re-import.
CREATE TABLE admx_templates (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    -- Lower-case file name, e.g. controlpaneldisplay.admx.
    file_name text NOT NULL,
    namespace text NOT NULL,
    revision text NOT NULL,
    admx text NOT NULL,
    -- Language tag → ADML text.
    adml jsonb NOT NULL,
    sha256 text NOT NULL,
    policy_count integer NOT NULL,
    imported_by text NOT NULL,
    imported_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, file_name)
);
