-- Remote commands and scripts (docs/design/remote-commands-and-scripts.md): the script library
-- with insert-only versions, one row per run, and the runs' output kept apart so it can be
-- deleted after `scripts.output_retention_days`. Expand only: older code ignores the tables.
CREATE TABLE scripts (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
    kind text NOT NULL CHECK (kind IN ('library', 'adhoc')),
    platform text NOT NULL CHECK (platform IN ('windows', 'linux', 'freebsd', 'android')),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    archived_at timestamptz
);
CREATE INDEX scripts_tenant_idx ON scripts (tenant_id, kind, name) WHERE archived_at IS NULL;

CREATE TABLE script_versions (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    script_id uuid NOT NULL REFERENCES scripts(id),
    version integer NOT NULL CHECK (version >= 1),
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CHECK (size BETWEEN 1 AND 262144),
    interpreter text NOT NULL,
    run_as text NOT NULL CHECK (run_as IN ('system', 'user')),
    timeout_secs integer NOT NULL CHECK (timeout_secs BETWEEN 10 AND 86400),
    output_limit_bytes integer NOT NULL CHECK (output_limit_bytes BETWEEN 1024 AND 1048576),
    args jsonb NOT NULL DEFAULT '[]'::jsonb,
    note text NOT NULL DEFAULT '',
    secret_hints jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    status text NOT NULL CHECK (status IN ('pending_approval', 'approved', 'rejected', 'retired')),
    approved_by text,
    approved_at timestamptz,
    rejected_by text,
    rejected_at timestamptz,
    decision_note text,
    PRIMARY KEY (script_id, version)
);
CREATE INDEX script_versions_pending_idx ON script_versions (tenant_id, created_at)
    WHERE status = 'pending_approval';

-- One row per run. On-demand runs are made by the server (with their command); policy runs
-- first appear when the device reports them. The state only moves forward
-- (mdm_core::scripts::RunState::may_move).
CREATE TABLE script_runs (
    run_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    device_id uuid NOT NULL REFERENCES devices(id),
    script_id uuid NOT NULL REFERENCES scripts(id),
    script_version integer NOT NULL,
    sha256 text NOT NULL,
    trigger text NOT NULL,
    command_id uuid REFERENCES device_commands(id),
    job_id uuid,
    args jsonb NOT NULL DEFAULT '[]'::jsonb,
    run_as text NOT NULL DEFAULT 'system',
    user_id text,
    user_name text,
    state text NOT NULL CHECK (state IN ('pending_approval', 'queued', 'held', 'running', 'succeeded',
        'failed', 'timed_out', 'rejected', 'skipped', 'expired', 'unsupported', 'cancelled', 'unknown')),
    requested_by text,
    approved_by text,
    queued_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    exit_code integer,
    stdout_bytes bigint,
    stderr_bytes bigint,
    stdout_truncated boolean NOT NULL DEFAULT false,
    stderr_truncated boolean NOT NULL DEFAULT false,
    detail text,
    reported_at timestamptz
);
CREATE INDEX script_runs_device_idx ON script_runs (device_id, queued_at DESC);
CREATE INDEX script_runs_script_idx ON script_runs (script_id, queued_at DESC);
CREATE INDEX script_runs_job_idx ON script_runs (job_id) WHERE job_id IS NOT NULL;

-- Output of a run: sealed under the KEK (`sealed` = true, aad `script-output:<run_id>`) when the
-- device service holds one, deleted after `scripts.output_retention_days`.
CREATE TABLE script_run_output (
    run_id uuid PRIMARY KEY REFERENCES script_runs(run_id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    sealed boolean NOT NULL,
    stdout text,
    stderr text,
    stored_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX script_run_output_age_idx ON script_run_output (stored_at);

-- Row-level security, as in 20261205000900_row_level_security.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['scripts', 'script_versions', 'script_runs', 'script_run_output']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY mdm_tenant ON %I USING ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = current_setting(''mdm.tenant_id'', true)::uuid'
            || ') WITH CHECK ('
            || 'coalesce(current_setting(''mdm.tenant_id'', true), '''') = '''' '
            || 'OR tenant_id = current_setting(''mdm.tenant_id'', true)::uuid'
            || ')',
            t);
    END LOOP;
END
$$;
