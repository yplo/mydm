-- App versions an allow list learns from install traces (docs/design/app-provenance-tracing.md,
-- "Learnt traces in policy"): one row per list, catalog app and version. `programs`:
-- [{sha256, path, devices, first_seen, agreed}]; `facts`: signer, channel and origin most devices
-- report. The entry it became is `app_list_entries.id` = `entry_id`.
CREATE TABLE app_list_learnt (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    list_id uuid NOT NULL REFERENCES app_lists (id),
    app_id uuid NOT NULL,
    version text NOT NULL,
    state text NOT NULL DEFAULT 'training'
        CHECK (state IN ('training', 'held', 'learnt', 'in_policy', 'replaced', 'refused')),
    reasons jsonb NOT NULL DEFAULT '[]',
    programs jsonb NOT NULL DEFAULT '[]',
    facts jsonb NOT NULL DEFAULT '[]',
    app_keys text[] NOT NULL DEFAULT '{}',
    -- The package was one MyDM delivered for this app.
    delivered boolean NOT NULL DEFAULT false,
    devices integer NOT NULL DEFAULT 0,
    most_devices integer NOT NULL DEFAULT 0,
    entry_id text,
    decided_by text,
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL DEFAULT now(),
    changed_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (list_id, app_id, version)
);

ALTER TABLE app_list_learnt ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_list_learnt FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON app_list_learnt USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = current_setting('mdm.tenant_id', true)::uuid
);
