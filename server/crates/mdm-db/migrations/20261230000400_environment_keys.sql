-- Since when the server uses each key that it gets from its environment (docs/design/key-inventory-and-rotation.md,
-- "Keys from the server's environment"), so that it can remind admins to replace one. Never holds a key.
-- Expand-only.
CREATE TABLE environment_keys (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    -- kek, backup, device_proxy, diagnostics, feed or admin_token.
    kind text NOT NULL,
    -- The name of a key that has one.
    kid text,
    -- To recognise a secret without a name: its SHA-256, sealed under the KEK, which is never in the
    -- database. A plain hash here could be used to test guesses against a copy of the database.
    mark text,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    -- false: it may be older, the server only began to watch then.
    age_known boolean NOT NULL,
    -- Its place in the variable, 0 first. NULL: no longer there.
    place integer,
    CHECK ((kid IS NULL) <> (mark IS NULL))
);
CREATE UNIQUE INDEX environment_keys_kid ON environment_keys (tenant_id, kind, kid) WHERE kid IS NOT NULL;

ALTER TABLE environment_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE environment_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON environment_keys USING (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
) WITH CHECK (
    coalesce(current_setting('mdm.tenant_id', true), '') = ''
    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON environment_keys TO mdm_app;
    END IF;
END
$$;
