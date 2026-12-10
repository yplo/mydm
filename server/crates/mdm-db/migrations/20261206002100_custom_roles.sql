-- Custom roles (docs/design/role-based-access-control-for-admins.md, "Build spec: custom roles").
-- Accounts, API tokens, sessions and identity-provider mappings keep storing a role as text; a
-- custom role is stored there by its key (`custom:<slug>`), so no existing row changes and an older
-- release refuses such a caller. Keys are never reused, not even after a role is deleted.
-- Expand-only.
CREATE TABLE custom_roles (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants(id),
    key         text NOT NULL CHECK (key ~ '^custom:[a-z0-9]([a-z0-9-]*[a-z0-9])?$'),
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    permissions text[] NOT NULL CHECK (cardinality(permissions) > 0 AND NOT '*' = ANY (permissions)),
    based_on    text,
    version     integer NOT NULL DEFAULT 1,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_by  text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    deleted_at  timestamptz,
    UNIQUE (tenant_id, key)
);
CREATE UNIQUE INDEX custom_roles_name_idx ON custom_roles (tenant_id, lower(name)) WHERE deleted_at IS NULL;

-- What a role was after each change; insert-only.
CREATE TABLE custom_role_versions (
    role_id     uuid NOT NULL REFERENCES custom_roles(id),
    tenant_id   uuid NOT NULL REFERENCES tenants(id),
    version     integer NOT NULL,
    action      text NOT NULL CHECK (action IN ('create', 'update', 'delete')),
    name        text NOT NULL,
    description text NOT NULL,
    permissions text[] NOT NULL,
    changed_by  text NOT NULL,
    changed_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (role_id, version)
);

ALTER TABLE custom_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE custom_roles FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON custom_roles
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);
ALTER TABLE custom_role_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE custom_role_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY mdm_tenant ON custom_role_versions
    USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
           OR tenant_id = current_setting('mdm.tenant_id', true)::uuid)
    WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                OR tenant_id = current_setting('mdm.tenant_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON custom_roles TO mdm_app;
        GRANT SELECT, INSERT ON custom_role_versions TO mdm_app;
        REVOKE UPDATE, DELETE ON custom_role_versions FROM mdm_app;
    END IF;
END
$$;
