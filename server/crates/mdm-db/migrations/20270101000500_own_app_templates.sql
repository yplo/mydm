-- Application templates an admin made (docs/design/application-templates-pre-approved-app-
-- bundles.md, "Build spec: own templates"). The built-in ones stay files in the server. Expand-only.
CREATE TABLE own_app_templates (
    tenant_id  uuid NOT NULL REFERENCES tenants(id),
    -- Always `own-...`; a built-in template never starts with it.
    id         text NOT NULL CHECK (id ~ '^own-[a-z0-9-]{1,40}$'),
    name       text NOT NULL,
    -- The template as it is exported (app_template_format 1).
    body       jsonb NOT NULL,
    -- One up with each change.
    revision   bigint NOT NULL DEFAULT 1,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX own_app_templates_name ON own_app_templates (tenant_id, lower(name));

-- What an own template was when it was last applied to a group. The apps that still wait for their
-- first approved version are offered by this copy, so changing or deleting the template changes
-- nothing for the group; no foreign key to the template for the same reason.
CREATE TABLE own_app_template_groups (
    tenant_id   uuid NOT NULL REFERENCES tenants(id),
    template_id text NOT NULL,
    group_id    uuid NOT NULL REFERENCES device_groups(id),
    revision    bigint NOT NULL,
    category    text NOT NULL,
    -- The apps put on the group, now and by earlier applications.
    apps        jsonb NOT NULL,
    -- The keys of every app the template had, taken or not.
    seen        jsonb NOT NULL,
    applied_by  text NOT NULL,
    applied_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, template_id, group_id)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['own_app_templates', 'own_app_template_groups'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format($p$CREATE POLICY mdm_tenant ON %I USING (
            coalesce(current_setting('mdm.tenant_id', true), '') = ''
            OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
        ) WITH CHECK (
            coalesce(current_setting('mdm.tenant_id', true), '') = ''
            OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid
        )$p$, t);
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO mdm_app', t);
        END IF;
    END LOOP;
END
$$;
