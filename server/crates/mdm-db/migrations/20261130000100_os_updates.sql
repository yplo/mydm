-- Windows update catalog (PLAN.md, "One place for apps and updates"; build plan phase 14):
-- the updates of an imported wsusscn2.cab, so they can be listed, approved (`update_approvals`,
-- item_kind 'os_update', item_id = update_id) and offered by the built-in WSUS endpoint.
-- Expand only. Rows are current state per tenant and update, replaced on each import.

CREATE TABLE os_update_catalogs (
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    sha256        text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    created       text,
    updates       integer NOT NULL DEFAULT 0,
    imported_by   text NOT NULL,
    imported_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, sha256)
);

CREATE TABLE os_updates (
    tenant_id           uuid NOT NULL REFERENCES tenants (id),
    -- Microsoft update ID, lower case.
    update_id           text NOT NULL CHECK (update_id ~ '^[0-9a-f-]{36}$'),
    revision_number     integer NOT NULL,
    revision_id         bigint NOT NULL,
    kb                  text,
    title               text NOT NULL,
    classification      text,
    classification_name text,
    severity            text,
    products            text[] NOT NULL DEFAULT '{}',
    product_names       text[] NOT NULL DEFAULT '{}',
    is_bundle           boolean NOT NULL DEFAULT false,
    -- Update IDs of the updates in the catalog that supersede / are superseded by this one.
    superseded_by       text[] NOT NULL DEFAULT '{}',
    supersedes          text[] NOT NULL DEFAULT '{}',
    published_at        timestamptz,
    catalog_sha256      text NOT NULL,
    imported_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, update_id)
);

CREATE INDEX os_updates_kb ON os_updates (tenant_id, kb);

-- Payload files (the bundle's and its children's): the catalog's SHA-1 digest names the file
-- in Windows Update's metadata; content_sha256 is set once staging has the file in the content
-- store.
CREATE TABLE os_update_files (
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    update_id      text NOT NULL,
    digest         text NOT NULL,
    name           text NOT NULL,
    url            text NOT NULL,
    content_sha256 text CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (tenant_id, update_id, digest)
);

CREATE INDEX os_update_files_digest ON os_update_files (tenant_id, digest);
