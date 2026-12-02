-- Whether staging can still read the Microsoft Update Catalog's pages (PLAN.md, "Driver updates
-- from Windows Update"): the catalog has no API, so a change of its HTML stops lookups and shows a
-- warning in the console instead of looking like "no drivers".
CREATE TABLE driver_catalog_status (
    tenant_id     uuid PRIMARY KEY REFERENCES tenants (id),
    -- The last time a catalog page was read as expected.
    ok_at         timestamptz,
    -- The last time a page wasn't (layout changed), and what was wrong.
    changed_at    timestamptz,
    changed_error text
);
