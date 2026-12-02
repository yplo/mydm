-- Per-admin console preferences (PLAN.md, "Languages and translations"): the console language a
-- person picked, so it follows them to other browsers. Keyed by the session subject (`local:<id>`, the
-- IdP subject) or, for token callers, the audit actor. Additive only.
CREATE TABLE admin_preferences (
    tenant_id   uuid        NOT NULL REFERENCES tenants (id),
    who         text        NOT NULL,
    -- BCP 47 tag, or 'system' for "follow the browser's language"; NULL = never chosen.
    locale      text,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, who)
);
