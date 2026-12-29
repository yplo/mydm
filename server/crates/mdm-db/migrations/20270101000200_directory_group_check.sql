-- Daily check of people's groups at the directory (docs/design/user-groups.md, "The daily check at
-- the directory"). Only adds: the previous release ignores all of it.
ALTER TABLE end_users
    -- When the directory last confirmed the groups in idp_groups that it knows (object IDs).
    ADD COLUMN groups_checked_at  timestamptz,
    -- When the directory last gave a clear answer about the person.
    ADD COLUMN directory_asked_at timestamptz,
    -- What it said: 'active', 'disabled' or 'missing'; null when not asked or not told.
    ADD COLUMN directory_state    text
        CONSTRAINT end_users_directory_state_check
        CHECK (directory_state IN ('active', 'disabled', 'missing'));

-- One row per tenant: the round that runs or waits to go on, and how the last one ended.
CREATE TABLE directory_group_checks (
    tenant_id         uuid PRIMARY KEY REFERENCES tenants(id),
    -- Whoever holds the lease runs the round; it is renewed while the round goes on, so a server
    -- that stopped in the middle is replaced once it ran out.
    lease             uuid,
    lease_until       timestamptz,
    -- Set while a round isn't finished: people asked before this moment are still to be asked.
    round_started_at  timestamptz,
    started_by        text,
    next_at           timestamptz NOT NULL DEFAULT now(),
    people_total      integer NOT NULL DEFAULT 0,
    -- People with a clear answer, and what came of it.
    people            integer NOT NULL DEFAULT 0,
    changed           integer NOT NULL DEFAULT 0,
    missing           integer NOT NULL DEFAULT 0,
    disabled          integer NOT NULL DEFAULT 0,
    -- People without a clear answer: nothing was changed for them.
    failed            integer NOT NULL DEFAULT 0,
    devices           integer NOT NULL DEFAULT 0,
    -- False when the app may not read whether accounts are disabled.
    accounts_readable boolean NOT NULL DEFAULT true,
    last_finished_at  timestamptz,
    last_completed_at timestamptz,
    problem           text,
    problem_detail    text
);

DO $$
BEGIN
    ALTER TABLE directory_group_checks ENABLE ROW LEVEL SECURITY;
    ALTER TABLE directory_group_checks FORCE ROW LEVEL SECURITY;
    CREATE POLICY mdm_tenant ON directory_group_checks
        USING (coalesce(current_setting('mdm.tenant_id', true), '') = ''
               OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid)
        WITH CHECK (coalesce(current_setting('mdm.tenant_id', true), '') = ''
                    OR tenant_id = nullif(current_setting('mdm.tenant_id', true), '')::uuid);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON directory_group_checks TO mdm_app;
    END IF;
END
$$;
