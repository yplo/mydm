-- A second admin's approval before a device is replaced (docs/contracts/v1.md §43.2, setting
-- `devices.replace_approval`). Expand-only: three more states before `pending`, and who decided.
ALTER TABLE device_replacements
    ADD COLUMN wait_hours integer NOT NULL DEFAULT 72 CHECK (wait_hours BETWEEN 1 AND 720),
    ADD COLUMN decided_by text,
    ADD COLUMN decided_at timestamptz;

-- The two checks that name states, found by what they check: their names were generated.
DO $$
DECLARE c record;
BEGIN
    FOR c IN SELECT conname FROM pg_constraint
              WHERE conrelid = 'device_replacements'::regclass AND contype = 'c'
                AND (pg_get_constraintdef(oid) LIKE '%enrolled%'
                     OR pg_get_constraintdef(oid) LIKE '%token_id%')
    LOOP
        EXECUTE format('ALTER TABLE device_replacements DROP CONSTRAINT %I', c.conname);
    END LOOP;
END
$$;
ALTER TABLE device_replacements
    ADD CONSTRAINT device_replacements_status_check
        CHECK (status IN ('waiting_approval', 'approved', 'denied',
                          'pending', 'enrolled', 'done', 'cancelled', 'expired')),
    -- The token is made when the approved replacement starts, so nobody holds one before.
    ADD CONSTRAINT device_replacements_token_check
        CHECK (method <> 'token' OR token_id IS NOT NULL
               OR status NOT IN ('pending', 'enrolled', 'done'));

-- One replacement under way per old device, requests included.
CREATE UNIQUE INDEX device_replacements_under_way
    ON device_replacements (tenant_id, old_device_id)
    WHERE status IN ('waiting_approval', 'approved', 'pending', 'enrolled');
