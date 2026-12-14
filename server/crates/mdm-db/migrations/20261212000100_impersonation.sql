-- Signing in as another console account, and not being asked again to set up a second step
-- (docs/design/role-based-access-control-for-admins.md, "Build spec: signing in as another account").

-- A session with another account's role and device groups. `subject` and `display` stay the person's
-- own, so an older release sees a session of that person with fewer rights.
ALTER TABLE admin_sessions
    ADD COLUMN impersonated_user_id uuid REFERENCES admin_users (id),
    -- The person's own session: this one works only while that one does.
    ADD COLUMN own_session_id uuid REFERENCES admin_sessions (id) ON DELETE CASCADE,
    ADD CONSTRAINT admin_sessions_impersonation
        CHECK ((impersonated_user_id IS NULL) = (own_session_id IS NULL));

-- The person chose not to be asked to set up a second step at sign-in. Counts only while
-- `auth.require_second_factor` is off.
ALTER TABLE admin_users
    ADD COLUMN second_factor_prompt_off boolean NOT NULL DEFAULT false;
