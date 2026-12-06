-- FreeBSD as a platform (docs/design/freebsd-agent.md): the platform checks also allow 'freebsd'.
-- Expand only: every value the previous release wrote stays valid.
ALTER TABLE agent_releases DROP CONSTRAINT agent_releases_platform_check;
ALTER TABLE agent_releases ADD CONSTRAINT agent_releases_platform_check
    CHECK (platform = ANY (ARRAY['windows'::text, 'linux'::text, 'android'::text, 'freebsd'::text]));
ALTER TABLE app_lists DROP CONSTRAINT app_lists_platform_check;
ALTER TABLE app_lists ADD CONSTRAINT app_lists_platform_check
    CHECK (platform = ANY (ARRAY['windows'::text, 'linux'::text, 'android'::text, 'freebsd'::text]));
ALTER TABLE apps DROP CONSTRAINT apps_platform_check;
ALTER TABLE apps ADD CONSTRAINT apps_platform_check
    CHECK (platform = ANY (ARRAY['windows'::text, 'linux'::text, 'android'::text, 'freebsd'::text]));
ALTER TABLE devices DROP CONSTRAINT devices_platform_check;
ALTER TABLE devices ADD CONSTRAINT devices_platform_check
    CHECK (platform = ANY (ARRAY['windows'::text, 'linux'::text, 'android'::text, 'freebsd'::text]));
ALTER TABLE enrollment_tokens DROP CONSTRAINT enrollment_tokens_platform_check;
ALTER TABLE enrollment_tokens ADD CONSTRAINT enrollment_tokens_platform_check
    CHECK (platform = ANY (ARRAY['windows'::text, 'linux'::text, 'android'::text, 'freebsd'::text]));
