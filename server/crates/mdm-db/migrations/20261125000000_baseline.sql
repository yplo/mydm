-- Baseline schema (owner, 4 Dec 2026): every migration up to 20261203000160 squashed into one.
-- Installs built before the baseline release are reinstalled, not upgraded (docs/UPGRADING.md).
-- Generated from a database migrated with those files (pg_dump --schema-only --no-owner
-- --no-privileges, session settings removed); later changes are new migration files as before.

--
-- PostgreSQL database dump
--

--
-- Name: pg_trgm; Type: EXTENSION; Schema: -; Owner: -
--

CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;

--
-- Name: mdm_refuse_change(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.mdm_refuse_change() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$;

--
-- Name: update_approvals_revoke_only(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.update_approvals_revoke_only() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'update_approvals rows are never deleted';
    END IF;
    IF OLD.revoked_at IS NOT NULL
       OR (NEW.id, NEW.tenant_id, NEW.item_kind, NEW.item_id, NEW.group_id, NEW.action, NEW.route,
           NEW.deadline, NEW.approved_by, NEW.approved_at, NEW.rule)
          IS DISTINCT FROM
          (OLD.id, OLD.tenant_id, OLD.item_kind, OLD.item_id, OLD.group_id, OLD.action, OLD.route,
           OLD.deadline, OLD.approved_by, OLD.approved_at, OLD.rule) THEN
        RAISE EXCEPTION 'update_approvals rows can only be revoked';
    END IF;
    RETURN NEW;
END $$;

--
-- Name: address_bans; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.address_bans (
    address text NOT NULL,
    strikes integer DEFAULT 0 NOT NULL,
    reason text NOT NULL,
    banned_until timestamp with time zone,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_strike_at timestamp with time zone DEFAULT now() NOT NULL,
    lifted_at timestamp with time zone,
    lifted_by text
);

--
-- Name: admin_access_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_access_requests (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    account_id text,
    account_name text NOT NULL,
    minutes integer NOT NULL,
    reason text,
    requested_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    request_expires_at timestamp with time zone,
    status text NOT NULL,
    approval text,
    requested_by text NOT NULL,
    decided_by text,
    decided_at timestamp with time zone,
    decision_note text,
    approved_minutes integer,
    command_id uuid,
    revoke_command_id uuid,
    granted_at timestamp with time zone,
    expires_at timestamp with time zone,
    removed_at timestamp with time zone,
    removed_reason text,
    detail text,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    command jsonb,
    launches jsonb DEFAULT '[]'::jsonb NOT NULL,
    CONSTRAINT admin_access_requests_approval_check CHECK ((approval = ANY (ARRAY['auto'::text, 'admin'::text]))),
    CONSTRAINT admin_access_requests_approved_minutes_check CHECK (((approved_minutes >= 1) AND (approved_minutes <= 1440))),
    CONSTRAINT admin_access_requests_minutes_check CHECK (((minutes >= 1) AND (minutes <= 1440))),
    CONSTRAINT admin_access_requests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'denied'::text, 'granted'::text, 'removed'::text, 'failed'::text, 'cancelled'::text, 'expired'::text])))
);

--
-- Name: admin_preferences; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_preferences (
    tenant_id uuid NOT NULL,
    who text NOT NULL,
    locale text,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: admin_sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_sessions (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    token_hash text NOT NULL,
    subject text NOT NULL,
    display text NOT NULL,
    role text NOT NULL,
    device_group_ids uuid[],
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    stepped_up_at timestamp with time zone,
    last_seen_at timestamp with time zone
);

--
-- Name: admin_users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_users (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    username text NOT NULL,
    display text NOT NULL,
    password_hash text NOT NULL,
    role text NOT NULL,
    device_group_ids uuid[],
    require_phishing_resistant boolean DEFAULT false NOT NULL,
    failed_logins integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    disabled_at timestamp with time zone,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

--
-- Name: admx_templates; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admx_templates (
    tenant_id uuid NOT NULL,
    file_name text NOT NULL,
    namespace text NOT NULL,
    revision text NOT NULL,
    admx text NOT NULL,
    adml jsonb NOT NULL,
    sha256 text NOT NULL,
    policy_count integer NOT NULL,
    imported_by text NOT NULL,
    imported_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: agent_release_rollouts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_release_rollouts (
    tenant_id uuid NOT NULL,
    version text NOT NULL,
    phase text NOT NULL,
    phase_started_at timestamp with time zone NOT NULL,
    promoted_at timestamp with time zone,
    promoted_by text,
    stats jsonb DEFAULT '{}'::jsonb NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: agent_releases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_releases (
    tenant_id uuid NOT NULL,
    platform text NOT NULL,
    flavour text DEFAULT 'offline'::text NOT NULL,
    version text NOT NULL,
    sha256 text NOT NULL,
    signature_checksum text,
    is_current boolean DEFAULT false NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT agent_releases_platform_check CHECK ((platform = ANY (ARRAY['windows'::text, 'linux'::text, 'android'::text])))
);

--
-- Name: agent_source_packages; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_source_packages (
    tenant_id uuid NOT NULL,
    sha256 text NOT NULL,
    version text NOT NULL,
    flavour text NOT NULL,
    size bigint NOT NULL,
    url text NOT NULL,
    os jsonb DEFAULT '[]'::jsonb NOT NULL,
    state text DEFAULT 'available'::text NOT NULL,
    wanted_by text,
    wanted_at timestamp with time zone,
    cached_at timestamp with time zone,
    error text,
    attempts integer DEFAULT 0 NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: agent_source_state; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_source_state (
    tenant_id uuid NOT NULL,
    url text NOT NULL,
    serial bigint,
    kid text,
    index_json jsonb,
    checked_at timestamp with time zone,
    fetched_at timestamp with time zone,
    error text,
    refresh_requested_at timestamp with time zone
);

--
-- Name: agent_update_groups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_update_groups (
    tenant_id uuid NOT NULL,
    device_group_id uuid NOT NULL,
    mode text,
    extra_delay_hours integer DEFAULT 0 NOT NULL,
    pin_version text,
    updated_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: agent_update_targets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_update_targets (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    version text NOT NULL,
    device_id uuid,
    device_group_id uuid,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT agent_update_targets_check CHECK (((device_id IS NULL) <> (device_group_id IS NULL)))
);

--
-- Name: api_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.api_tokens (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    token_hash text NOT NULL,
    role text NOT NULL,
    device_group_ids uuid[],
    expires_at timestamp with time zone NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone,
    revoked_at timestamp with time zone
);

--
-- Name: app_control_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_control_events (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    at timestamp with time zone NOT NULL,
    kind text NOT NULL,
    identity_key text NOT NULL,
    program jsonb NOT NULL,
    entry text,
    reason jsonb NOT NULL,
    count integer DEFAULT 1 NOT NULL,
    mode text NOT NULL,
    user_name text,
    mechanism text,
    received_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: app_control_observations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_control_observations (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    day date NOT NULL,
    identity_key text NOT NULL,
    program jsonb NOT NULL,
    runs bigint DEFAULT 0 NOT NULL,
    blocked bigint DEFAULT 0 NOT NULL,
    installed_only boolean DEFAULT false NOT NULL,
    first_seen timestamp with time zone NOT NULL,
    last_seen timestamp with time zone NOT NULL
);

--
-- Name: app_control_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_control_requests (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    requested_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    identity_key text NOT NULL,
    program jsonb NOT NULL,
    reason text,
    minutes integer NOT NULL,
    user_name text,
    status text DEFAULT 'pending'::text NOT NULL,
    decided_by text,
    decided_at timestamp with time zone,
    decision_note text,
    until timestamp with time zone,
    command_id uuid,
    list_id uuid,
    CONSTRAINT app_control_requests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'denied'::text, 'expired'::text])))
);

--
-- Name: app_control_training; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_control_training (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    until timestamp with time zone NOT NULL,
    note text,
    created_by text NOT NULL,
    command_id uuid,
    stopped_at timestamp with time zone,
    stopped_by text
);

--
-- Name: app_feeds; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_feeds (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    kind text NOT NULL,
    url text NOT NULL,
    options jsonb DEFAULT '{}'::jsonb NOT NULL,
    credential_enc text,
    credential_prev_enc text,
    poll_minutes integer DEFAULT 360 NOT NULL,
    trust_dates boolean DEFAULT true NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    visibility text,
    CONSTRAINT app_feeds_poll_minutes_check CHECK (((poll_minutes >= 15) AND (poll_minutes <= 10080))),
    CONSTRAINT app_feeds_visibility_check CHECK ((visibility = ANY (ARRAY['public'::text, 'private'::text])))
);

--
-- Name: app_inventory_links; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_inventory_links (
    tenant_id uuid NOT NULL,
    platform text NOT NULL,
    app_key text NOT NULL,
    source_id uuid NOT NULL,
    name text NOT NULL,
    publisher text,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT app_inventory_links_app_key_check CHECK (((length(app_key) >= 1) AND (length(app_key) <= 300)))
);

--
-- Name: app_list_decisions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_list_decisions (
    id bigint NOT NULL,
    tenant_id uuid NOT NULL,
    list_id uuid NOT NULL,
    identity_key text NOT NULL,
    state text NOT NULL,
    rule jsonb,
    via text NOT NULL,
    decided_by text NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT app_list_decisions_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'approved'::text, 'blocked'::text, 'ignored'::text])))
);

--
-- Name: app_list_decisions_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.app_list_decisions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: app_list_decisions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.app_list_decisions_id_seq OWNED BY public.app_list_decisions.id;

--
-- Name: app_list_entries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_list_entries (
    list_id uuid NOT NULL,
    id text NOT NULL,
    name text NOT NULL,
    action text NOT NULL,
    rule jsonb NOT NULL,
    app_key text,
    notify_on_use boolean DEFAULT false NOT NULL,
    notify_on_block boolean DEFAULT true NOT NULL,
    source text DEFAULT 'manual'::text NOT NULL,
    links jsonb DEFAULT '[]'::jsonb NOT NULL,
    app_source_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by text NOT NULL,
    CONSTRAINT app_list_entries_action_check CHECK ((action = ANY (ARRAY['allow'::text, 'block'::text])))
);

--
-- Name: app_list_rules; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_list_rules (
    id uuid NOT NULL,
    list_id uuid NOT NULL,
    rule jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by text NOT NULL
);

--
-- Name: app_list_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_list_versions (
    list_id uuid NOT NULL,
    version integer NOT NULL,
    entries jsonb NOT NULL,
    note text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by text NOT NULL
);

--
-- Name: app_lists; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_lists (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    platform text NOT NULL,
    kind text NOT NULL,
    description text,
    publish_mode text DEFAULT 'manual'::text NOT NULL,
    auto_link boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT app_lists_kind_check CHECK ((kind = ANY (ARRAY['allow'::text, 'block'::text]))),
    CONSTRAINT app_lists_platform_check CHECK ((platform = ANY (ARRAY['windows'::text, 'linux'::text, 'android'::text]))),
    CONSTRAINT app_lists_publish_mode_check CHECK ((publish_mode = ANY (ARRAY['manual'::text, 'auto'::text])))
);

--
-- Name: app_rollouts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_rollouts (
    id bigint NOT NULL,
    tenant_id uuid NOT NULL,
    source_id uuid NOT NULL,
    group_id uuid NOT NULL,
    version text NOT NULL,
    policy_id uuid NOT NULL,
    policy_version bigint NOT NULL,
    rolled_by text NOT NULL,
    rolled_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: app_rollouts_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.app_rollouts_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: app_rollouts_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.app_rollouts_id_seq OWNED BY public.app_rollouts.id;

--
-- Name: app_sources; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_sources (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    feed_id uuid NOT NULL,
    package_id text NOT NULL,
    app_id uuid NOT NULL,
    approval text DEFAULT 'manual'::text NOT NULL,
    quarantine_days integer DEFAULT 7 NOT NULL,
    min_watch_hours integer DEFAULT 24 NOT NULL,
    include_prerelease boolean DEFAULT false NOT NULL,
    prefs jsonb DEFAULT '{}'::jsonb NOT NULL,
    keep_versions integer DEFAULT 20 NOT NULL,
    baseline_done boolean DEFAULT false NOT NULL,
    halted_reason text,
    halted_at timestamp with time zone,
    last_poll_at timestamp with time zone,
    last_error text,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    history_min_approvals integer DEFAULT 3 NOT NULL,
    sync_details boolean DEFAULT true NOT NULL,
    keep_previous_approved integer,
    scan_mode text,
    CONSTRAINT app_sources_approval_check CHECK ((approval = ANY (ARRAY['manual'::text, 'automatic'::text, 'after_history'::text]))),
    CONSTRAINT app_sources_history_min_approvals_check CHECK (((history_min_approvals >= 1) AND (history_min_approvals <= 50))),
    CONSTRAINT app_sources_keep_previous_approved_check CHECK (((keep_previous_approved >= 0) AND (keep_previous_approved <= 50))),
    CONSTRAINT app_sources_keep_versions_check CHECK (((keep_versions >= 1) AND (keep_versions <= 200))),
    CONSTRAINT app_sources_min_watch_hours_check CHECK (((min_watch_hours >= 0) AND (min_watch_hours <= 720))),
    CONSTRAINT app_sources_quarantine_days_check CHECK (((quarantine_days >= 0) AND (quarantine_days <= 90))),
    CONSTRAINT app_sources_scan_mode_check CHECK ((scan_mode = ANY (ARRAY['off'::text, 'warn'::text, 'block'::text])))
);

--
-- Name: app_template_items; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_template_items (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    source_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    template_id text NOT NULL,
    app_key text NOT NULL,
    status text DEFAULT 'waiting'::text NOT NULL,
    detail text,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    offered_at timestamp with time zone,
    CONSTRAINT app_template_items_status_check CHECK ((status = ANY (ARRAY['waiting'::text, 'offered'::text, 'failed'::text])))
);

--
-- Name: app_update_rules; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_update_rules (
    tenant_id uuid NOT NULL,
    source_id uuid NOT NULL,
    group_id uuid NOT NULL,
    rollout text DEFAULT 'automatic'::text NOT NULL,
    extra_days integer DEFAULT 0 NOT NULL,
    pinned_version text,
    updated_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT app_update_rules_extra_days_check CHECK (((extra_days >= 0) AND (extra_days <= 90))),
    CONSTRAINT app_update_rules_rollout_check CHECK ((rollout = ANY (ARRAY['automatic'::text, 'manual'::text])))
);

--
-- Name: app_upstream_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_upstream_versions (
    tenant_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version text NOT NULL,
    published_at timestamp with time zone,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    baseline boolean DEFAULT false NOT NULL,
    listed boolean DEFAULT true NOT NULL,
    moderated_ok boolean,
    prerelease boolean DEFAULT false NOT NULL,
    last_checked_at timestamp with time zone DEFAULT now() NOT NULL,
    status text DEFAULT 'quarantined'::text NOT NULL,
    status_reason text,
    ready_at timestamp with time zone,
    converted_at timestamp with time zone,
    convert_error text,
    review jsonb DEFAULT '[]'::jsonb NOT NULL,
    resolved jsonb,
    setting jsonb,
    sha256 text,
    size bigint,
    approved_by text,
    approved_at timestamp with time zone,
    approval_rule text,
    CONSTRAINT app_upstream_versions_status_check CHECK ((status = ANY (ARRAY['quarantined'::text, 'ready'::text, 'approved'::text, 'rejected'::text, 'withdrawn'::text, 'needs_review'::text, 'retired'::text])))
);

--
-- Name: app_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_versions (
    tenant_id uuid NOT NULL,
    app_id uuid NOT NULL,
    version_code bigint NOT NULL,
    version_name text,
    sha256 text NOT NULL,
    size bigint NOT NULL,
    signing_cert_sha256 text,
    min_sdk integer,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: approval_rules; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.approval_rules (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    priority integer DEFAULT 100 NOT NULL,
    item_kind text DEFAULT 'os_update'::text NOT NULL,
    classifications text[] DEFAULT '{}'::text[] NOT NULL,
    severities text[] DEFAULT '{}'::text[] NOT NULL,
    products text[] DEFAULT '{}'::text[] NOT NULL,
    superseding_only boolean DEFAULT false NOT NULL,
    delay_days integer DEFAULT 0 NOT NULL,
    group_id uuid,
    action text DEFAULT 'install'::text NOT NULL,
    route text DEFAULT 'auto'::text NOT NULL,
    deadline_days integer,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT approval_rules_action_check CHECK ((action = ANY (ARRAY['install'::text, 'optional'::text]))),
    CONSTRAINT approval_rules_deadline_days_check CHECK (((deadline_days >= 0) AND (deadline_days <= 365))),
    CONSTRAINT approval_rules_delay_days_check CHECK (((delay_days >= 0) AND (delay_days <= 365))),
    CONSTRAINT approval_rules_item_kind_check CHECK ((item_kind = 'os_update'::text)),
    CONSTRAINT approval_rules_name_check CHECK (((length(name) >= 1) AND (length(name) <= 100))),
    CONSTRAINT approval_rules_route_check CHECK ((route = ANY (ARRAY['auto'::text, 'wsus'::text, 'agent'::text])))
);

--
-- Name: apps; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.apps (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    platform text NOT NULL,
    identifier text NOT NULL,
    name text NOT NULL,
    description text,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    icon_sha256 text,
    icon_type text,
    icon_url text,
    details_synced_at timestamp with time zone,
    CONSTRAINT apps_platform_check CHECK ((platform = ANY (ARRAY['windows'::text, 'linux'::text, 'android'::text])))
);

--
-- Name: audit_log; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_log (
    id bigint NOT NULL,
    hash_version smallint DEFAULT 1 NOT NULL,
    tenant_id uuid NOT NULL,
    at timestamp with time zone NOT NULL,
    actor text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    detail jsonb DEFAULT '{}'::jsonb NOT NULL,
    prev_hash text,
    hash text NOT NULL
);

--
-- Name: audit_log_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.audit_log_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: audit_log_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.audit_log_id_seq OWNED BY public.audit_log.id;

--
-- Name: boot_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.boot_codes (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    code_hash text NOT NULL,
    description text,
    profile_id uuid NOT NULL,
    max_uses integer NOT NULL,
    use_count integer DEFAULT 0 NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT boot_codes_max_uses_check CHECK ((max_uses > 0))
);

--
-- Name: boot_hosts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.boot_hosts (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    smbios_uuid text,
    serial text,
    macs text[] DEFAULT '{}'::text[] NOT NULL,
    manufacturer text,
    product text,
    asset_tag text,
    arch text,
    platform text,
    registered boolean DEFAULT false NOT NULL,
    profile_id uuid,
    hostname text,
    device_id uuid,
    reinstall_profile_id uuid,
    reinstall_until timestamp with time zone,
    reinstall_by text,
    last_boot_at timestamp with time zone,
    last_ip text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    network jsonb
);

--
-- Name: boot_images; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.boot_images (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    os_family text NOT NULL,
    version text,
    sha256 text NOT NULL,
    size bigint NOT NULL,
    kernel_path text,
    initrd_path text,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_at timestamp with time zone,
    arch text,
    CONSTRAINT boot_images_arch_check CHECK (((arch IS NULL) OR (arch = ANY (ARRAY['x86_64'::text, 'aarch64'::text, 'i686'::text])))),
    CONSTRAINT boot_images_sha256_check CHECK ((sha256 ~ '^[0-9a-f]{64}$'::text))
);

--
-- Name: boot_pairings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.boot_pairings (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    host_id uuid NOT NULL,
    key_hash text NOT NULL,
    number text NOT NULL,
    kind text NOT NULL,
    client_ip text NOT NULL,
    status text DEFAULT 'waiting'::text NOT NULL,
    profile_id uuid,
    hostname text,
    decided_by text,
    decided_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT boot_pairings_kind_check CHECK ((kind = ANY (ARRAY['new'::text, 'reinstall'::text]))),
    CONSTRAINT boot_pairings_status_check CHECK ((status = ANY (ARRAY['waiting'::text, 'approved'::text, 'rejected'::text, 'expired'::text, 'used'::text])))
);

--
-- Name: boot_profiles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.boot_profiles (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    image_id uuid NOT NULL,
    device_group_id uuid,
    format text DEFAULT 'boot_profile@1'::text NOT NULL,
    settings jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_at timestamp with time zone
);

--
-- Name: boot_session_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.boot_session_events (
    id bigint NOT NULL,
    session_id uuid NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    kind text NOT NULL,
    message text,
    data jsonb
);

--
-- Name: boot_session_events_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.boot_session_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: boot_session_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.boot_session_events_id_seq OWNED BY public.boot_session_events.id;

--
-- Name: boot_sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.boot_sessions (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    host_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    image_id uuid NOT NULL,
    image_sha256 text NOT NULL,
    kind text NOT NULL,
    started_via text NOT NULL,
    approved_by text,
    key_hash text NOT NULL,
    client_ip text NOT NULL,
    hostname text,
    device_group_id uuid,
    replaces_device_id uuid,
    enrollment_token_id uuid,
    device_id uuid,
    status text DEFAULT 'approved'::text NOT NULL,
    fetches integer DEFAULT 0 NOT NULL,
    last_message text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    finished_at timestamp with time zone,
    installer_ip text,
    CONSTRAINT boot_sessions_kind_check CHECK ((kind = ANY (ARRAY['install'::text, 'recover'::text]))),
    CONSTRAINT boot_sessions_status_check CHECK ((status = ANY (ARRAY['approved'::text, 'installing'::text, 'first_boot'::text, 'enrolled'::text, 'compliant'::text, 'failed'::text, 'expired'::text, 'cancelled'::text])))
);

--
-- Name: cert_authorities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cert_authorities (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    role text NOT NULL,
    status text NOT NULL,
    csr_pem text,
    cert_pem text,
    cert_sha256 text,
    key_kek_kid text,
    key_wrapped text,
    not_after timestamp with time zone,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    activated_at timestamp with time zone,
    CONSTRAINT cert_authorities_role_check CHECK ((role = ANY (ARRAY['root'::text, 'device_identity'::text, 'server_tls'::text, 'network'::text]))),
    CONSTRAINT cert_authorities_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'active'::text, 'retired'::text])))
);

--
-- Name: cleanup_runs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.cleanup_runs (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    triggered_by text NOT NULL,
    deleted_files boolean DEFAULT false NOT NULL,
    summary jsonb DEFAULT '{}'::jsonb NOT NULL
);

--
-- Name: compliance_results; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.compliance_results (
    id bigint NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    setting_id text NOT NULL,
    profile_id text NOT NULL,
    profile_version bigint NOT NULL,
    rule_id text NOT NULL,
    outcome text NOT NULL,
    actual text,
    detail text,
    checked_at timestamp with time zone NOT NULL
);

--
-- Name: compliance_results_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.compliance_results_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: compliance_results_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.compliance_results_id_seq OWNED BY public.compliance_results.id;

--
-- Name: content_blobs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.content_blobs (
    tenant_id uuid NOT NULL,
    sha256 text NOT NULL,
    size bigint NOT NULL,
    media_type text NOT NULL,
    filename text,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT content_blobs_sha256_check CHECK ((sha256 ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT content_blobs_size_check CHECK ((size >= 0))
);

--
-- Name: credential_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.credential_requests (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    account text NOT NULL,
    counter bigint,
    reason text NOT NULL,
    requested_by text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    decided_by text,
    decided_at timestamp with time zone,
    used_at timestamp with time zone,
    CONSTRAINT credential_requests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'denied'::text, 'used'::text])))
);

--
-- Name: credential_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.credential_versions (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    account text NOT NULL,
    counter bigint NOT NULL,
    epoch text NOT NULL,
    vault_kid text NOT NULL,
    sealed jsonb NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    reason text NOT NULL,
    boot_id text,
    detail text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    applied_at timestamp with time zone,
    key_id text,
    CONSTRAINT credential_versions_counter_check CHECK ((counter > 0)),
    CONSTRAINT credential_versions_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'applied'::text, 'failed'::text, 'uncertain'::text])))
);

--
-- Name: deployment_rollouts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.deployment_rollouts (
    tenant_id uuid NOT NULL,
    kind text NOT NULL,
    item_id text NOT NULL,
    label text,
    phase text NOT NULL,
    phase_started_at timestamp with time zone NOT NULL,
    promoted_at timestamp with time zone,
    promoted_by text,
    stats jsonb DEFAULT '{}'::jsonb NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: device_apps; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_apps (
    device_id uuid NOT NULL,
    app_key text NOT NULL,
    name text NOT NULL,
    version text,
    publisher text,
    source text,
    first_seen timestamp with time zone NOT NULL,
    last_seen timestamp with time zone NOT NULL
);

--
-- Name: device_commands; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_commands (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    type text NOT NULL,
    params jsonb DEFAULT '{}'::jsonb NOT NULL,
    envelope jsonb NOT NULL,
    kid text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_by text NOT NULL,
    status text DEFAULT 'queued'::text NOT NULL,
    result_detail text,
    result_at timestamp with time zone,
    acked_at timestamp with time zone,
    CONSTRAINT device_commands_status_check CHECK ((status = ANY (ARRAY['queued'::text, 'pending'::text, 'done'::text, 'failed'::text, 'rejected'::text, 'unsupported'::text, 'unknown'::text, 'expired'::text])))
);

--
-- Name: device_compliance; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_compliance (
    device_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    setting_id text NOT NULL,
    profile_id text NOT NULL,
    profile_version bigint NOT NULL,
    state text NOT NULL,
    score smallint,
    counts jsonb NOT NULL,
    results_sha256 text NOT NULL,
    checked_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone NOT NULL
);

--
-- Name: device_credentials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_credentials (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    account text NOT NULL,
    current_counter bigint,
    state text DEFAULT 'never'::text NOT NULL,
    reported_counter bigint,
    reported_epoch text,
    reported_at timestamp with time zone,
    grace_hours integer DEFAULT 8 NOT NULL,
    rollback_detected_at timestamp with time zone,
    rollback_counter bigint,
    rotate_requested_at timestamp with time zone,
    rotate_requested_by text,
    rotate_after timestamp with time zone,
    last_viewed_at timestamp with time zone,
    last_viewed_by text,
    rotated_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    checked_out_by text,
    checked_out_at timestamp with time zone,
    checked_out_until timestamp with time zone,
    label text,
    CONSTRAINT device_credentials_state_check CHECK ((state = ANY (ARRAY['never'::text, 'ok'::text, 'rollback'::text, 'unknown'::text])))
);

--
-- Name: device_groups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_groups (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    deleted_by text
);

--
-- Name: device_inventory; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_inventory (
    device_id uuid NOT NULL,
    section text NOT NULL,
    data jsonb NOT NULL,
    sha256 text NOT NULL,
    observed_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: device_reports; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_reports (
    id bigint NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    observed_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    merged_policy_sha256 text,
    settings jsonb DEFAULT '[]'::jsonb NOT NULL,
    events jsonb DEFAULT '[]'::jsonb NOT NULL
);

--
-- Name: device_reports_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.device_reports_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: device_reports_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.device_reports_id_seq OWNED BY public.device_reports.id;

--
-- Name: device_security_tools; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_security_tools (
    device_id uuid NOT NULL,
    product_key text NOT NULL,
    name text NOT NULL,
    vendor text,
    categories text[] DEFAULT '{}'::text[] NOT NULL,
    version text,
    running boolean,
    enabled boolean,
    sig_version text,
    sig_updated_at timestamp with time zone,
    sig_up_to_date boolean,
    first_seen timestamp with time zone NOT NULL,
    last_seen timestamp with time zone NOT NULL
);

--
-- Name: device_user_accounts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_user_accounts (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    end_user_id uuid NOT NULL,
    account_name text NOT NULL,
    account_type text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_signin_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: devices; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.devices (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    platform text NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    hostname text,
    serial text,
    os_version text,
    agent_version text,
    device_group_id uuid,
    enrollment_token_id uuid,
    credential_hash text,
    previous_credential_hash text,
    previous_credential_expires_at timestamp with time zone,
    credential_rotated_at timestamp with time zone,
    cert_fingerprint text,
    enrollment_detected jsonb,
    enrolled_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone,
    management_mode text,
    merged_policy_sha256 text,
    compliance text,
    last_report_at timestamp with time zone,
    offline_secret_enc text,
    offline_secret_prev_enc text,
    offline_secret_rotated_at timestamp with time zone,
    asset_tag text,
    asset_tag_source text,
    imeis text[] DEFAULT '{}'::text[] NOT NULL,
    primary_user_id uuid,
    CONSTRAINT devices_asset_tag_source_check CHECK ((asset_tag_source = ANY (ARRAY['admin'::text, 'device'::text]))),
    CONSTRAINT devices_platform_check CHECK ((platform = ANY (ARRAY['windows'::text, 'linux'::text, 'android'::text]))),
    CONSTRAINT devices_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'active'::text, 'lost'::text, 'retired'::text])))
);

--
-- Name: driver_catalog_status; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.driver_catalog_status (
    tenant_id uuid NOT NULL,
    ok_at timestamp with time zone,
    changed_at timestamp with time zone,
    changed_error text
);

--
-- Name: driver_lookups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.driver_lookups (
    tenant_id uuid NOT NULL,
    hardware_id text NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    checked_at timestamp with time zone,
    found integer DEFAULT 0 NOT NULL,
    error text,
    CONSTRAINT driver_lookups_hardware_id_check CHECK (((length(hardware_id) >= 3) AND (length(hardware_id) <= 400)))
);

--
-- Name: driver_managed_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.driver_managed_policies (
    tenant_id uuid NOT NULL,
    device_group_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    value jsonb
);

--
-- Name: driver_updates; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.driver_updates (
    tenant_id uuid NOT NULL,
    update_id text NOT NULL,
    title text NOT NULL,
    driver_class text,
    provider text,
    company text,
    manufacturer text,
    version text,
    version_date date,
    last_modified date,
    architectures text[] DEFAULT '{}'::text[] NOT NULL,
    products text[] DEFAULT '{}'::text[] NOT NULL,
    hardware_ids text[] DEFAULT '{}'::text[] NOT NULL,
    restart_behavior text,
    user_input boolean,
    size bigint,
    found_for text NOT NULL,
    found_at timestamp with time zone DEFAULT now() NOT NULL,
    checked_at timestamp with time zone DEFAULT now() NOT NULL,
    file_url text,
    file_sha1 text,
    file_sha256 text,
    file_size bigint,
    fetched_at timestamp with time zone,
    fetch_error text,
    signer text,
    signed_at timestamp with time zone,
    signature_checked_at timestamp with time zone,
    signature_error text,
    CONSTRAINT driver_updates_file_sha1_check CHECK ((file_sha1 ~ '^[0-9a-f]{40}$'::text)),
    CONSTRAINT driver_updates_file_sha256_check CHECK ((file_sha256 ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT driver_updates_update_id_check CHECK ((update_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text))
);

--
-- Name: end_users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.end_users (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    username text NOT NULL,
    display_name text DEFAULT ''::text NOT NULL,
    email text,
    department text,
    employee_id text,
    notes text,
    source text DEFAULT 'local'::text NOT NULL,
    disabled_at timestamp with time zone,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    password_hash text,
    password_set_at timestamp with time zone,
    must_change boolean DEFAULT false NOT NULL,
    failed_attempts integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone
);

--
-- Name: enrollment_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.enrollment_tokens (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    token_hash text NOT NULL,
    description text,
    platform text,
    device_group_id uuid,
    max_uses integer DEFAULT 1 NOT NULL,
    use_count integer DEFAULT 0 NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    used_at timestamp with time zone,
    revoked_at timestamp with time zone,
    management_mode text,
    wifi_ssid text,
    boot_session_id uuid,
    bound_serial text,
    replaces_device_id uuid,
    CONSTRAINT enrollment_tokens_max_uses_check CHECK ((max_uses > 0)),
    CONSTRAINT enrollment_tokens_platform_check CHECK ((platform = ANY (ARRAY['windows'::text, 'linux'::text, 'android'::text]))),
    CONSTRAINT enrollment_tokens_use_count_check CHECK ((use_count >= 0))
);

--
-- Name: feed_indexes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.feed_indexes (
    tenant_id uuid NOT NULL,
    feed_id uuid NOT NULL,
    release_sha256 text,
    release_date timestamp with time zone,
    signed boolean DEFAULT false NOT NULL,
    packages integer DEFAULT 0 NOT NULL,
    refreshed_at timestamp with time zone,
    error text,
    requested_at timestamp with time zone
);

--
-- Name: feed_lookups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.feed_lookups (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    query text NOT NULL,
    publisher text,
    platform text,
    app_key text,
    status text DEFAULT 'pending'::text NOT NULL,
    results jsonb,
    error text,
    requested_by text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    feed_id uuid,
    skip integer DEFAULT 0 NOT NULL,
    CONSTRAINT feed_lookups_query_length CHECK ((length(query) <= 100)),
    CONSTRAINT feed_lookups_skip_check CHECK (((skip >= 0) AND (skip <= 100000))),
    CONSTRAINT feed_lookups_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'done'::text, 'failed'::text])))
);

--
-- Name: feed_packages; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.feed_packages (
    tenant_id uuid NOT NULL,
    feed_id uuid NOT NULL,
    package_id text NOT NULL,
    version text NOT NULL,
    publisher text,
    description text,
    section text,
    homepage text,
    name text,
    keywords text
);

--
-- Name: group_manifests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.group_manifests (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    revision bigint NOT NULL,
    envelope jsonb NOT NULL,
    kid text NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT group_manifests_revision_check CHECK ((revision > 0))
);

--
-- Name: group_policy_assignments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.group_policy_assignments (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    version bigint NOT NULL,
    priority integer NOT NULL
);

--
-- Name: inventory_changes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.inventory_changes (
    id bigint NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    section text NOT NULL,
    item text NOT NULL,
    change text NOT NULL,
    old_value jsonb,
    new_value jsonb,
    observed_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT inventory_changes_change_check CHECK ((change = ANY (ARRAY['added'::text, 'removed'::text, 'changed'::text])))
);

--
-- Name: inventory_changes_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.inventory_changes_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: inventory_changes_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.inventory_changes_id_seq OWNED BY public.inventory_changes.id;

--
-- Name: issued_certs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.issued_certs (
    sha256 text NOT NULL,
    tenant_id uuid NOT NULL,
    ca_id uuid NOT NULL,
    device_id uuid,
    serial_hex text NOT NULL,
    subject text NOT NULL,
    not_before timestamp with time zone NOT NULL,
    not_after timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    revocation_reason text
);

--
-- Name: key_manifests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.key_manifests (
    tenant_id uuid NOT NULL,
    version bigint NOT NULL,
    format text NOT NULL,
    body jsonb NOT NULL,
    kid text NOT NULL,
    signature text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT key_manifests_version_check CHECK ((version > 0))
);

--
-- Name: login_challenges; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.login_challenges (
    token_hash text NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    webauthn_challenge text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: oidc_logins; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.oidc_logins (
    state text NOT NULL,
    tenant_id uuid NOT NULL,
    nonce text NOT NULL,
    pkce_verifier text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    step_up_session uuid
);

--
-- Name: oidc_providers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.oidc_providers (
    tenant_id uuid NOT NULL,
    issuer text NOT NULL,
    client_id text NOT NULL,
    client_secret_enc text,
    redirect_uri text NOT NULL,
    groups_claim text DEFAULT 'groups'::text NOT NULL,
    role_mappings jsonb DEFAULT '[]'::jsonb NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: os_update_catalogs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.os_update_catalogs (
    tenant_id uuid NOT NULL,
    sha256 text NOT NULL,
    created text,
    updates integer DEFAULT 0 NOT NULL,
    imported_by text NOT NULL,
    imported_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT os_update_catalogs_sha256_check CHECK ((sha256 ~ '^[0-9a-f]{64}$'::text))
);

--
-- Name: os_update_files; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.os_update_files (
    tenant_id uuid NOT NULL,
    update_id text NOT NULL,
    digest text NOT NULL,
    name text NOT NULL,
    url text NOT NULL,
    content_sha256 text,
    CONSTRAINT os_update_files_content_sha256_check CHECK ((content_sha256 ~ '^[0-9a-f]{64}$'::text))
);

--
-- Name: os_updates; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.os_updates (
    tenant_id uuid NOT NULL,
    update_id text NOT NULL,
    revision_number integer NOT NULL,
    revision_id bigint NOT NULL,
    kb text,
    title text NOT NULL,
    classification text,
    classification_name text,
    severity text,
    products text[] DEFAULT '{}'::text[] NOT NULL,
    product_names text[] DEFAULT '{}'::text[] NOT NULL,
    is_bundle boolean DEFAULT false NOT NULL,
    superseded_by text[] DEFAULT '{}'::text[] NOT NULL,
    supersedes text[] DEFAULT '{}'::text[] NOT NULL,
    published_at timestamp with time zone,
    catalog_sha256 text NOT NULL,
    imported_at timestamp with time zone DEFAULT now() NOT NULL,
    uninstallable boolean,
    CONSTRAINT os_updates_update_id_check CHECK ((update_id ~ '^[0-9a-f-]{36}$'::text))
);

--
-- Name: package_blocklist; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.package_blocklist (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    pattern text NOT NULL,
    feed_id uuid,
    reason text,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT package_blocklist_pattern_check CHECK (((length(pattern) >= 1) AND (length(pattern) <= 200))),
    CONSTRAINT package_blocklist_reason_check CHECK ((length(reason) <= 500))
);

--
-- Name: package_scan_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.package_scan_requests (
    tenant_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version text NOT NULL,
    requested_by text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: package_scans; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.package_scans (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    source_id uuid NOT NULL,
    version text NOT NULL,
    scanned_hash text NOT NULL,
    scanner text NOT NULL,
    verdict text NOT NULL,
    names text[] DEFAULT '{}'::text[] NOT NULL,
    detections bigint,
    engines bigint,
    engine_version text,
    signature_version text,
    report_url text,
    detail text,
    scanned_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT package_scans_scanner_check CHECK ((scanner = ANY (ARRAY['clamav'::text, 'virustotal'::text]))),
    CONSTRAINT package_scans_verdict_check CHECK ((verdict = ANY (ARRAY['clean'::text, 'detected'::text, 'unknown'::text, 'error'::text, 'pending'::text])))
);

--
-- Name: policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.policies (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    description text,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    deleted_by text
);

--
-- Name: policy_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.policy_versions (
    tenant_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    version bigint NOT NULL,
    payload_sha256 text NOT NULL,
    envelope jsonb NOT NULL,
    kid text NOT NULL,
    published_by text NOT NULL,
    published_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT policy_versions_version_check CHECK ((version > 0))
);

--
-- Name: secret_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.secret_keys (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    kid text NOT NULL,
    purpose text NOT NULL,
    algorithm text NOT NULL,
    wrapped_key bytea,
    wrapped_by_kid text,
    status text DEFAULT 'active'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_at timestamp with time zone,
    CONSTRAINT secret_keys_purpose_check CHECK ((purpose = ANY (ARRAY['kek'::text, 'data'::text]))),
    CONSTRAINT secret_keys_status_check CHECK ((status = ANY (ARRAY['next'::text, 'active'::text, 'retiring'::text, 'retired'::text])))
);

--
-- Name: server_setting_override_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.server_setting_override_versions (
    id bigint NOT NULL,
    tenant_id uuid NOT NULL,
    device_group_id uuid NOT NULL,
    key text NOT NULL,
    version integer NOT NULL,
    value jsonb,
    changed_by text NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: server_setting_override_versions_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.server_setting_override_versions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: server_setting_override_versions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.server_setting_override_versions_id_seq OWNED BY public.server_setting_override_versions.id;

--
-- Name: server_setting_overrides; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.server_setting_overrides (
    tenant_id uuid NOT NULL,
    device_group_id uuid NOT NULL,
    key text NOT NULL,
    value jsonb NOT NULL,
    version integer NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT server_setting_overrides_key_check CHECK (((length(key) >= 1) AND (length(key) <= 100))),
    CONSTRAINT server_setting_overrides_version_check CHECK ((version > 0))
);

--
-- Name: server_setting_versions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.server_setting_versions (
    id bigint NOT NULL,
    tenant_id uuid NOT NULL,
    key text NOT NULL,
    version integer NOT NULL,
    value jsonb,
    secret boolean DEFAULT false NOT NULL,
    reset boolean DEFAULT false NOT NULL,
    changed_by text NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: server_setting_versions_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.server_setting_versions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: server_setting_versions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.server_setting_versions_id_seq OWNED BY public.server_setting_versions.id;

--
-- Name: server_settings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.server_settings (
    tenant_id uuid NOT NULL,
    key text NOT NULL,
    value jsonb,
    secret_sealed text,
    version integer NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT server_settings_check CHECK (((value IS NULL) OR (secret_sealed IS NULL))),
    CONSTRAINT server_settings_key_check CHECK (((length(key) >= 1) AND (length(key) <= 100))),
    CONSTRAINT server_settings_version_check CHECK ((version > 0))
);

--
-- Name: server_update_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.server_update_requests (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    version text NOT NULL,
    image text NOT NULL,
    digest text NOT NULL,
    from_version text NOT NULL,
    status text DEFAULT 'approved'::text NOT NULL,
    message text,
    automatic boolean DEFAULT false NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: setting_change_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.setting_change_requests (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    tenant_id uuid NOT NULL,
    changes jsonb NOT NULL,
    versions jsonb NOT NULL,
    summary jsonb NOT NULL,
    reason text,
    requested_by text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    decided_by text,
    decided_at timestamp with time zone,
    CONSTRAINT setting_change_requests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'applied'::text, 'denied'::text, 'stale'::text, 'withdrawn'::text])))
);

--
-- Name: settings_managed_policies; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.settings_managed_policies (
    tenant_id uuid NOT NULL,
    device_group_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    value jsonb NOT NULL
);

--
-- Name: signed_agent_releases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.signed_agent_releases (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    version text NOT NULL,
    kid text NOT NULL,
    envelope jsonb NOT NULL,
    payload_sha256 text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    halted_at timestamp with time zone,
    halted_by text
);

--
-- Name: signing_key_material; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.signing_key_material (
    tenant_id uuid NOT NULL,
    kid text NOT NULL,
    kek_kid text NOT NULL,
    wrapped text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: signing_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.signing_keys (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    role text NOT NULL,
    version integer NOT NULL,
    kid text NOT NULL,
    algorithm text DEFAULT 'ed25519'::text NOT NULL,
    public_key text NOT NULL,
    key_ref text,
    status text DEFAULT 'next'::text NOT NULL,
    valid_from timestamp with time zone NOT NULL,
    valid_until timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    activated_at timestamp with time zone,
    retiring_at timestamp with time zone,
    retired_at timestamp with time zone,
    revoked_at timestamp with time zone,
    revocation_reason text,
    CONSTRAINT signing_keys_role_check CHECK ((role = ANY (ARRAY['trust_root'::text, 'policy'::text, 'command'::text, 'release'::text, 'vault'::text]))),
    CONSTRAINT signing_keys_status_check CHECK ((status = ANY (ARRAY['next'::text, 'active'::text, 'retiring'::text, 'retired'::text, 'revoked'::text]))),
    CONSTRAINT signing_keys_version_check CHECK ((version > 0))
);

--
-- Name: staging_secrets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.staging_secrets (
    tenant_id uuid NOT NULL,
    key text NOT NULL,
    sealed text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT staging_secrets_key_check CHECK (((length(key) >= 1) AND (length(key) <= 100)))
);

--
-- Name: store_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.store_requests (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    feed_id uuid NOT NULL,
    package_id text NOT NULL,
    name text NOT NULL,
    reason text,
    user_name text,
    state text DEFAULT 'pending'::text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    decided_at timestamp with time zone,
    decided_by text,
    note text,
    app_id uuid,
    CONSTRAINT store_requests_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'approved'::text, 'denied'::text])))
);

--
-- Name: tenants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenants (
    id uuid NOT NULL,
    name text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: update_approvals; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.update_approvals (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    item_kind text NOT NULL,
    item_id text NOT NULL,
    group_id uuid,
    action text NOT NULL,
    route text DEFAULT 'auto'::text NOT NULL,
    deadline timestamp with time zone,
    approved_by text NOT NULL,
    approved_at timestamp with time zone DEFAULT now() NOT NULL,
    rule text,
    revoked_by text,
    revoked_at timestamp with time zone,
    CONSTRAINT update_approvals_action_check CHECK ((action = ANY (ARRAY['install'::text, 'optional'::text, 'uninstall'::text]))),
    CONSTRAINT update_approvals_item_id_check CHECK (((length(item_id) >= 1) AND (length(item_id) <= 200))),
    CONSTRAINT update_approvals_item_kind_check CHECK ((item_kind = ANY (ARRAY['os_update'::text, 'app_version'::text, 'driver'::text]))),
    CONSTRAINT update_approvals_route_check CHECK ((route = ANY (ARRAY['auto'::text, 'wsus'::text, 'agent'::text])))
);

--
-- Name: user_factors; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_factors (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    kind text NOT NULL,
    label text NOT NULL,
    secret_enc text,
    counter bigint DEFAULT 0 NOT NULL,
    credential_id text,
    public_key text,
    aaguid text,
    confirmed boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone,
    CONSTRAINT user_factors_kind_check CHECK ((kind = ANY (ARRAY['totp'::text, 'hotp'::text, 'webauthn'::text, 'recovery'::text])))
);

--
-- Name: user_signin_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_signin_events (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    end_user_id uuid,
    username text NOT NULL,
    result text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: web_apps; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.web_apps (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    name text NOT NULL,
    short_name text,
    description text,
    publisher text,
    category text,
    start_url text NOT NULL,
    scope text NOT NULL,
    display text DEFAULT 'standalone'::text NOT NULL,
    theme_color text,
    background_color text,
    icon_source_sha256 text,
    icons jsonb DEFAULT '[]'::jsonb NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    deleted_by text
);

--
-- Name: wsus_clients; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.wsus_clients (
    client_id text NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    dns_name text,
    os_build text,
    client_version text,
    registered_at timestamp with time zone,
    last_sync_at timestamp with time zone,
    last_report_at timestamp with time zone
);

--
-- Name: wsus_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.wsus_events (
    id bigint NOT NULL,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    client_id text NOT NULL,
    event_id integer NOT NULL,
    update_id text,
    hresult bigint DEFAULT 0 NOT NULL,
    at_target text,
    received_at timestamp with time zone DEFAULT now() NOT NULL
);

--
-- Name: wsus_events_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.wsus_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: wsus_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.wsus_events_id_seq OWNED BY public.wsus_events.id;

--
-- Name: app_list_decisions id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_list_decisions ALTER COLUMN id SET DEFAULT nextval('public.app_list_decisions_id_seq'::regclass);

--
-- Name: app_rollouts id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_rollouts ALTER COLUMN id SET DEFAULT nextval('public.app_rollouts_id_seq'::regclass);

--
-- Name: audit_log id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_log ALTER COLUMN id SET DEFAULT nextval('public.audit_log_id_seq'::regclass);

--
-- Name: boot_session_events id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_session_events ALTER COLUMN id SET DEFAULT nextval('public.boot_session_events_id_seq'::regclass);

--
-- Name: compliance_results id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_results ALTER COLUMN id SET DEFAULT nextval('public.compliance_results_id_seq'::regclass);

--
-- Name: device_reports id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_reports ALTER COLUMN id SET DEFAULT nextval('public.device_reports_id_seq'::regclass);

--
-- Name: inventory_changes id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inventory_changes ALTER COLUMN id SET DEFAULT nextval('public.inventory_changes_id_seq'::regclass);

--
-- Name: server_setting_override_versions id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_override_versions ALTER COLUMN id SET DEFAULT nextval('public.server_setting_override_versions_id_seq'::regclass);

--
-- Name: server_setting_versions id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_versions ALTER COLUMN id SET DEFAULT nextval('public.server_setting_versions_id_seq'::regclass);

--
-- Name: wsus_events id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.wsus_events ALTER COLUMN id SET DEFAULT nextval('public.wsus_events_id_seq'::regclass);

--
-- Name: address_bans address_bans_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.address_bans
    ADD CONSTRAINT address_bans_pkey PRIMARY KEY (address);

--
-- Name: admin_access_requests admin_access_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_access_requests
    ADD CONSTRAINT admin_access_requests_pkey PRIMARY KEY (id);

--
-- Name: admin_preferences admin_preferences_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_preferences
    ADD CONSTRAINT admin_preferences_pkey PRIMARY KEY (tenant_id, who);

--
-- Name: admin_sessions admin_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_sessions
    ADD CONSTRAINT admin_sessions_pkey PRIMARY KEY (id);

--
-- Name: admin_sessions admin_sessions_token_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_sessions
    ADD CONSTRAINT admin_sessions_token_hash_key UNIQUE (token_hash);

--
-- Name: admin_users admin_users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_users
    ADD CONSTRAINT admin_users_pkey PRIMARY KEY (id);

--
-- Name: admin_users admin_users_tenant_id_username_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_users
    ADD CONSTRAINT admin_users_tenant_id_username_key UNIQUE (tenant_id, username);

--
-- Name: admx_templates admx_templates_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admx_templates
    ADD CONSTRAINT admx_templates_pkey PRIMARY KEY (tenant_id, file_name);

--
-- Name: agent_release_rollouts agent_release_rollouts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_release_rollouts
    ADD CONSTRAINT agent_release_rollouts_pkey PRIMARY KEY (tenant_id, version);

--
-- Name: agent_releases agent_releases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_releases
    ADD CONSTRAINT agent_releases_pkey PRIMARY KEY (tenant_id, platform, flavour, version);

--
-- Name: agent_source_packages agent_source_packages_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_source_packages
    ADD CONSTRAINT agent_source_packages_pkey PRIMARY KEY (tenant_id, sha256);

--
-- Name: agent_source_state agent_source_state_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_source_state
    ADD CONSTRAINT agent_source_state_pkey PRIMARY KEY (tenant_id);

--
-- Name: agent_update_groups agent_update_groups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_update_groups
    ADD CONSTRAINT agent_update_groups_pkey PRIMARY KEY (tenant_id, device_group_id);

--
-- Name: agent_update_targets agent_update_targets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_update_targets
    ADD CONSTRAINT agent_update_targets_pkey PRIMARY KEY (id);

--
-- Name: api_tokens api_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_tokens
    ADD CONSTRAINT api_tokens_pkey PRIMARY KEY (id);

--
-- Name: api_tokens api_tokens_token_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_tokens
    ADD CONSTRAINT api_tokens_token_hash_key UNIQUE (token_hash);

--
-- Name: app_control_events app_control_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_events
    ADD CONSTRAINT app_control_events_pkey PRIMARY KEY (id);

--
-- Name: app_control_observations app_control_observations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_observations
    ADD CONSTRAINT app_control_observations_pkey PRIMARY KEY (device_id, day, identity_key);

--
-- Name: app_control_requests app_control_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_requests
    ADD CONSTRAINT app_control_requests_pkey PRIMARY KEY (id);

--
-- Name: app_control_training app_control_training_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_training
    ADD CONSTRAINT app_control_training_pkey PRIMARY KEY (id);

--
-- Name: app_feeds app_feeds_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_feeds
    ADD CONSTRAINT app_feeds_pkey PRIMARY KEY (id);

--
-- Name: app_feeds app_feeds_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_feeds
    ADD CONSTRAINT app_feeds_tenant_id_id_key UNIQUE (tenant_id, id);

--
-- Name: app_feeds app_feeds_tenant_id_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_feeds
    ADD CONSTRAINT app_feeds_tenant_id_name_key UNIQUE (tenant_id, name);

--
-- Name: app_inventory_links app_inventory_links_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_inventory_links
    ADD CONSTRAINT app_inventory_links_pkey PRIMARY KEY (tenant_id, platform, app_key);

--
-- Name: app_list_decisions app_list_decisions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_list_decisions
    ADD CONSTRAINT app_list_decisions_pkey PRIMARY KEY (id);

--
-- Name: app_list_entries app_list_entries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_list_entries
    ADD CONSTRAINT app_list_entries_pkey PRIMARY KEY (list_id, id);

--
-- Name: app_list_rules app_list_rules_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_list_rules
    ADD CONSTRAINT app_list_rules_pkey PRIMARY KEY (id);

--
-- Name: app_list_versions app_list_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_list_versions
    ADD CONSTRAINT app_list_versions_pkey PRIMARY KEY (list_id, version);

--
-- Name: app_lists app_lists_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_lists
    ADD CONSTRAINT app_lists_pkey PRIMARY KEY (id);

--
-- Name: app_rollouts app_rollouts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_rollouts
    ADD CONSTRAINT app_rollouts_pkey PRIMARY KEY (id);

--
-- Name: app_sources app_sources_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_sources
    ADD CONSTRAINT app_sources_pkey PRIMARY KEY (id);

--
-- Name: app_sources app_sources_tenant_id_app_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_sources
    ADD CONSTRAINT app_sources_tenant_id_app_id_key UNIQUE (tenant_id, app_id);

--
-- Name: app_sources app_sources_tenant_id_feed_id_package_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_sources
    ADD CONSTRAINT app_sources_tenant_id_feed_id_package_id_key UNIQUE (tenant_id, feed_id, package_id);

--
-- Name: app_sources app_sources_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_sources
    ADD CONSTRAINT app_sources_tenant_id_id_key UNIQUE (tenant_id, id);

--
-- Name: app_template_items app_template_items_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_template_items
    ADD CONSTRAINT app_template_items_pkey PRIMARY KEY (tenant_id, group_id, source_id);

--
-- Name: app_update_rules app_update_rules_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_update_rules
    ADD CONSTRAINT app_update_rules_pkey PRIMARY KEY (tenant_id, source_id, group_id);

--
-- Name: app_upstream_versions app_upstream_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_upstream_versions
    ADD CONSTRAINT app_upstream_versions_pkey PRIMARY KEY (tenant_id, source_id, version);

--
-- Name: app_versions app_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_versions
    ADD CONSTRAINT app_versions_pkey PRIMARY KEY (tenant_id, app_id, version_code);

--
-- Name: approval_rules approval_rules_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.approval_rules
    ADD CONSTRAINT approval_rules_pkey PRIMARY KEY (id);

--
-- Name: approval_rules approval_rules_tenant_id_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.approval_rules
    ADD CONSTRAINT approval_rules_tenant_id_name_key UNIQUE (tenant_id, name);

--
-- Name: apps apps_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.apps
    ADD CONSTRAINT apps_pkey PRIMARY KEY (id);

--
-- Name: apps apps_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.apps
    ADD CONSTRAINT apps_tenant_id_id_key UNIQUE (tenant_id, id);

--
-- Name: apps apps_tenant_id_platform_identifier_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.apps
    ADD CONSTRAINT apps_tenant_id_platform_identifier_key UNIQUE (tenant_id, platform, identifier);

--
-- Name: audit_log audit_log_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_log
    ADD CONSTRAINT audit_log_hash_key UNIQUE (hash);

--
-- Name: audit_log audit_log_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_log
    ADD CONSTRAINT audit_log_pkey PRIMARY KEY (id);

--
-- Name: boot_codes boot_codes_code_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_codes
    ADD CONSTRAINT boot_codes_code_hash_key UNIQUE (code_hash);

--
-- Name: boot_codes boot_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_codes
    ADD CONSTRAINT boot_codes_pkey PRIMARY KEY (id);

--
-- Name: boot_hosts boot_hosts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_hosts
    ADD CONSTRAINT boot_hosts_pkey PRIMARY KEY (id);

--
-- Name: boot_images boot_images_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_images
    ADD CONSTRAINT boot_images_pkey PRIMARY KEY (id);

--
-- Name: boot_images boot_images_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_images
    ADD CONSTRAINT boot_images_tenant_id_id_key UNIQUE (tenant_id, id);

--
-- Name: boot_pairings boot_pairings_key_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_pairings
    ADD CONSTRAINT boot_pairings_key_hash_key UNIQUE (key_hash);

--
-- Name: boot_pairings boot_pairings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_pairings
    ADD CONSTRAINT boot_pairings_pkey PRIMARY KEY (id);

--
-- Name: boot_profiles boot_profiles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_profiles
    ADD CONSTRAINT boot_profiles_pkey PRIMARY KEY (id);

--
-- Name: boot_profiles boot_profiles_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_profiles
    ADD CONSTRAINT boot_profiles_tenant_id_id_key UNIQUE (tenant_id, id);

--
-- Name: boot_profiles boot_profiles_tenant_id_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_profiles
    ADD CONSTRAINT boot_profiles_tenant_id_name_key UNIQUE (tenant_id, name);

--
-- Name: boot_session_events boot_session_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_session_events
    ADD CONSTRAINT boot_session_events_pkey PRIMARY KEY (id);

--
-- Name: boot_sessions boot_sessions_key_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_sessions
    ADD CONSTRAINT boot_sessions_key_hash_key UNIQUE (key_hash);

--
-- Name: boot_sessions boot_sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_sessions
    ADD CONSTRAINT boot_sessions_pkey PRIMARY KEY (id);

--
-- Name: cert_authorities cert_authorities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cert_authorities
    ADD CONSTRAINT cert_authorities_pkey PRIMARY KEY (id);

--
-- Name: cleanup_runs cleanup_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cleanup_runs
    ADD CONSTRAINT cleanup_runs_pkey PRIMARY KEY (id);

--
-- Name: compliance_results compliance_results_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_results
    ADD CONSTRAINT compliance_results_pkey PRIMARY KEY (id);

--
-- Name: content_blobs content_blobs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.content_blobs
    ADD CONSTRAINT content_blobs_pkey PRIMARY KEY (tenant_id, sha256);

--
-- Name: credential_requests credential_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_requests
    ADD CONSTRAINT credential_requests_pkey PRIMARY KEY (id);

--
-- Name: credential_versions credential_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_versions
    ADD CONSTRAINT credential_versions_pkey PRIMARY KEY (id);

--
-- Name: credential_versions credential_versions_tenant_id_device_id_account_counter_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_versions
    ADD CONSTRAINT credential_versions_tenant_id_device_id_account_counter_key UNIQUE (tenant_id, device_id, account, counter);

--
-- Name: deployment_rollouts deployment_rollouts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.deployment_rollouts
    ADD CONSTRAINT deployment_rollouts_pkey PRIMARY KEY (tenant_id, kind, item_id);

--
-- Name: device_apps device_apps_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_apps
    ADD CONSTRAINT device_apps_pkey PRIMARY KEY (device_id, app_key);

--
-- Name: device_commands device_commands_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_commands
    ADD CONSTRAINT device_commands_pkey PRIMARY KEY (id);

--
-- Name: device_compliance device_compliance_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_compliance
    ADD CONSTRAINT device_compliance_pkey PRIMARY KEY (device_id, setting_id);

--
-- Name: device_credentials device_credentials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_credentials
    ADD CONSTRAINT device_credentials_pkey PRIMARY KEY (tenant_id, device_id, account);

--
-- Name: device_groups device_groups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_groups
    ADD CONSTRAINT device_groups_pkey PRIMARY KEY (id);

--
-- Name: device_groups device_groups_tenant_id_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_groups
    ADD CONSTRAINT device_groups_tenant_id_name_key UNIQUE (tenant_id, name);

--
-- Name: device_inventory device_inventory_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_inventory
    ADD CONSTRAINT device_inventory_pkey PRIMARY KEY (device_id, section);

--
-- Name: device_reports device_reports_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_reports
    ADD CONSTRAINT device_reports_pkey PRIMARY KEY (id);

--
-- Name: device_security_tools device_security_tools_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_security_tools
    ADD CONSTRAINT device_security_tools_pkey PRIMARY KEY (device_id, product_key);

--
-- Name: device_user_accounts device_user_accounts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_user_accounts
    ADD CONSTRAINT device_user_accounts_pkey PRIMARY KEY (device_id, end_user_id);

--
-- Name: devices devices_cert_fingerprint_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT devices_cert_fingerprint_key UNIQUE (cert_fingerprint);

--
-- Name: devices devices_credential_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT devices_credential_hash_key UNIQUE (credential_hash);

--
-- Name: devices devices_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT devices_pkey PRIMARY KEY (id);

--
-- Name: devices devices_previous_credential_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT devices_previous_credential_hash_key UNIQUE (previous_credential_hash);

--
-- Name: driver_catalog_status driver_catalog_status_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_catalog_status
    ADD CONSTRAINT driver_catalog_status_pkey PRIMARY KEY (tenant_id);

--
-- Name: driver_lookups driver_lookups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_lookups
    ADD CONSTRAINT driver_lookups_pkey PRIMARY KEY (tenant_id, hardware_id);

--
-- Name: driver_managed_policies driver_managed_policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_managed_policies
    ADD CONSTRAINT driver_managed_policies_pkey PRIMARY KEY (tenant_id, device_group_id);

--
-- Name: driver_managed_policies driver_managed_policies_policy_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_managed_policies
    ADD CONSTRAINT driver_managed_policies_policy_id_key UNIQUE (policy_id);

--
-- Name: driver_updates driver_updates_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_updates
    ADD CONSTRAINT driver_updates_pkey PRIMARY KEY (tenant_id, update_id);

--
-- Name: end_users end_users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_users
    ADD CONSTRAINT end_users_pkey PRIMARY KEY (id);

--
-- Name: enrollment_tokens enrollment_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.enrollment_tokens
    ADD CONSTRAINT enrollment_tokens_pkey PRIMARY KEY (id);

--
-- Name: enrollment_tokens enrollment_tokens_token_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.enrollment_tokens
    ADD CONSTRAINT enrollment_tokens_token_hash_key UNIQUE (token_hash);

--
-- Name: feed_indexes feed_indexes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.feed_indexes
    ADD CONSTRAINT feed_indexes_pkey PRIMARY KEY (tenant_id, feed_id);

--
-- Name: feed_lookups feed_lookups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.feed_lookups
    ADD CONSTRAINT feed_lookups_pkey PRIMARY KEY (id);

--
-- Name: feed_packages feed_packages_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.feed_packages
    ADD CONSTRAINT feed_packages_pkey PRIMARY KEY (tenant_id, feed_id, package_id);

--
-- Name: group_manifests group_manifests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_manifests
    ADD CONSTRAINT group_manifests_pkey PRIMARY KEY (tenant_id, group_id, revision);

--
-- Name: group_policy_assignments group_policy_assignments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_policy_assignments
    ADD CONSTRAINT group_policy_assignments_pkey PRIMARY KEY (tenant_id, group_id, policy_id);

--
-- Name: inventory_changes inventory_changes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inventory_changes
    ADD CONSTRAINT inventory_changes_pkey PRIMARY KEY (id);

--
-- Name: issued_certs issued_certs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.issued_certs
    ADD CONSTRAINT issued_certs_pkey PRIMARY KEY (sha256);

--
-- Name: key_manifests key_manifests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.key_manifests
    ADD CONSTRAINT key_manifests_pkey PRIMARY KEY (tenant_id, version);

--
-- Name: login_challenges login_challenges_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.login_challenges
    ADD CONSTRAINT login_challenges_pkey PRIMARY KEY (token_hash);

--
-- Name: oidc_logins oidc_logins_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oidc_logins
    ADD CONSTRAINT oidc_logins_pkey PRIMARY KEY (state);

--
-- Name: oidc_providers oidc_providers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oidc_providers
    ADD CONSTRAINT oidc_providers_pkey PRIMARY KEY (tenant_id);

--
-- Name: os_update_catalogs os_update_catalogs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.os_update_catalogs
    ADD CONSTRAINT os_update_catalogs_pkey PRIMARY KEY (tenant_id, sha256);

--
-- Name: os_update_files os_update_files_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.os_update_files
    ADD CONSTRAINT os_update_files_pkey PRIMARY KEY (tenant_id, update_id, digest);

--
-- Name: os_updates os_updates_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.os_updates
    ADD CONSTRAINT os_updates_pkey PRIMARY KEY (tenant_id, update_id);

--
-- Name: package_blocklist package_blocklist_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.package_blocklist
    ADD CONSTRAINT package_blocklist_pkey PRIMARY KEY (id);

--
-- Name: package_scan_requests package_scan_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.package_scan_requests
    ADD CONSTRAINT package_scan_requests_pkey PRIMARY KEY (tenant_id, source_id, version);

--
-- Name: package_scans package_scans_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.package_scans
    ADD CONSTRAINT package_scans_pkey PRIMARY KEY (id);

--
-- Name: policies policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policies
    ADD CONSTRAINT policies_pkey PRIMARY KEY (id);

--
-- Name: policies policies_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policies
    ADD CONSTRAINT policies_tenant_id_id_key UNIQUE (tenant_id, id);

--
-- Name: policies policies_tenant_id_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policies
    ADD CONSTRAINT policies_tenant_id_name_key UNIQUE (tenant_id, name);

--
-- Name: policy_versions policy_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_versions
    ADD CONSTRAINT policy_versions_pkey PRIMARY KEY (tenant_id, policy_id, version);

--
-- Name: secret_keys secret_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.secret_keys
    ADD CONSTRAINT secret_keys_pkey PRIMARY KEY (id);

--
-- Name: secret_keys secret_keys_tenant_id_kid_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.secret_keys
    ADD CONSTRAINT secret_keys_tenant_id_kid_key UNIQUE (tenant_id, kid);

--
-- Name: server_setting_override_versions server_setting_override_versi_tenant_id_device_group_id_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_override_versions
    ADD CONSTRAINT server_setting_override_versi_tenant_id_device_group_id_key_key UNIQUE (tenant_id, device_group_id, key, version);

--
-- Name: server_setting_override_versions server_setting_override_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_override_versions
    ADD CONSTRAINT server_setting_override_versions_pkey PRIMARY KEY (id);

--
-- Name: server_setting_overrides server_setting_overrides_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_overrides
    ADD CONSTRAINT server_setting_overrides_pkey PRIMARY KEY (tenant_id, device_group_id, key);

--
-- Name: server_setting_versions server_setting_versions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_versions
    ADD CONSTRAINT server_setting_versions_pkey PRIMARY KEY (id);

--
-- Name: server_setting_versions server_setting_versions_tenant_id_key_version_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_versions
    ADD CONSTRAINT server_setting_versions_tenant_id_key_version_key UNIQUE (tenant_id, key, version);

--
-- Name: server_settings server_settings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_settings
    ADD CONSTRAINT server_settings_pkey PRIMARY KEY (tenant_id, key);

--
-- Name: server_update_requests server_update_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_update_requests
    ADD CONSTRAINT server_update_requests_pkey PRIMARY KEY (id);

--
-- Name: setting_change_requests setting_change_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.setting_change_requests
    ADD CONSTRAINT setting_change_requests_pkey PRIMARY KEY (id);

--
-- Name: settings_managed_policies settings_managed_policies_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.settings_managed_policies
    ADD CONSTRAINT settings_managed_policies_pkey PRIMARY KEY (tenant_id, device_group_id);

--
-- Name: settings_managed_policies settings_managed_policies_policy_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.settings_managed_policies
    ADD CONSTRAINT settings_managed_policies_policy_id_key UNIQUE (policy_id);

--
-- Name: signed_agent_releases signed_agent_releases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signed_agent_releases
    ADD CONSTRAINT signed_agent_releases_pkey PRIMARY KEY (id);

--
-- Name: signed_agent_releases signed_agent_releases_tenant_id_version_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signed_agent_releases
    ADD CONSTRAINT signed_agent_releases_tenant_id_version_key UNIQUE (tenant_id, version);

--
-- Name: signing_key_material signing_key_material_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_key_material
    ADD CONSTRAINT signing_key_material_pkey PRIMARY KEY (tenant_id, kid);

--
-- Name: signing_keys signing_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_keys
    ADD CONSTRAINT signing_keys_pkey PRIMARY KEY (id);

--
-- Name: signing_keys signing_keys_tenant_id_kid_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_keys
    ADD CONSTRAINT signing_keys_tenant_id_kid_key UNIQUE (tenant_id, kid);

--
-- Name: signing_keys signing_keys_tenant_id_role_version_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_keys
    ADD CONSTRAINT signing_keys_tenant_id_role_version_key UNIQUE (tenant_id, role, version);

--
-- Name: staging_secrets staging_secrets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.staging_secrets
    ADD CONSTRAINT staging_secrets_pkey PRIMARY KEY (tenant_id, key);

--
-- Name: store_requests store_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.store_requests
    ADD CONSTRAINT store_requests_pkey PRIMARY KEY (id);

--
-- Name: store_requests store_requests_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.store_requests
    ADD CONSTRAINT store_requests_tenant_id_id_key UNIQUE (tenant_id, id);

--
-- Name: tenants tenants_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT tenants_name_key UNIQUE (name);

--
-- Name: tenants tenants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT tenants_pkey PRIMARY KEY (id);

--
-- Name: update_approvals update_approvals_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.update_approvals
    ADD CONSTRAINT update_approvals_pkey PRIMARY KEY (id);

--
-- Name: user_factors user_factors_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_factors
    ADD CONSTRAINT user_factors_pkey PRIMARY KEY (id);

--
-- Name: user_signin_events user_signin_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_signin_events
    ADD CONSTRAINT user_signin_events_pkey PRIMARY KEY (id);

--
-- Name: web_apps web_apps_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.web_apps
    ADD CONSTRAINT web_apps_pkey PRIMARY KEY (id);

--
-- Name: web_apps web_apps_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.web_apps
    ADD CONSTRAINT web_apps_tenant_id_id_key UNIQUE (tenant_id, id);

--
-- Name: wsus_clients wsus_clients_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.wsus_clients
    ADD CONSTRAINT wsus_clients_pkey PRIMARY KEY (client_id);

--
-- Name: wsus_events wsus_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.wsus_events
    ADD CONSTRAINT wsus_events_pkey PRIMARY KEY (id);

--
-- Name: address_bans_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX address_bans_active ON public.address_bans USING btree (banned_until) WHERE (banned_until IS NOT NULL);

--
-- Name: admin_access_requests_device; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX admin_access_requests_device ON public.admin_access_requests USING btree (device_id, requested_at);

--
-- Name: admin_access_requests_open; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX admin_access_requests_open ON public.admin_access_requests USING btree (tenant_id, status, requested_at);

--
-- Name: agent_releases_one_current; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX agent_releases_one_current ON public.agent_releases USING btree (tenant_id, platform, flavour) WHERE is_current;

--
-- Name: agent_source_packages_state_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX agent_source_packages_state_idx ON public.agent_source_packages USING btree (tenant_id, state);

--
-- Name: agent_update_targets_device_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX agent_update_targets_device_idx ON public.agent_update_targets USING btree (tenant_id, device_id);

--
-- Name: agent_update_targets_group_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX agent_update_targets_group_idx ON public.agent_update_targets USING btree (tenant_id, device_group_id);

--
-- Name: api_tokens_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX api_tokens_tenant_idx ON public.api_tokens USING btree (tenant_id, created_at DESC);

--
-- Name: app_control_events_at_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_control_events_at_idx ON public.app_control_events USING btree (tenant_id, at DESC);

--
-- Name: app_control_events_device_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_control_events_device_idx ON public.app_control_events USING btree (tenant_id, device_id, at DESC);

--
-- Name: app_control_observations_day_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_control_observations_day_idx ON public.app_control_observations USING btree (tenant_id, day);

--
-- Name: app_control_observations_key_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_control_observations_key_idx ON public.app_control_observations USING btree (tenant_id, identity_key);

--
-- Name: app_control_requests_open_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_control_requests_open_idx ON public.app_control_requests USING btree (tenant_id, status, requested_at DESC);

--
-- Name: app_control_training_device_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_control_training_device_idx ON public.app_control_training USING btree (tenant_id, device_id, started_at DESC);

--
-- Name: app_inventory_links_source; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_inventory_links_source ON public.app_inventory_links USING btree (tenant_id, source_id);

--
-- Name: app_list_decisions_key_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_list_decisions_key_idx ON public.app_list_decisions USING btree (list_id, identity_key, id DESC);

--
-- Name: app_list_rules_list_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_list_rules_list_idx ON public.app_list_rules USING btree (list_id);

--
-- Name: app_lists_name_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX app_lists_name_idx ON public.app_lists USING btree (tenant_id, lower(name)) WHERE (deleted_at IS NULL);

--
-- Name: app_template_items_template; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_template_items_template ON public.app_template_items USING btree (tenant_id, group_id, template_id);

--
-- Name: app_template_items_waiting; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_template_items_waiting ON public.app_template_items USING btree (tenant_id) WHERE (status = 'waiting'::text);

--
-- Name: app_upstream_versions_open; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_upstream_versions_open ON public.app_upstream_versions USING btree (tenant_id, status) WHERE (status = ANY (ARRAY['quarantined'::text, 'ready'::text]));

--
-- Name: audit_log_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX audit_log_tenant_idx ON public.audit_log USING btree (tenant_id, id);

--
-- Name: boot_hosts_macs_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX boot_hosts_macs_idx ON public.boot_hosts USING gin (macs);

--
-- Name: boot_hosts_serial_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX boot_hosts_serial_idx ON public.boot_hosts USING btree (tenant_id, serial) WHERE (serial IS NOT NULL);

--
-- Name: boot_hosts_uuid_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX boot_hosts_uuid_idx ON public.boot_hosts USING btree (tenant_id, smbios_uuid) WHERE (smbios_uuid IS NOT NULL);

--
-- Name: boot_pairings_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX boot_pairings_tenant_idx ON public.boot_pairings USING btree (tenant_id, status, created_at DESC);

--
-- Name: boot_session_events_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX boot_session_events_idx ON public.boot_session_events USING btree (session_id, id);

--
-- Name: boot_sessions_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX boot_sessions_tenant_idx ON public.boot_sessions USING btree (tenant_id, created_at DESC);

--
-- Name: cert_authorities_one_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX cert_authorities_one_active ON public.cert_authorities USING btree (tenant_id, role) WHERE ((status = 'active'::text) AND (role <> 'root'::text));

--
-- Name: cleanup_runs_tenant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX cleanup_runs_tenant ON public.cleanup_runs USING btree (tenant_id, started_at DESC);

--
-- Name: compliance_results_device_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX compliance_results_device_idx ON public.compliance_results USING btree (device_id, setting_id, checked_at DESC);

--
-- Name: compliance_results_rule_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX compliance_results_rule_idx ON public.compliance_results USING btree (tenant_id, profile_id, rule_id, checked_at DESC);

--
-- Name: credential_requests_open; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX credential_requests_open ON public.credential_requests USING btree (tenant_id, status, requested_at);

--
-- Name: credential_versions_by_key_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX credential_versions_by_key_id ON public.credential_versions USING btree (tenant_id, key_id) WHERE (key_id IS NOT NULL);

--
-- Name: credential_versions_by_kid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX credential_versions_by_kid ON public.credential_versions USING btree (tenant_id, vault_kid);

--
-- Name: device_apps_key_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_apps_key_idx ON public.device_apps USING btree (app_key, version);

--
-- Name: device_commands_outbox_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_commands_outbox_idx ON public.device_commands USING btree (device_id, issued_at) WHERE (status = ANY (ARRAY['queued'::text, 'pending'::text]));

--
-- Name: device_compliance_profile_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_compliance_profile_idx ON public.device_compliance USING btree (tenant_id, profile_id);

--
-- Name: device_inventory_wu_client_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_inventory_wu_client_idx ON public.device_inventory USING btree (((data ->> 'windows_update_client_id'::text))) WHERE (section = 'os'::text);

--
-- Name: device_reports_device_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_reports_device_idx ON public.device_reports USING btree (device_id, id DESC);

--
-- Name: device_security_tools_key_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_security_tools_key_idx ON public.device_security_tools USING btree (product_key);

--
-- Name: device_user_accounts_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_user_accounts_tenant_idx ON public.device_user_accounts USING btree (tenant_id, end_user_id);

--
-- Name: devices_asset_tag_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX devices_asset_tag_idx ON public.devices USING btree (tenant_id, asset_tag);

--
-- Name: devices_imeis_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX devices_imeis_idx ON public.devices USING gin (imeis);

--
-- Name: devices_primary_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX devices_primary_user_idx ON public.devices USING btree (tenant_id, primary_user_id) WHERE (primary_user_id IS NOT NULL);

--
-- Name: devices_serial_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX devices_serial_idx ON public.devices USING btree (tenant_id, serial) WHERE (serial IS NOT NULL);

--
-- Name: devices_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX devices_tenant_idx ON public.devices USING btree (tenant_id, id);

--
-- Name: devices_tenant_serial_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX devices_tenant_serial_idx ON public.devices USING btree (tenant_id, serial);

--
-- Name: driver_updates_hwids; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX driver_updates_hwids ON public.driver_updates USING gin (hardware_ids);

--
-- Name: end_users_username_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX end_users_username_idx ON public.end_users USING btree (tenant_id, lower(username));

--
-- Name: enrollment_tokens_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX enrollment_tokens_tenant_idx ON public.enrollment_tokens USING btree (tenant_id, created_at DESC);

--
-- Name: feed_lookups_pending; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX feed_lookups_pending ON public.feed_lookups USING btree (tenant_id, requested_at) WHERE (status = 'pending'::text);

--
-- Name: feed_packages_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX feed_packages_name ON public.feed_packages USING btree (tenant_id, lower(package_id) text_pattern_ops);

--
-- Name: feed_packages_trgm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX feed_packages_trgm ON public.feed_packages USING gin (lower(((((package_id || ' '::text) || COALESCE(name, ''::text)) || ' '::text) || COALESCE(keywords, ''::text))) public.gin_trgm_ops);

--
-- Name: inventory_changes_device_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX inventory_changes_device_idx ON public.inventory_changes USING btree (device_id, id DESC);

--
-- Name: inventory_changes_item_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX inventory_changes_item_idx ON public.inventory_changes USING btree (tenant_id, section, item, observed_at);

--
-- Name: issued_certs_device_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX issued_certs_device_idx ON public.issued_certs USING btree (device_id, not_after DESC);

--
-- Name: os_update_files_digest; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX os_update_files_digest ON public.os_update_files USING btree (tenant_id, digest);

--
-- Name: os_updates_kb; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX os_updates_kb ON public.os_updates USING btree (tenant_id, kb);

--
-- Name: package_blocklist_unique; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX package_blocklist_unique ON public.package_blocklist USING btree (tenant_id, COALESCE(feed_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(pattern));

--
-- Name: package_scans_version; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX package_scans_version ON public.package_scans USING btree (tenant_id, source_id, version, scanned_at DESC);

--
-- Name: server_setting_versions_key; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX server_setting_versions_key ON public.server_setting_versions USING btree (tenant_id, key, id DESC);

--
-- Name: server_update_requests_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX server_update_requests_tenant_idx ON public.server_update_requests USING btree (tenant_id, created_at DESC);

--
-- Name: setting_change_requests_open; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX setting_change_requests_open ON public.setting_change_requests USING btree (tenant_id, requested_at DESC);

--
-- Name: signed_agent_releases_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX signed_agent_releases_tenant_idx ON public.signed_agent_releases USING btree (tenant_id, created_at DESC);

--
-- Name: signing_keys_one_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX signing_keys_one_active ON public.signing_keys USING btree (tenant_id, role) WHERE (status = 'active'::text);

--
-- Name: store_requests_device; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX store_requests_device ON public.store_requests USING btree (tenant_id, device_id, requested_at DESC);

--
-- Name: store_requests_open; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX store_requests_open ON public.store_requests USING btree (tenant_id, device_id, feed_id, lower(package_id)) WHERE (state = 'pending'::text);

--
-- Name: store_requests_state; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX store_requests_state ON public.store_requests USING btree (tenant_id, state, requested_at DESC);

--
-- Name: update_approvals_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX update_approvals_active ON public.update_approvals USING btree (tenant_id, item_kind, item_id, COALESCE(group_id, '00000000-0000-0000-0000-000000000000'::uuid)) WHERE (revoked_at IS NULL);

--
-- Name: update_approvals_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX update_approvals_group ON public.update_approvals USING btree (tenant_id, group_id) WHERE (revoked_at IS NULL);

--
-- Name: user_factors_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX user_factors_user_idx ON public.user_factors USING btree (user_id);

--
-- Name: user_signin_events_device_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX user_signin_events_device_idx ON public.user_signin_events USING btree (device_id, created_at DESC);

--
-- Name: web_apps_tenant_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX web_apps_tenant_name ON public.web_apps USING btree (tenant_id, lower(name)) WHERE (deleted_at IS NULL);

--
-- Name: wsus_clients_device_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX wsus_clients_device_idx ON public.wsus_clients USING btree (tenant_id, device_id);

--
-- Name: wsus_events_device_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX wsus_events_device_idx ON public.wsus_events USING btree (tenant_id, device_id, received_at DESC);

--
-- Name: app_rollouts app_rollouts_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER app_rollouts_append_only BEFORE DELETE OR UPDATE ON public.app_rollouts FOR EACH ROW EXECUTE FUNCTION public.mdm_refuse_change();

--
-- Name: app_versions app_versions_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER app_versions_append_only BEFORE DELETE OR UPDATE ON public.app_versions FOR EACH ROW EXECUTE FUNCTION public.mdm_refuse_change();

--
-- Name: audit_log audit_log_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER audit_log_append_only BEFORE DELETE OR UPDATE ON public.audit_log FOR EACH ROW EXECUTE FUNCTION public.mdm_refuse_change();

--
-- Name: device_reports device_reports_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER device_reports_append_only BEFORE DELETE OR UPDATE ON public.device_reports FOR EACH ROW EXECUTE FUNCTION public.mdm_refuse_change();

--
-- Name: inventory_changes inventory_changes_append_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER inventory_changes_append_only BEFORE DELETE OR UPDATE ON public.inventory_changes FOR EACH ROW EXECUTE FUNCTION public.mdm_refuse_change();

--
-- Name: update_approvals update_approvals_revoke_only; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER update_approvals_revoke_only BEFORE DELETE OR UPDATE ON public.update_approvals FOR EACH ROW EXECUTE FUNCTION public.update_approvals_revoke_only();

--
-- Name: admin_access_requests admin_access_requests_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_access_requests
    ADD CONSTRAINT admin_access_requests_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: admin_access_requests admin_access_requests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_access_requests
    ADD CONSTRAINT admin_access_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: admin_preferences admin_preferences_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_preferences
    ADD CONSTRAINT admin_preferences_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: admin_sessions admin_sessions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_sessions
    ADD CONSTRAINT admin_sessions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: admin_users admin_users_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_users
    ADD CONSTRAINT admin_users_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: admx_templates admx_templates_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admx_templates
    ADD CONSTRAINT admx_templates_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: agent_release_rollouts agent_release_rollouts_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_release_rollouts
    ADD CONSTRAINT agent_release_rollouts_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: agent_releases agent_releases_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_releases
    ADD CONSTRAINT agent_releases_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: agent_releases agent_releases_tenant_id_sha256_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_releases
    ADD CONSTRAINT agent_releases_tenant_id_sha256_fkey FOREIGN KEY (tenant_id, sha256) REFERENCES public.content_blobs(tenant_id, sha256);

--
-- Name: agent_source_packages agent_source_packages_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_source_packages
    ADD CONSTRAINT agent_source_packages_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: agent_source_state agent_source_state_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_source_state
    ADD CONSTRAINT agent_source_state_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: agent_update_groups agent_update_groups_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_update_groups
    ADD CONSTRAINT agent_update_groups_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: agent_update_targets agent_update_targets_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_update_targets
    ADD CONSTRAINT agent_update_targets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: api_tokens api_tokens_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_tokens
    ADD CONSTRAINT api_tokens_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_control_events app_control_events_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_events
    ADD CONSTRAINT app_control_events_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: app_control_events app_control_events_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_events
    ADD CONSTRAINT app_control_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_control_observations app_control_observations_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_observations
    ADD CONSTRAINT app_control_observations_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: app_control_observations app_control_observations_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_observations
    ADD CONSTRAINT app_control_observations_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_control_requests app_control_requests_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_requests
    ADD CONSTRAINT app_control_requests_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: app_control_requests app_control_requests_list_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_requests
    ADD CONSTRAINT app_control_requests_list_id_fkey FOREIGN KEY (list_id) REFERENCES public.app_lists(id);

--
-- Name: app_control_requests app_control_requests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_requests
    ADD CONSTRAINT app_control_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_control_training app_control_training_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_training
    ADD CONSTRAINT app_control_training_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: app_control_training app_control_training_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_control_training
    ADD CONSTRAINT app_control_training_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_feeds app_feeds_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_feeds
    ADD CONSTRAINT app_feeds_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_inventory_links app_inventory_links_source_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_inventory_links
    ADD CONSTRAINT app_inventory_links_source_id_fkey FOREIGN KEY (source_id) REFERENCES public.app_sources(id) ON DELETE CASCADE;

--
-- Name: app_inventory_links app_inventory_links_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_inventory_links
    ADD CONSTRAINT app_inventory_links_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_list_decisions app_list_decisions_list_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_list_decisions
    ADD CONSTRAINT app_list_decisions_list_id_fkey FOREIGN KEY (list_id) REFERENCES public.app_lists(id);

--
-- Name: app_list_decisions app_list_decisions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_list_decisions
    ADD CONSTRAINT app_list_decisions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_list_entries app_list_entries_list_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_list_entries
    ADD CONSTRAINT app_list_entries_list_id_fkey FOREIGN KEY (list_id) REFERENCES public.app_lists(id);

--
-- Name: app_list_rules app_list_rules_list_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_list_rules
    ADD CONSTRAINT app_list_rules_list_id_fkey FOREIGN KEY (list_id) REFERENCES public.app_lists(id);

--
-- Name: app_list_versions app_list_versions_list_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_list_versions
    ADD CONSTRAINT app_list_versions_list_id_fkey FOREIGN KEY (list_id) REFERENCES public.app_lists(id);

--
-- Name: app_lists app_lists_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_lists
    ADD CONSTRAINT app_lists_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_rollouts app_rollouts_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_rollouts
    ADD CONSTRAINT app_rollouts_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.device_groups(id);

--
-- Name: app_rollouts app_rollouts_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_rollouts
    ADD CONSTRAINT app_rollouts_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_rollouts app_rollouts_tenant_id_source_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_rollouts
    ADD CONSTRAINT app_rollouts_tenant_id_source_id_fkey FOREIGN KEY (tenant_id, source_id) REFERENCES public.app_sources(tenant_id, id);

--
-- Name: app_sources app_sources_tenant_id_app_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_sources
    ADD CONSTRAINT app_sources_tenant_id_app_id_fkey FOREIGN KEY (tenant_id, app_id) REFERENCES public.apps(tenant_id, id);

--
-- Name: app_sources app_sources_tenant_id_feed_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_sources
    ADD CONSTRAINT app_sources_tenant_id_feed_id_fkey FOREIGN KEY (tenant_id, feed_id) REFERENCES public.app_feeds(tenant_id, id);

--
-- Name: app_sources app_sources_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_sources
    ADD CONSTRAINT app_sources_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_template_items app_template_items_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_template_items
    ADD CONSTRAINT app_template_items_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.device_groups(id);

--
-- Name: app_template_items app_template_items_policy_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_template_items
    ADD CONSTRAINT app_template_items_policy_id_fkey FOREIGN KEY (policy_id) REFERENCES public.policies(id);

--
-- Name: app_template_items app_template_items_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_template_items
    ADD CONSTRAINT app_template_items_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_update_rules app_update_rules_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_update_rules
    ADD CONSTRAINT app_update_rules_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.device_groups(id);

--
-- Name: app_update_rules app_update_rules_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_update_rules
    ADD CONSTRAINT app_update_rules_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_update_rules app_update_rules_tenant_id_source_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_update_rules
    ADD CONSTRAINT app_update_rules_tenant_id_source_id_fkey FOREIGN KEY (tenant_id, source_id) REFERENCES public.app_sources(tenant_id, id);

--
-- Name: app_upstream_versions app_upstream_versions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_upstream_versions
    ADD CONSTRAINT app_upstream_versions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_upstream_versions app_upstream_versions_tenant_id_sha256_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_upstream_versions
    ADD CONSTRAINT app_upstream_versions_tenant_id_sha256_fkey FOREIGN KEY (tenant_id, sha256) REFERENCES public.content_blobs(tenant_id, sha256);

--
-- Name: app_upstream_versions app_upstream_versions_tenant_id_source_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_upstream_versions
    ADD CONSTRAINT app_upstream_versions_tenant_id_source_id_fkey FOREIGN KEY (tenant_id, source_id) REFERENCES public.app_sources(tenant_id, id);

--
-- Name: app_versions app_versions_tenant_id_app_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_versions
    ADD CONSTRAINT app_versions_tenant_id_app_id_fkey FOREIGN KEY (tenant_id, app_id) REFERENCES public.apps(tenant_id, id);

--
-- Name: app_versions app_versions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_versions
    ADD CONSTRAINT app_versions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: app_versions app_versions_tenant_id_sha256_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_versions
    ADD CONSTRAINT app_versions_tenant_id_sha256_fkey FOREIGN KEY (tenant_id, sha256) REFERENCES public.content_blobs(tenant_id, sha256);

--
-- Name: approval_rules approval_rules_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.approval_rules
    ADD CONSTRAINT approval_rules_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.device_groups(id);

--
-- Name: approval_rules approval_rules_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.approval_rules
    ADD CONSTRAINT approval_rules_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: apps apps_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.apps
    ADD CONSTRAINT apps_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: audit_log audit_log_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_log
    ADD CONSTRAINT audit_log_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: boot_codes boot_codes_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_codes
    ADD CONSTRAINT boot_codes_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES public.boot_profiles(id);

--
-- Name: boot_codes boot_codes_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_codes
    ADD CONSTRAINT boot_codes_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: boot_hosts boot_hosts_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_hosts
    ADD CONSTRAINT boot_hosts_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: boot_hosts boot_hosts_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_hosts
    ADD CONSTRAINT boot_hosts_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES public.boot_profiles(id);

--
-- Name: boot_hosts boot_hosts_reinstall_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_hosts
    ADD CONSTRAINT boot_hosts_reinstall_profile_id_fkey FOREIGN KEY (reinstall_profile_id) REFERENCES public.boot_profiles(id);

--
-- Name: boot_hosts boot_hosts_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_hosts
    ADD CONSTRAINT boot_hosts_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: boot_images boot_images_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_images
    ADD CONSTRAINT boot_images_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: boot_pairings boot_pairings_host_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_pairings
    ADD CONSTRAINT boot_pairings_host_id_fkey FOREIGN KEY (host_id) REFERENCES public.boot_hosts(id);

--
-- Name: boot_pairings boot_pairings_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_pairings
    ADD CONSTRAINT boot_pairings_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES public.boot_profiles(id);

--
-- Name: boot_pairings boot_pairings_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_pairings
    ADD CONSTRAINT boot_pairings_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: boot_profiles boot_profiles_device_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_profiles
    ADD CONSTRAINT boot_profiles_device_group_id_fkey FOREIGN KEY (device_group_id) REFERENCES public.device_groups(id);

--
-- Name: boot_profiles boot_profiles_image_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_profiles
    ADD CONSTRAINT boot_profiles_image_id_fkey FOREIGN KEY (image_id) REFERENCES public.boot_images(id);

--
-- Name: boot_profiles boot_profiles_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_profiles
    ADD CONSTRAINT boot_profiles_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: boot_session_events boot_session_events_session_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_session_events
    ADD CONSTRAINT boot_session_events_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.boot_sessions(id);

--
-- Name: boot_sessions boot_sessions_device_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_sessions
    ADD CONSTRAINT boot_sessions_device_group_id_fkey FOREIGN KEY (device_group_id) REFERENCES public.device_groups(id);

--
-- Name: boot_sessions boot_sessions_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_sessions
    ADD CONSTRAINT boot_sessions_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: boot_sessions boot_sessions_enrollment_token_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_sessions
    ADD CONSTRAINT boot_sessions_enrollment_token_id_fkey FOREIGN KEY (enrollment_token_id) REFERENCES public.enrollment_tokens(id);

--
-- Name: boot_sessions boot_sessions_host_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_sessions
    ADD CONSTRAINT boot_sessions_host_id_fkey FOREIGN KEY (host_id) REFERENCES public.boot_hosts(id);

--
-- Name: boot_sessions boot_sessions_image_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_sessions
    ADD CONSTRAINT boot_sessions_image_id_fkey FOREIGN KEY (image_id) REFERENCES public.boot_images(id);

--
-- Name: boot_sessions boot_sessions_profile_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_sessions
    ADD CONSTRAINT boot_sessions_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES public.boot_profiles(id);

--
-- Name: boot_sessions boot_sessions_replaces_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_sessions
    ADD CONSTRAINT boot_sessions_replaces_device_id_fkey FOREIGN KEY (replaces_device_id) REFERENCES public.devices(id);

--
-- Name: boot_sessions boot_sessions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.boot_sessions
    ADD CONSTRAINT boot_sessions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: cert_authorities cert_authorities_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cert_authorities
    ADD CONSTRAINT cert_authorities_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: cleanup_runs cleanup_runs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.cleanup_runs
    ADD CONSTRAINT cleanup_runs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: compliance_results compliance_results_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.compliance_results
    ADD CONSTRAINT compliance_results_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: content_blobs content_blobs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.content_blobs
    ADD CONSTRAINT content_blobs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: credential_requests credential_requests_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_requests
    ADD CONSTRAINT credential_requests_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: credential_requests credential_requests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_requests
    ADD CONSTRAINT credential_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: credential_versions credential_versions_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_versions
    ADD CONSTRAINT credential_versions_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: credential_versions credential_versions_tenant_id_device_id_account_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_versions
    ADD CONSTRAINT credential_versions_tenant_id_device_id_account_fkey FOREIGN KEY (tenant_id, device_id, account) REFERENCES public.device_credentials(tenant_id, device_id, account);

--
-- Name: credential_versions credential_versions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential_versions
    ADD CONSTRAINT credential_versions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: deployment_rollouts deployment_rollouts_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.deployment_rollouts
    ADD CONSTRAINT deployment_rollouts_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: device_apps device_apps_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_apps
    ADD CONSTRAINT device_apps_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: device_commands device_commands_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_commands
    ADD CONSTRAINT device_commands_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: device_commands device_commands_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_commands
    ADD CONSTRAINT device_commands_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: device_compliance device_compliance_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_compliance
    ADD CONSTRAINT device_compliance_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: device_credentials device_credentials_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_credentials
    ADD CONSTRAINT device_credentials_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: device_credentials device_credentials_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_credentials
    ADD CONSTRAINT device_credentials_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: device_groups device_groups_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_groups
    ADD CONSTRAINT device_groups_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: device_inventory device_inventory_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_inventory
    ADD CONSTRAINT device_inventory_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: device_reports device_reports_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_reports
    ADD CONSTRAINT device_reports_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: device_reports device_reports_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_reports
    ADD CONSTRAINT device_reports_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: device_security_tools device_security_tools_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_security_tools
    ADD CONSTRAINT device_security_tools_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: device_user_accounts device_user_accounts_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_user_accounts
    ADD CONSTRAINT device_user_accounts_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: device_user_accounts device_user_accounts_end_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_user_accounts
    ADD CONSTRAINT device_user_accounts_end_user_id_fkey FOREIGN KEY (end_user_id) REFERENCES public.end_users(id) ON DELETE CASCADE;

--
-- Name: device_user_accounts device_user_accounts_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_user_accounts
    ADD CONSTRAINT device_user_accounts_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: devices devices_device_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT devices_device_group_id_fkey FOREIGN KEY (device_group_id) REFERENCES public.device_groups(id);

--
-- Name: devices devices_enrollment_token_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT devices_enrollment_token_id_fkey FOREIGN KEY (enrollment_token_id) REFERENCES public.enrollment_tokens(id);

--
-- Name: devices devices_primary_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT devices_primary_user_id_fkey FOREIGN KEY (primary_user_id) REFERENCES public.end_users(id) ON DELETE SET NULL;

--
-- Name: devices devices_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT devices_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: driver_catalog_status driver_catalog_status_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_catalog_status
    ADD CONSTRAINT driver_catalog_status_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: driver_lookups driver_lookups_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_lookups
    ADD CONSTRAINT driver_lookups_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: driver_managed_policies driver_managed_policies_device_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_managed_policies
    ADD CONSTRAINT driver_managed_policies_device_group_id_fkey FOREIGN KEY (device_group_id) REFERENCES public.device_groups(id);

--
-- Name: driver_managed_policies driver_managed_policies_policy_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_managed_policies
    ADD CONSTRAINT driver_managed_policies_policy_id_fkey FOREIGN KEY (policy_id) REFERENCES public.policies(id);

--
-- Name: driver_managed_policies driver_managed_policies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_managed_policies
    ADD CONSTRAINT driver_managed_policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: driver_updates driver_updates_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.driver_updates
    ADD CONSTRAINT driver_updates_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: end_users end_users_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.end_users
    ADD CONSTRAINT end_users_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: enrollment_tokens enrollment_tokens_boot_session_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.enrollment_tokens
    ADD CONSTRAINT enrollment_tokens_boot_session_id_fkey FOREIGN KEY (boot_session_id) REFERENCES public.boot_sessions(id);

--
-- Name: enrollment_tokens enrollment_tokens_device_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.enrollment_tokens
    ADD CONSTRAINT enrollment_tokens_device_group_id_fkey FOREIGN KEY (device_group_id) REFERENCES public.device_groups(id);

--
-- Name: enrollment_tokens enrollment_tokens_replaces_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.enrollment_tokens
    ADD CONSTRAINT enrollment_tokens_replaces_device_id_fkey FOREIGN KEY (replaces_device_id) REFERENCES public.devices(id);

--
-- Name: enrollment_tokens enrollment_tokens_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.enrollment_tokens
    ADD CONSTRAINT enrollment_tokens_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: feed_indexes feed_indexes_tenant_id_feed_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.feed_indexes
    ADD CONSTRAINT feed_indexes_tenant_id_feed_id_fkey FOREIGN KEY (tenant_id, feed_id) REFERENCES public.app_feeds(tenant_id, id) ON DELETE CASCADE;

--
-- Name: feed_indexes feed_indexes_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.feed_indexes
    ADD CONSTRAINT feed_indexes_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: feed_lookups feed_lookups_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.feed_lookups
    ADD CONSTRAINT feed_lookups_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: feed_packages feed_packages_tenant_id_feed_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.feed_packages
    ADD CONSTRAINT feed_packages_tenant_id_feed_id_fkey FOREIGN KEY (tenant_id, feed_id) REFERENCES public.app_feeds(tenant_id, id) ON DELETE CASCADE;

--
-- Name: feed_packages feed_packages_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.feed_packages
    ADD CONSTRAINT feed_packages_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: group_manifests group_manifests_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_manifests
    ADD CONSTRAINT group_manifests_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.device_groups(id);

--
-- Name: group_manifests group_manifests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_manifests
    ADD CONSTRAINT group_manifests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: group_policy_assignments group_policy_assignments_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_policy_assignments
    ADD CONSTRAINT group_policy_assignments_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.device_groups(id);

--
-- Name: group_policy_assignments group_policy_assignments_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_policy_assignments
    ADD CONSTRAINT group_policy_assignments_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: group_policy_assignments group_policy_assignments_tenant_id_policy_id_version_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_policy_assignments
    ADD CONSTRAINT group_policy_assignments_tenant_id_policy_id_version_fkey FOREIGN KEY (tenant_id, policy_id, version) REFERENCES public.policy_versions(tenant_id, policy_id, version);

--
-- Name: inventory_changes inventory_changes_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inventory_changes
    ADD CONSTRAINT inventory_changes_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: inventory_changes inventory_changes_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inventory_changes
    ADD CONSTRAINT inventory_changes_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: issued_certs issued_certs_ca_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.issued_certs
    ADD CONSTRAINT issued_certs_ca_id_fkey FOREIGN KEY (ca_id) REFERENCES public.cert_authorities(id);

--
-- Name: issued_certs issued_certs_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.issued_certs
    ADD CONSTRAINT issued_certs_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: issued_certs issued_certs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.issued_certs
    ADD CONSTRAINT issued_certs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: key_manifests key_manifests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.key_manifests
    ADD CONSTRAINT key_manifests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: login_challenges login_challenges_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.login_challenges
    ADD CONSTRAINT login_challenges_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: login_challenges login_challenges_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.login_challenges
    ADD CONSTRAINT login_challenges_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.admin_users(id);

--
-- Name: oidc_logins oidc_logins_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oidc_logins
    ADD CONSTRAINT oidc_logins_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: oidc_providers oidc_providers_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.oidc_providers
    ADD CONSTRAINT oidc_providers_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: os_update_catalogs os_update_catalogs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.os_update_catalogs
    ADD CONSTRAINT os_update_catalogs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: os_update_files os_update_files_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.os_update_files
    ADD CONSTRAINT os_update_files_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: os_updates os_updates_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.os_updates
    ADD CONSTRAINT os_updates_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: package_blocklist package_blocklist_feed_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.package_blocklist
    ADD CONSTRAINT package_blocklist_feed_id_fkey FOREIGN KEY (feed_id) REFERENCES public.app_feeds(id) ON DELETE CASCADE;

--
-- Name: package_blocklist package_blocklist_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.package_blocklist
    ADD CONSTRAINT package_blocklist_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: package_scan_requests package_scan_requests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.package_scan_requests
    ADD CONSTRAINT package_scan_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: package_scan_requests package_scan_requests_tenant_id_source_id_version_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.package_scan_requests
    ADD CONSTRAINT package_scan_requests_tenant_id_source_id_version_fkey FOREIGN KEY (tenant_id, source_id, version) REFERENCES public.app_upstream_versions(tenant_id, source_id, version) ON DELETE CASCADE;

--
-- Name: package_scans package_scans_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.package_scans
    ADD CONSTRAINT package_scans_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: package_scans package_scans_tenant_id_source_id_version_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.package_scans
    ADD CONSTRAINT package_scans_tenant_id_source_id_version_fkey FOREIGN KEY (tenant_id, source_id, version) REFERENCES public.app_upstream_versions(tenant_id, source_id, version) ON DELETE CASCADE;

--
-- Name: policies policies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policies
    ADD CONSTRAINT policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: policy_versions policy_versions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_versions
    ADD CONSTRAINT policy_versions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: policy_versions policy_versions_tenant_id_policy_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_versions
    ADD CONSTRAINT policy_versions_tenant_id_policy_id_fkey FOREIGN KEY (tenant_id, policy_id) REFERENCES public.policies(tenant_id, id);

--
-- Name: secret_keys secret_keys_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.secret_keys
    ADD CONSTRAINT secret_keys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: server_setting_override_versions server_setting_override_versions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_override_versions
    ADD CONSTRAINT server_setting_override_versions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: server_setting_overrides server_setting_overrides_device_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_overrides
    ADD CONSTRAINT server_setting_overrides_device_group_id_fkey FOREIGN KEY (device_group_id) REFERENCES public.device_groups(id) ON DELETE CASCADE;

--
-- Name: server_setting_overrides server_setting_overrides_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_overrides
    ADD CONSTRAINT server_setting_overrides_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: server_setting_versions server_setting_versions_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_setting_versions
    ADD CONSTRAINT server_setting_versions_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: server_settings server_settings_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_settings
    ADD CONSTRAINT server_settings_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: server_update_requests server_update_requests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_update_requests
    ADD CONSTRAINT server_update_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: setting_change_requests setting_change_requests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.setting_change_requests
    ADD CONSTRAINT setting_change_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: settings_managed_policies settings_managed_policies_device_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.settings_managed_policies
    ADD CONSTRAINT settings_managed_policies_device_group_id_fkey FOREIGN KEY (device_group_id) REFERENCES public.device_groups(id) ON DELETE CASCADE;

--
-- Name: settings_managed_policies settings_managed_policies_policy_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.settings_managed_policies
    ADD CONSTRAINT settings_managed_policies_policy_id_fkey FOREIGN KEY (policy_id) REFERENCES public.policies(id);

--
-- Name: settings_managed_policies settings_managed_policies_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.settings_managed_policies
    ADD CONSTRAINT settings_managed_policies_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: signed_agent_releases signed_agent_releases_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signed_agent_releases
    ADD CONSTRAINT signed_agent_releases_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: signing_key_material signing_key_material_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_key_material
    ADD CONSTRAINT signing_key_material_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: signing_key_material signing_key_material_tenant_id_kid_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_key_material
    ADD CONSTRAINT signing_key_material_tenant_id_kid_fkey FOREIGN KEY (tenant_id, kid) REFERENCES public.signing_keys(tenant_id, kid);

--
-- Name: signing_keys signing_keys_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_keys
    ADD CONSTRAINT signing_keys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: staging_secrets staging_secrets_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.staging_secrets
    ADD CONSTRAINT staging_secrets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: store_requests store_requests_tenant_id_feed_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.store_requests
    ADD CONSTRAINT store_requests_tenant_id_feed_id_fkey FOREIGN KEY (tenant_id, feed_id) REFERENCES public.app_feeds(tenant_id, id) ON DELETE CASCADE;

--
-- Name: store_requests store_requests_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.store_requests
    ADD CONSTRAINT store_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: update_approvals update_approvals_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.update_approvals
    ADD CONSTRAINT update_approvals_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.device_groups(id);

--
-- Name: update_approvals update_approvals_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.update_approvals
    ADD CONSTRAINT update_approvals_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: user_factors user_factors_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_factors
    ADD CONSTRAINT user_factors_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: user_factors user_factors_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_factors
    ADD CONSTRAINT user_factors_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.admin_users(id);

--
-- Name: user_signin_events user_signin_events_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_signin_events
    ADD CONSTRAINT user_signin_events_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id);

--
-- Name: user_signin_events user_signin_events_end_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_signin_events
    ADD CONSTRAINT user_signin_events_end_user_id_fkey FOREIGN KEY (end_user_id) REFERENCES public.end_users(id) ON DELETE SET NULL;

--
-- Name: user_signin_events user_signin_events_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_signin_events
    ADD CONSTRAINT user_signin_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: web_apps web_apps_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.web_apps
    ADD CONSTRAINT web_apps_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: wsus_clients wsus_clients_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.wsus_clients
    ADD CONSTRAINT wsus_clients_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: wsus_clients wsus_clients_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.wsus_clients
    ADD CONSTRAINT wsus_clients_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- Name: wsus_events wsus_events_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.wsus_events
    ADD CONSTRAINT wsus_events_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;

--
-- Name: wsus_events wsus_events_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.wsus_events
    ADD CONSTRAINT wsus_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);

--
-- PostgreSQL database dump complete
--

-- The default tenant (was in 20261125000001_init).
INSERT INTO public.tenants (id, name) VALUES ('00000000-0000-0000-0000-000000000001', 'default');
