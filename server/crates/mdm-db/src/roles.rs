// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Restricted PostgreSQL roles for services that don't own the schema (staging hardening, 30 Nov
//! 2026 security review; PLAN.md, per-service DB roles). `mdm-staging` talks to the internet, so
//! it gets only what it uses: its feed and version tables, new content and audit rows, and
//! read access to a few others. It never runs migrations: it waits until `mdm-api` has.

use sqlx::PgPool;

/// Tables staging reads, writes and deletes rows in.
const STAGING_WRITE: &[&str] = &[
    "app_feeds",
    "app_sources",
    "app_upstream_versions",
    "apps",
    "feed_packages",
    "feed_package_ids",
    "feed_indexes",
    "feed_lookups",
    "driver_lookups",
    "driver_updates",
    "driver_catalog_status",
    // Firmware of Linux devices (docs/design/linux-firmware-updates-fwupd.md).
    "firmware_lookups",
    "firmware_releases",
    "firmware_catalog_status",
    // The hardware Linux driver packages declare (docs/design/driver-updates-on-every-platform.md).
    "driver_package_hardware",
    "package_scan_requests",
    // VirusTotal answers about files on devices (staging scan.rs).
    "file_lookups",
    "content_pass_through_state",
    "boot_image_downloads",
    // Installers fetched by their address (staging app_downloads.rs).
    "app_downloads",
    // Icons of web apps read from their sites (staging web_app_icons.rs).
    "web_app_icon_lookups",
    // The publisher's agent index and its packages (staging agent_source.rs).
    "agent_source_state",
    "agent_source_packages",
    // Downloads of the Windows update catalog (staging os_catalog.rs).
    "os_catalog_sync",
    // Downloads of approved updates' files (staging update_files.rs).
    "os_update_downloads",
    // Removal tools of antivirus makers (staging removal_tools.rs).
    "removal_tools",
];

/// Insert-only for staging (new content, audit rows).
const STAGING_APPEND: &[&str] = &["content_blobs", "audit_log", "package_scans"];

/// Read-only for staging.
const STAGING_READ: &[&str] = &[
    "_sqlx_migrations",
    "tenants",
    "server_settings",
    "staging_secrets",
    "package_blocklist",
    "app_update_rules",
    "app_rollouts",
    "app_inventory_links",
    "device_apps",
    "devices",
    "device_groups",
    "group_policy_assignments",
    "policy_versions",
    "device_inventory",
    "update_approvals",
    "setup_steps",
    "agent_releases",
    "os_update_catalogs",
    // The files of approved updates (`os_update_downloads`).
    "os_update_files",
    // Part of the columns of tracked apps (`app_updates::sources`).
    "package_icons",
    "app_versions",
];

/// The statements that let `role` (an existing login role: lower-case letters, digits, `_`) run
/// `mdm-staging` in the current database, and nothing more. Run them as the schema owner after
/// the migrations.
pub fn staging_grants(role: &str) -> Result<Vec<String>, String> {
    check_role_name(role)?;
    let r = role;
    let list = |t: &[&str]| t.join(", ");
    Ok(vec![
        format!("DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO {r}', current_database()); END $$"),
        format!("GRANT USAGE ON SCHEMA public TO {r}"),
        format!(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON {} TO {r}",
            list(STAGING_WRITE)
        ),
        format!("GRANT SELECT, INSERT ON {} TO {r}", list(STAGING_APPEND)),
        // register_blob's `ON CONFLICT DO UPDATE SET sha256 = EXCLUDED.sha256` (a no-op update).
        format!("GRANT UPDATE (sha256) ON content_blobs TO {r}"),
        // Pass-through: staging marks blobs upstream, records upstream checks and stores them again.
        format!("GRANT UPDATE (location, upstream_kind, upstream_url, upstream_feed_id, upstream_status, upstream_error, upstream_checked_at, store_requested) ON content_blobs TO {r}"),
        format!("GRANT SELECT ON {} TO {r}", list(STAGING_READ)),
        // A downloaded agent package becomes an agent release (agent_updates.rs `mark_cached`):
        // a new row, and the flavour's current release moves to it. Nothing else changes there.
        format!("GRANT INSERT ON agent_releases TO {r}"),
        format!("GRANT UPDATE (is_current) ON agent_releases TO {r}"),
        // Which stored file is which update file (`os_updates::set_content`).
        format!("GRANT UPDATE (content_sha256) ON os_update_files TO {r}"),
        // The first start's internet check (mdm-api setup.rs `internet_check`).
        format!("GRANT UPDATE (outcome) ON setup_steps TO {r}"),
        format!("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {r}"),
    ])
}

/// Make sure requests can run as `mdm_app` on this database, the role of row-level security
/// ([`crate::tenant_scope`]). Its migration does this once, but a backup is restored without
/// roles and rights (`pg_restore --no-privileges`) and with that migration already recorded: on a
/// new PostgreSQL server the role is missing, and where it exists (another MyDM database on the
/// same server) it has no rights on the restored tables. So it is checked after the migrations at
/// every start. Returns whether something had to be put back; a login that may not create roles
/// or isn't the owner leaves things as they are.
pub async fn ensure_app_role(pool: &PgPool) -> sqlx::Result<bool> {
    let complete = "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app')
           AND NOT EXISTS (SELECT 1 FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = current_schema()
             WHERE c.relkind IN ('r', 'p')
               AND NOT has_table_privilege(
                 (SELECT oid FROM pg_roles WHERE rolname = 'mdm_app'), c.oid, 'SELECT'))";
    if sqlx::query_scalar::<_, bool>(complete)
        .fetch_one(pool)
        .await?
    {
        return Ok(false);
    }
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('mdm:app_role', 0))")
        .execute(&mut *tx)
        .await?;
    // The statements of migration 20261205000900_row_level_security, then later revokes.
    sqlx::query(
        "DO $$
         BEGIN
             IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdm_app') THEN
                 CREATE ROLE mdm_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
             END IF;
             EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO mdm_app', current_database());
             EXECUTE format('GRANT USAGE ON SCHEMA %I TO mdm_app', current_schema());
             EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %I TO mdm_app', current_schema());
             EXECUTE format('GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA %I TO mdm_app', current_schema());
             EXECUTE format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO mdm_app', current_schema());
             EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO mdm_app', current_schema());
             EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO mdm_app', current_schema());
             EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT EXECUTE ON FUNCTIONS TO mdm_app', current_schema());
             -- What later migrations take back from requests (and the restore forgot too, also for
             -- PUBLIC): a new REVOKE in a migration is repeated here.
             REVOKE UPDATE, DELETE ON custom_role_versions FROM mdm_app;
             REVOKE ALL ON FUNCTION mdm_history_protect(regclass) FROM PUBLIC, mdm_app;
             REVOKE ALL ON FUNCTION mdm_history_partitions() FROM PUBLIC, mdm_app;
             REVOKE ALL ON FUNCTION mdm_history_drop_months(text, timestamptz) FROM PUBLIC, mdm_app;
         END
         $$",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// What `mdm-device` may do, per table: `S`elect, `I`nsert, `U`pdate, `D`elete. It answers every
/// device on the network, so it gets what its routes use and nothing on console accounts,
/// sessions, API tokens or single sign-on. A new table goes here or into [`DEVICE_NONE`]; the
/// test `every_table_is_classified_for_the_device_role` fails until it does.
const DEVICE: &[(&str, &str)] = &[
    ("_sqlx_migrations", "S"),
    ("address_bans", "SIUD"),
    ("admin_access_requests", "SIU"),
    ("agent_release_rollouts", "S"),
    ("agent_releases", "S"),
    ("agent_source_packages", "SU"),
    ("agent_update_groups", "S"),
    ("agent_update_targets", "S"),
    ("app_control_events", "SI"),
    ("app_control_observations", "SIU"),
    ("app_control_quiet_summary", "SIU"),
    ("app_control_requests", "SIU"),
    ("app_feeds", "S"),
    ("app_sources", "SIU"),
    ("app_upstream_versions", "SIU"),
    ("apps", "SIU"),
    ("audit_log", "SI"),
    ("boot_codes", "SU"),
    ("boot_hosts", "SIU"),
    ("boot_images", "S"),
    ("boot_pairings", "SIU"),
    ("boot_profiles", "S"),
    ("boot_session_events", "SI"),
    ("boot_sessions", "SIU"),
    ("cert_authorities", "S"),
    ("compliance_results", "SI"),
    ("content_blobs", "SIU"),
    ("credential_versions", "SIUD"),
    ("default_policies", "S"),
    ("deployment_rollouts", "S"),
    ("device_apps", "SIUD"),
    ("device_commands", "SU"),
    ("device_compliance", "SIUD"),
    ("device_credentials", "SIU"),
    ("device_erases", "SIU"),
    ("device_groups", "S"),
    ("device_hardware", "SIU"),
    ("device_install_plans", "SIU"),
    ("device_inventory", "SIU"),
    ("device_locations", "SI"),
    ("device_naming", "SI"),
    ("device_network_reports", "SI"),
    ("device_reconnects", "SIUD"),
    ("device_replacements", "SU"),
    ("device_reports", "SI"),
    ("device_security_tools", "SIUD"),
    ("device_sso_certificates", "SIU"),
    ("device_sso_proofs", "SIUD"),
    ("device_sso_sessions", "SIU"),
    ("device_user_accounts", "SIU"),
    ("devices", "SIU"),
    ("driver_catalog_status", "SIU"),
    // Taken from a remote staging machine's results, replaced per feed like feed_packages.
    ("driver_package_hardware", "SID"),
    ("driver_lookups", "SIU"),
    ("driver_updates", "SIU"),
    ("edge_reports", "SI"),
    ("edges", "SU"),
    ("end_users", "SIU"),
    ("enrollment_tokens", "SIU"),
    ("envelope_signatures", "SI"),
    ("feed_indexes", "SIU"),
    ("feed_lookups", "SIU"),
    // Replaced per feed with a remote staging machine's results, like feed_packages.
    ("feed_package_ids", "SID"),
    ("feed_packages", "SIUD"),
    // Taken from a remote staging machine's results, like driver_updates.
    ("firmware_catalog_status", "SIU"),
    ("firmware_lookups", "SI"),
    ("firmware_releases", "SIU"),
    ("group_manifests", "S"),
    ("group_membership_counters", "SIU"),
    ("group_pacing", "S"),
    ("group_policy_assignments", "S"),
    ("identity_group_mappings", "S"),
    ("ingest_queue", "SIUD"),
    ("inventory_changes", "SI"),
    ("inventory_section_versions", "SI"),
    ("issued_certs", "SIU"),
    ("key_manifests", "S"),
    ("location_sites", "S"),
    ("os_update_catalogs", "S"),
    ("os_update_files", "S"),
    ("os_updates", "SU"),
    ("package_blocklist", "S"),
    ("package_scan_requests", "SD"),
    ("package_scans", "SIU"),
    ("password_resets", "SU"),
    ("policies", "S"),
    ("policy_versions", "S"),
    ("ransomware_incidents", "SI"),
    ("reported_icons", "SIU"),
    ("root_policies", "S"),
    ("script_run_output", "SIU"),
    ("script_runs", "SIU"),
    ("script_versions", "S"),
    ("scripts", "S"),
    // The certificate it shows (served_certs.rs), its own rows and those of services gone.
    ("served_certs", "SIUD"),
    ("server_settings", "S"),
    ("server_trust_versions", "S"),
    ("signed_agent_releases", "S"),
    ("signin_factor_bindings", "SI"),
    ("signin_factor_holders", "SI"),
    ("signin_factors", "SIUD"),
    ("signin_recovery_codes", "SIU"),
    ("signin_requests", "SIU"),
    ("signin_tokens", "SU"),
    ("signing_certs", "SIU"),
    ("codesign_stopped", "S"),
    ("signing_key_material", "S"),
    ("signing_keys", "S"),
    ("site_groups", "S"),
    ("sso_access_tokens", "SU"),
    ("sso_refresh_tokens", "SU"),
    ("sso_session_apps", "S"),
    ("sso_sessions", "SU"),
    ("sso_used_once", "SID"),
    ("staging_bundles", "SI"),
    ("staging_keys", "SIU"),
    ("staging_machines", "SU"),
    ("staging_secrets", "S"),
    ("staging_uploads", "SIUD"),
    ("store_requests", "SI"),
    ("tenants", "S"),
    ("unenroll_requests", "SIU"),
    ("update_approvals", "S"),
    ("device_ports", "SIU"),
    ("port_observations", "SIU"),
    ("usb_events", "SI"),
    ("usb_requests", "SIU"),
    // Which user groups a device's person is in (user_groups.rs).
    ("user_group_members", "S"),
    ("user_signin_events", "SI"),
    ("user_sync_daily", "SIU"),
    ("user_sync_group_limits", "S"),
    ("user_sync_items", "SIUD"),
    ("user_sync_link_codes", "SU"),
    ("user_sync_links", "SIUD"),
    ("user_sync_vaults", "SIU"),
    ("work_profile_notice_keys", "SIU"),
    ("wsus_clients", "SIU"),
    ("wsus_events", "SI"),
    ("waiting_devices", "SU"),
];

/// Tables `mdm-device` has no business with.
pub const DEVICE_NONE: &[&str] = &[
    "naming_rules",
    "removal_tools",
    "admin_preferences",
    "admin_sessions",
    "admin_users",
    "admx_templates",
    "agent_source_state",
    "api_tokens",
    "app_control_training",
    "app_inventory_links",
    "app_list_decisions",
    "app_list_entries",
    "app_list_learnt",
    "app_list_rules",
    "app_list_versions",
    "app_lists",
    "app_policy_adds",
    "app_rollouts",
    "app_template_items",
    "app_training_policies",
    "app_update_rules",
    "app_versions",
    "approval_rules",
    "backups",
    "boot_image_downloads",
    "app_downloads",
    "break_glass_uses",
    "cleanup_runs",
    "cli_sign_ins",
    "compliance_action_plans",
    "compliance_daily",
    "compliance_ref_indexed",
    "compliance_rule_refs",
    "content_pass_through_state",
    "credential_requests",
    "custom_role_versions",
    "custom_roles",
    "device_noncompliance",
    "device_sso_tickets",
    "directory_group_checks",
    "driver_blocks",
    "driver_managed_policies",
    "driver_package_links",
    "driver_package_options",
    "environment_keys",
    "file_lookups",
    "icon_pictures",
    "icon_sizes",
    "identity_providers",
    "key_requests",
    "login_challenges",
    "oidc_logins",
    "os_catalog_sync",
    "os_update_downloads",
    "own_app_template_groups",
    "own_app_templates",
    "package_icons",
    "package_jobs",
    "policy_all_groups",
    "policy_all_groups_exceptions",
    "policy_drafts",
    "policy_stack_bases",
    "replaced_signed_copies",
    "role_requests",
    "saml_assertions_seen",
    "secret_keys",
    "server_setting_override_versions",
    "server_setting_overrides",
    "server_setting_versions",
    "server_update_requests",
    "server_versions",
    "setting_change_requests",
    "settings_managed_policies",
    "setup_steps",
    "signed_content",
    "sites",
    "sso_app_secrets",
    "sso_apps",
    "sso_codes",
    "sso_consents",
    "sso_flows",
    "sso_passkeys",
    "storage_daily",
    "syslog_forwarding",
    "user_factors",
    "user_sync_apps",
    "web_app_icon_lookups",
    "web_apps",
];

/// What `mdm-broker` may do: know a device by its certificate or credential, issue its own server
/// certificate and report which one it shows, pass commands on and hand their results to `mdm-device` through the ingest queue.
const BROKER: &[(&str, &str)] = &[
    ("_sqlx_migrations", "S"),
    ("cert_authorities", "S"),
    ("device_commands", "S"),
    ("devices", "SU"),
    ("end_users", "S"),
    ("ingest_queue", "I"),
    ("issued_certs", "S"),
    ("served_certs", "SIUD"),
    ("tenants", "S"),
];

/// Every table `mdm-device` has some right on.
pub fn device_tables() -> impl Iterator<Item = &'static str> {
    DEVICE.iter().map(|(t, _)| *t)
}

fn check_role_name(role: &str) -> Result<(), String> {
    if role.is_empty()
        || role.len() > 63
        || !role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("role name: 1-63 of a-z 0-9 _".into());
    }
    Ok(())
}

/// The statements that give `role` exactly `rights` on this database: what an earlier release
/// granted and this one no longer lists is taken back first.
fn table_grants(role: &str, rights: &[(&str, &str)]) -> Result<Vec<String>, String> {
    check_role_name(role)?;
    let mut out = vec![
        format!("DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO {role}', current_database()); END $$"),
        format!("GRANT USAGE ON SCHEMA public TO {role}"),
        format!("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role}"),
        format!("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {role}"),
    ];
    for (letter, right) in [
        ('S', "SELECT"),
        ('I', "INSERT"),
        ('U', "UPDATE"),
        ('D', "DELETE"),
    ] {
        let tables: Vec<&str> = rights
            .iter()
            .filter(|(_, r)| r.contains(letter))
            .map(|(t, _)| *t)
            .collect();
        if !tables.is_empty() {
            out.push(format!("GRANT {right} ON {} TO {role}", tables.join(", ")));
        }
    }
    Ok(out)
}

/// What `mdm-device`'s login `role` is granted.
pub fn device_grants(role: &str) -> Result<Vec<String>, String> {
    table_grants(role, DEVICE)
}

/// What `mdm-broker`'s login `role` is granted.
pub fn broker_grants(role: &str) -> Result<Vec<String>, String> {
    table_grants(role, BROKER)
}

/// The newest migration this build knows.
pub fn latest_migration() -> i64 {
    crate::MIGRATOR
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or_default()
}

/// Whether the database has every migration this build knows (applied by `mdm-api`), so a
/// service without schema rights can start. Every one is looked for, not only the newest: a branch
/// that merges late can bring a migration with a lower number than one the last release had.
pub async fn schema_ready(pool: &PgPool) -> sqlx::Result<bool> {
    let applied: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(pool)
            .await
            .or_else(|e| match e {
                // No migrations table yet: nothing applied.
                sqlx::Error::Database(d) if d.code().as_deref() == Some("42P01") => Ok(vec![]),
                e => Err(e),
            })?;
    Ok(crate::MIGRATOR.iter().all(|m| applied.contains(&m.version)))
}

/// The login role the single-container deployment gives `mdm-staging`.
pub const STAGING_ROLE: &str = "mdm_staging";

/// Create (or update the password of) the staging login role and grant it what staging needs.
/// Run by `mdm-api` after the migrations when `MDM_STAGING_DB_PASSWORD` is set, so the
/// single-container deployment needs no manual SQL; restarting with a new password changes it
/// (restart staging with the same value).
pub async fn provision_staging(pool: &PgPool, role: &str, password: &str) -> sqlx::Result<()> {
    let grants = staging_grants(role).map_err(sqlx::Error::Protocol)?;
    provision(pool, role, password, grants).await
}

/// Create (or update the password of) a service's login role and give it `grants`.
pub async fn provision(
    pool: &PgPool,
    role: &str,
    password: &str,
    grants: Vec<String>,
) -> sqlx::Result<()> {
    check_role_name(role).map_err(sqlx::Error::Protocol)?;
    let mut tx = pool.begin().await?;
    // One provisioning at a time (several mdm-api processes may start together).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('mdm:provision_staging', 0))")
        .execute(&mut *tx)
        .await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
            .bind(role)
            .fetch_one(&mut *tx)
            .await?;
    // Identifiers and the password are quoted by PostgreSQL's format(), never by hand.
    let ddl: String = sqlx::query_scalar(if exists {
        "SELECT format('ALTER ROLE %I LOGIN PASSWORD %L', $1::text, $2::text)"
    } else {
        "SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', $1::text, $2::text)"
    })
    .bind(role)
    .bind(password)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(&ddl).execute(&mut *tx).await?;
    for g in grants {
        sqlx::query(&g).execute(&mut *tx).await?;
    }
    tx.commit().await
}

/// The connection staging uses: `MDM_STAGING_DATABASE_URL` when set; otherwise
/// `MDM_DATABASE_URL`, as [`STAGING_ROLE`] with `MDM_STAGING_DB_PASSWORD` when that is set (the
/// role `mdm-api` provisions), or as given.
pub fn staging_connect_options(
    database_url: &str,
    staging_url: Option<&str>,
    staging_password: Option<&str>,
) -> sqlx::Result<sqlx::postgres::PgConnectOptions> {
    use std::str::FromStr;
    if let Some(u) = staging_url {
        return sqlx::postgres::PgConnectOptions::from_str(u);
    }
    let o = sqlx::postgres::PgConnectOptions::from_str(database_url)?;
    Ok(match staging_password {
        Some(p) => o.username(STAGING_ROLE).password(p),
        None => o,
    })
}

/// For tests: a pool on the same database whose statements run as `mdm-device`'s role, with its
/// rights and no more, so a test that drives the device service notices a missing right.
#[cfg(feature = "test-support")]
pub fn as_device(pool: &PgPool) -> PgPool {
    as_role(pool, "mdm_device_test", device_grants)
}

/// For tests: [`as_device`] for `mdm-broker`.
#[cfg(feature = "test-support")]
pub fn as_broker(pool: &PgPool) -> PgPool {
    as_role(pool, "mdm_broker_test", broker_grants)
}

#[cfg(feature = "test-support")]
fn as_role(
    pool: &PgPool,
    role: &'static str,
    grants: fn(&str) -> Result<Vec<String>, String>,
) -> PgPool {
    use std::sync::Arc;
    // The role is shared by every test database of the server, its rights belong to each one.
    let ready = Arc::new(tokio::sync::OnceCell::<()>::new());
    let (ready2, owner, owner2) = (ready.clone(), pool.clone(), pool.clone());
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .after_connect(move |c, _| {
            let (ready, owner) = (ready.clone(), owner.clone());
            Box::pin(async move { enter_role(c, &ready, &owner, role, grants).await })
        })
        .before_acquire(move |c, _| {
            let (ready, owner) = (ready2.clone(), owner2.clone());
            Box::pin(async move {
                enter_role(c, &ready, &owner, role, grants)
                    .await
                    .map(|_| true)
            })
        })
        .connect_lazy_with((*pool.connect_options()).clone())
}

#[cfg(feature = "test-support")]
async fn enter_role(
    conn: &mut sqlx::PgConnection,
    ready: &tokio::sync::OnceCell<()>,
    owner: &PgPool,
    role: &str,
    grants: fn(&str) -> Result<Vec<String>, String>,
) -> sqlx::Result<()> {
    ready
        .get_or_try_init(|| async {
            // No login: reached only through SET ROLE. Other test databases make it too.
            sqlx::query(&format!(
                "DO $$ BEGIN CREATE ROLE {role} NOLOGIN;
                 EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$"
            ))
            .execute(owner)
            .await?;
            // One at a time: a test may open several such pools at once, and PostgreSQL refuses one
            // of two grants on the same table made together ("tuple concurrently updated").
            let mut tx = owner.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm test role grants'))")
                .execute(&mut *tx)
                .await?;
            for g in grants(role).map_err(sqlx::Error::Protocol)? {
                sqlx::query(&g).execute(&mut *tx).await?;
            }
            tx.commit().await
        })
        .await?;
    crate::tenant_scope::apply_tenant(conn).await?;
    sqlx::query("SELECT set_config('role', $1, false)")
        .bind(role)
        .execute(conn)
        .await?;
    Ok(())
}
