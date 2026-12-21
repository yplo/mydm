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
    "feed_indexes",
    "feed_lookups",
    "driver_lookups",
    "driver_updates",
    "driver_catalog_status",
    "package_scan_requests",
    // VirusTotal answers about files on devices (staging scan.rs).
    "file_lookups",
    "content_pass_through_state",
    "boot_image_downloads",
    // Icons of web apps read from their sites (staging web_app_icons.rs).
    "web_app_icon_lookups",
    // The publisher's agent index and its packages (staging agent_source.rs).
    "agent_source_state",
    "agent_source_packages",
    // Downloads of the Windows update catalog (staging os_catalog.rs).
    "os_catalog_sync",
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
    // Part of the columns of tracked apps (`app_updates::sources`).
    "package_icons",
    "app_versions",
];

/// The statements that let `role` (an existing login role: lower-case letters, digits, `_`) run
/// `mdm-staging` in the current database, and nothing more. Run them as the schema owner after
/// the migrations.
pub fn staging_grants(role: &str) -> Result<Vec<String>, String> {
    if role.is_empty()
        || role.len() > 63
        || !role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("role name: 1-63 of a-z 0-9 _".into());
    }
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

/// The newest migration this build knows.
pub fn latest_migration() -> i64 {
    crate::MIGRATOR
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or_default()
}

/// Whether the database has every migration this build knows (applied by `mdm-api`), so a
/// service without schema rights can start.
pub async fn schema_ready(pool: &PgPool) -> sqlx::Result<bool> {
    let applied: Option<i64> =
        sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success")
            .fetch_one(pool)
            .await
            .or_else(|e| match e {
                // No migrations table yet: nothing applied.
                sqlx::Error::Database(d) if d.code().as_deref() == Some("42P01") => Ok(None),
                e => Err(e),
            })?;
    Ok(applied.is_some_and(|a| a >= latest_migration()))
}

/// The login role the single-container deployment gives `mdm-staging`.
pub const STAGING_ROLE: &str = "mdm_staging";

/// Create (or update the password of) the staging login role and grant it what staging needs.
/// Run by `mdm-api` after the migrations when `MDM_STAGING_DB_PASSWORD` is set, so the
/// single-container deployment needs no manual SQL; restarting with a new password changes it
/// (restart staging with the same value).
pub async fn provision_staging(pool: &PgPool, role: &str, password: &str) -> sqlx::Result<()> {
    let grants = staging_grants(role).map_err(sqlx::Error::Protocol)?;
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
