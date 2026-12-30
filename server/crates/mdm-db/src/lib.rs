// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! PostgreSQL access for the MDM server: migrations and one module per area.
//!
//! Queries take `&mut PgConnection` when they must run inside the caller's
//! transaction, and `&PgPool` for plain reads.

pub mod admin_access;
pub mod admx;
pub mod agent_retention;
pub mod agent_updates;
pub mod all_groups;
pub mod api_tokens;
pub mod app_control;
pub mod app_discovery;
pub mod app_downloads;
pub mod app_templates;
pub mod app_updates;
pub mod approval_rules;
pub mod apps;
pub mod audit;
pub mod backups;
pub mod bans;
pub mod boot;
pub mod boot_downloads;
pub mod break_glass;
pub mod cleanup;
pub mod cli_signin;
pub mod codesign;
pub mod commands;
pub mod company_admin;
pub mod compliance;
pub mod compliance_actions;
pub mod compliance_refs;
pub mod compliance_trend;
pub mod content_access;
pub mod custom_roles;
pub mod dashboard;
pub mod default_policies;
pub mod deployments;
pub mod device_sso;
pub mod devices;
pub mod directory_check;
pub mod driver_packages;
pub mod drivers;
pub mod edges;
pub mod end_users;
pub mod envelope_signatures;
pub mod environment_keys;
pub mod erases;
pub mod feed_packages;
pub mod firmware;
pub mod games;
pub mod group_membership;
pub mod groups;
pub mod icon_sizes;
pub mod impersonation;
pub mod ingest;
pub mod install_plans;
pub mod inventory;
pub mod key_requests;
pub mod keys;
pub mod locations;
pub mod naming;
pub mod network_reports;
pub mod oidc;
pub mod oidc_client_keys;
pub mod os_catalog;
pub mod os_update_downloads;
pub mod os_updates;
pub mod own_app_templates;
pub mod pacing;
pub mod package_icons;
pub mod package_jobs;
pub mod pass_through;
pub mod password_resets;
pub mod passwords;
pub mod pki;
pub mod policies;
pub mod policy_stacks;
pub mod ports;
pub mod preferences;
pub mod ransomware;
pub mod reconnect;
pub mod releases;
pub mod removal_requests;
pub mod removal_tools;
pub mod replacements;
pub mod reported_icons;
pub mod resign;
pub mod restored;
pub mod role_requests;
pub mod roles;
pub mod root_policy;
pub mod saml;
pub mod scans;
pub mod scripts;
pub mod sealed;
pub mod security_tools;
pub mod served_certs;
pub mod server_versions;
pub mod services;
pub mod settings;
pub mod setup;
pub mod signin;
pub mod signin_factors;
pub mod sso;
pub mod staging_bundles;
pub mod staging_machines;
pub mod storage_trend;
pub mod store;
pub mod syslog;
pub mod tenant_scope;
pub mod tokens;
pub mod trace_learning;
pub mod update_approvals;
pub mod usb_control;
pub mod user_groups;
pub mod user_signin;
pub mod user_sync;
pub mod users;
pub mod vault;
pub mod waiting_devices;
pub mod web_apps;
pub mod work_profile;
pub mod wsus;

use sqlx::{migrate::Migrator, postgres::PgPoolOptions, PgPool};

/// Versioned migrations under `migrations/`, run when a service starts.
pub static MIGRATOR: Migrator = sqlx::migrate!();

/// One progress line on standard output for `mdm-supervisor`, which shows it on the status page
/// (PLAN.md, "First-run setup, recovery and system status in the web admin"):
/// `MDM-PROGRESS {"step":…,"done":…,"of":…}`. Outside the supervisor it is a harmless log line.
pub fn report_progress(step: &str, done: u64, of: u64) {
    println!(
        "MDM-PROGRESS {}",
        serde_json::json!({ "step": step, "done": done, "of": of })
    );
}

/// Tell `mdm-supervisor` that the host updater waits for this server's version (`true`) or has
/// finished (`false`): `MDM-HOST-UPDATE waiting|finished` on standard output.
pub fn report_host_update(waiting: bool) {
    println!(
        "MDM-HOST-UPDATE {}",
        if waiting { "waiting" } else { "finished" }
    );
}

/// Run the pending migrations, reporting how many there are and when they are done.
///
/// Migrations a newer release applied are left alone (`ignore_missing`): migrations only add
/// (expand, then contract a release later), so an older release runs on a newer database, which
/// is what rolling back to the previous image needs (docs/UPGRADING.md). Without it the older
/// release would refuse to start.
pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    let applied: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(pool)
            .await
            .unwrap_or_default();
    let pending = MIGRATOR
        .iter()
        .filter(|m| !applied.contains(&m.version))
        .count() as u64;
    if pending > 0 {
        report_progress("Updating the database", 0, pending);
    }
    let mut migrator = sqlx::migrate!();
    migrator.set_ignore_missing(true);
    migrator.run(pool).await?;
    if pending > 0 {
        report_progress("Updating the database", pending, pending);
    }
    // A restored database comes without the role requests run as.
    match roles::ensure_app_role(pool).await {
        Ok(false) => {}
        Ok(true) => println!("row-level security: the role mdm_app and its rights were put back"),
        Err(e) => println!(
            "row-level security: cannot set up the role mdm_app ({e}); requests use the login role"
        ),
    }
    Ok(())
}

/// Make the schema ready for a service: its owner runs the migrations, a service with a login of
/// its own (docs/design/database-roles-per-service.md) waits until `mdm-api` has run them.
pub async fn migrate_or_wait(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    let may_change: bool =
        sqlx::query_scalar("SELECT has_schema_privilege(current_schema(), 'CREATE')")
            .fetch_one(pool)
            .await?;
    if may_change {
        return migrate(pool).await;
    }
    while !roles::schema_ready(pool).await? {
        println!("waiting for mdm-api to update the database");
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    Ok(())
}

/// How many connections a service's pool may open: its part of `MDM_DB_CONNECTIONS`, which the
/// supervisor hands it as `MDM_DB_POOL`, else `normal`.
pub fn pool_size(normal: u32) -> u32 {
    pool_size_from(std::env::var("MDM_DB_POOL").ok().as_deref(), normal)
}

fn pool_size_from(given: Option<&str>, normal: u32) -> u32 {
    given
        .and_then(|v| v.trim().parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(normal)
}

/// A pool whose connections carry the request's tenant for row-level security
/// ([`tenant_scope`]).
pub async fn connect(url: &str, max_connections: u32) -> sqlx::Result<PgPool> {
    tenant_scope::guard(PgPoolOptions::new())
        .max_connections(max_connections)
        .connect(url)
        .await
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_pool_is_what_was_handed_out_or_the_normal_size() {
        assert_eq!(super::pool_size_from(Some("7"), 20), 7);
        for none in [None, Some(""), Some("0"), Some("-3"), Some("many")] {
            assert_eq!(super::pool_size_from(none, 20), 20, "{none:?}");
        }
    }
}
