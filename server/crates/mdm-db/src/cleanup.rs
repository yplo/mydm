// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Nightly cleanup (PLAN.md, "One place for apps and updates": retention): what to revoke,
//! retire and delete. The server decides with these queries; `mdm-api::cleanup` runs them,
//! writes the audit entries and deletes files.

use crate::update_approvals::Approval;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::BTreeSet;
use uuid::Uuid;

/// Active approvals of Windows updates that a newer update replaces, where the newer one has
/// been approved for install, for the same groups (its own group or all groups), since before
/// `replaced_before`. An all-groups approval is only replaced by an all-groups one.
pub async fn replaced_update_approvals(
    pool: &PgPool,
    tenant_id: Uuid,
    replaced_before: DateTime<Utc>,
) -> sqlx::Result<Vec<(Approval, Option<String>)>> {
    #[derive(FromRow)]
    struct Row {
        #[sqlx(flatten)]
        a: Approval,
        replaced_by: Option<String>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT a.id, a.item_kind, a.item_id, a.group_id, a.action, a.route, a.deadline, a.approved_by,
                a.approved_at, a.rule, a.revoked_by, a.revoked_at,
                (SELECT b.item_id FROM update_approvals b
                  WHERE b.tenant_id = a.tenant_id AND b.item_kind = 'os_update' AND b.revoked_at IS NULL
                    AND b.action = 'install' AND b.item_id = ANY(o.superseded_by)
                    AND (b.group_id IS NULL OR b.group_id = a.group_id)
                    AND b.approved_at <= $2
                  ORDER BY b.approved_at LIMIT 1) AS replaced_by
           FROM update_approvals a
           JOIN os_updates o ON o.tenant_id = a.tenant_id AND o.update_id = a.item_id
          WHERE a.tenant_id = $1 AND a.item_kind = 'os_update' AND a.revoked_at IS NULL
            AND cardinality(o.superseded_by) > 0",
    )
    .bind(tenant_id)
    .bind(replaced_before)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|r| r.replaced_by.is_some())
        .map(|r| (r.a, r.replaced_by))
        .collect())
}

/// Approved app versions beyond what each app keeps: the newest approved (the current one) plus
/// `keep_previous_approved` (the app's own, else `default_keep`) earlier ones. Versions pinned
/// for a group are never returned.
#[derive(Debug, Clone, FromRow, Serialize, PartialEq)]
pub struct OldVersion {
    pub source_id: Uuid,
    pub version: String,
    pub approved_at: Option<DateTime<Utc>>,
    pub sha256: Option<String>,
    /// Why it is retired, kept on the version.
    pub reason: String,
}

pub async fn old_app_versions(
    pool: &PgPool,
    tenant_id: Uuid,
    default_keep: i64,
) -> sqlx::Result<Vec<OldVersion>> {
    sqlx::query_as(
        "SELECT source_id, version, approved_at, sha256,
                'replaced by newer approved versions (cleanup)' AS reason FROM (
             SELECT v.source_id, v.version, v.approved_at, v.sha256,
                    row_number() OVER (PARTITION BY v.source_id ORDER BY v.approved_at DESC NULLS LAST, v.first_seen_at DESC) AS n,
                    COALESCE(s.keep_previous_approved, $2) AS keep
               FROM app_upstream_versions v
               JOIN app_sources s ON s.tenant_id = v.tenant_id AND s.id = v.source_id
              WHERE v.tenant_id = $1 AND v.status = 'approved') x
          WHERE n > keep + 1
            AND NOT EXISTS (SELECT 1 FROM app_update_rules r WHERE r.tenant_id = $1
                             AND r.source_id = x.source_id AND r.pinned_version = x.version)
          ORDER BY source_id, approved_at",
    )
    .bind(tenant_id)
    .bind(default_keep)
    .fetch_all(pool)
    .await
}

/// Approved versions of apps that are no longer tracked. The caller keeps those a policy uses.
pub async fn untracked_versions(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<OldVersion>> {
    sqlx::query_as(
        "SELECT v.source_id, v.version, v.approved_at, v.sha256, $2 AS reason
           FROM app_upstream_versions v
           JOIN app_sources s ON s.tenant_id = v.tenant_id AND s.id = v.source_id
          WHERE v.tenant_id = $1 AND v.status = 'approved' AND s.untracked_at IS NOT NULL
          ORDER BY v.source_id, v.approved_at",
    )
    .bind(tenant_id)
    .bind(crate::app_updates::UNTRACKED)
    .fetch_all(pool)
    .await
}

/// Mark an approved version retired (it stays in the history).
pub async fn retire_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    reason: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE app_upstream_versions SET status = 'retired', status_reason = $4
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3 AND status = 'approved'",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Content-store blobs still in use, apart from policies (whose references are inside signed
/// payloads; the caller adds those):
/// - every text column named `…sha256` in any other table (agent releases, Android apps,
///   catalogs, boot images, templates…), so new tables are covered without a change here;
/// - update files only of updates with an active approval;
/// - Windows update catalogs only the newest `os_catalog.keep_files` (a policy's own catalog is
///   in its payload);
/// - app version installers only of versions not retired, rejected or withdrawn;
/// - agent packages of the publisher only while stored (`cached`), not those merely listed.
pub async fn referenced_blobs(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<BTreeSet<String>> {
    let mut out = referenced_blobs_except(pool, tenant_id, &["agent_source_packages"]).await?;
    let agents: Vec<String> = sqlx::query_scalar(
        "SELECT sha256 FROM agent_source_packages WHERE tenant_id = $1 AND state = 'cached'",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    out.extend(agents);
    Ok(out)
}

/// Tables that name an agent package without needing its file: the package lists themselves, and
/// what edges and devices reported about a hash.
pub const NOT_USING_AGENTS: &[&str] = &[
    "agent_releases",
    "agent_source_packages",
    "edge_reports",
    "file_lookups",
];

/// [`referenced_blobs`] without the `…sha256` columns of the tables in `skip`.
pub async fn referenced_blobs_except(
    pool: &PgPool,
    tenant_id: Uuid,
    skip: &[&str],
) -> sqlx::Result<BTreeSet<String>> {
    let columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text FROM information_schema.columns
          WHERE table_schema = current_schema() AND column_name LIKE '%sha256'
            AND data_type IN ('text', 'character varying')
            AND table_name NOT IN ('content_blobs', 'os_update_files', 'app_upstream_versions', 'cleanup_runs',
                                   'os_updates', 'os_update_catalogs')
            AND table_name <> ALL($1)",
    )
    .bind(skip.iter().map(|t| t.to_string()).collect::<Vec<_>>())
    .fetch_all(pool)
    .await?;
    let mut out = BTreeSet::new();
    for (table, column) in columns {
        // Identifiers come from the catalog, not from input; quote them anyway.
        let q = format!(
            "SELECT DISTINCT \"{column}\"::text FROM \"{table}\" WHERE \"{column}\" IS NOT NULL",
            column = column.replace('"', ""),
            table = table.replace('"', "")
        );
        let vals: Vec<String> = sqlx::query_scalar(&q).fetch_all(pool).await?;
        out.extend(vals.into_iter().map(|v| v.to_lowercase()));
    }
    let files: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT f.content_sha256 FROM os_update_files f
          WHERE f.tenant_id = $1 AND f.content_sha256 IS NOT NULL
            AND EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = f.tenant_id
                         AND a.item_kind = 'os_update' AND a.item_id = f.update_id AND a.revoked_at IS NULL)",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    out.extend(files);
    let apps: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT sha256 FROM app_upstream_versions WHERE tenant_id = $1 AND sha256 IS NOT NULL
            AND status NOT IN ('retired', 'rejected', 'withdrawn')",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    out.extend(apps);
    out.extend(crate::os_catalog::kept_catalogs(pool, tenant_id).await?);
    // The packages that go with Linux apps (docs/design/app-dependencies.md).
    let members: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT lower(p #>> '{}') FROM app_upstream_versions v,
                jsonb_path_query(v.setting, '$.mdm.package_sets[*].packages[*].sha256') p
          WHERE v.tenant_id = $1 AND v.status NOT IN ('retired', 'rejected', 'withdrawn')",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    out.extend(members);
    // Icon sets of web apps that aren't deleted (§28.3); the source image is a `…sha256` column.
    let icons: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT i->>'sha256' FROM web_apps w, jsonb_array_elements(w.icons) i
          WHERE w.tenant_id = $1 AND w.deleted_at IS NULL AND i->>'sha256' IS NOT NULL",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    out.extend(icons);
    Ok(out)
}

/// Policy versions whose payloads keep blobs alive: the latest version of every policy, every
/// version assigned to a group, and every version published since `since`.
pub async fn live_policy_envelopes(
    pool: &PgPool,
    tenant_id: Uuid,
    since: DateTime<Utc>,
) -> sqlx::Result<Vec<serde_json::Value>> {
    sqlx::query_scalar(
        "SELECT v.envelope FROM policy_versions v WHERE v.tenant_id = $1 AND (
             v.published_at >= $2
          OR v.version = (SELECT max(version) FROM policy_versions w WHERE w.tenant_id = v.tenant_id AND w.policy_id = v.policy_id)
          OR EXISTS (SELECT 1 FROM group_policy_assignments a WHERE a.tenant_id = v.tenant_id
                      AND a.policy_id = v.policy_id AND a.version = v.version))",
    )
    .bind(tenant_id)
    .bind(since)
    .fetch_all(pool)
    .await
}

#[derive(Debug, Clone, FromRow, Serialize, PartialEq)]
pub struct Blob {
    pub sha256: String,
    pub size: i64,
    pub media_type: String,
    pub filename: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Blobs older than `before`, for the caller to check against what is in use.
pub async fn blobs_older_than(
    pool: &PgPool,
    tenant_id: Uuid,
    before: DateTime<Utc>,
) -> sqlx::Result<Vec<Blob>> {
    sqlx::query_as(
        "SELECT sha256, size, media_type, filename, created_at FROM content_blobs
          WHERE tenant_id = $1 AND created_at < $2 ORDER BY created_at",
    )
    .bind(tenant_id)
    .bind(before)
    .fetch_all(pool)
    .await
}

/// Forget a blob: drop the link from retired, rejected or withdrawn app versions, then the row.
/// Fails (and changes nothing) when something else still points at it.
pub async fn forget_blob(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    sha256: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_upstream_versions SET sha256 = NULL WHERE tenant_id = $1 AND sha256 = $2
            AND status IN ('retired', 'rejected', 'withdrawn')",
    )
    .bind(tenant_id)
    .bind(sha256)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE os_update_files SET content_sha256 = NULL WHERE tenant_id = $1 AND content_sha256 = $2")
        .bind(tenant_id)
        .bind(sha256)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM content_blobs WHERE tenant_id = $1 AND sha256 = $2")
        .bind(tenant_id)
        .bind(sha256)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

pub async fn start_run(
    pool: &PgPool,
    tenant_id: Uuid,
    triggered_by: &str,
    deleted_files: bool,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cleanup_runs (id, tenant_id, triggered_by, deleted_files) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(triggered_by)
    .bind(deleted_files)
    .execute(pool)
    .await?;
    Ok(id)
}

pub async fn finish_run(pool: &PgPool, id: Uuid, summary: &serde_json::Value) -> sqlx::Result<()> {
    sqlx::query("UPDATE cleanup_runs SET finished_at = now(), summary = $2 WHERE id = $1")
        .bind(id)
        .bind(summary)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Run {
    pub id: Uuid,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub triggered_by: String,
    pub deleted_files: bool,
    pub summary: serde_json::Value,
}

pub async fn runs(pool: &PgPool, tenant_id: Uuid, limit: i64) -> sqlx::Result<Vec<Run>> {
    sqlx::query_as(
        "SELECT id, started_at, finished_at, triggered_by, deleted_files, summary FROM cleanup_runs
          WHERE tenant_id = $1 ORDER BY started_at DESC LIMIT $2",
    )
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Whether a run started on this UTC date already.
pub async fn ran_on(pool: &PgPool, tenant_id: Uuid, day: chrono::NaiveDate) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM cleanup_runs WHERE tenant_id = $1 AND triggered_by = 'system'
                        AND (started_at AT TIME ZONE 'UTC')::date = $2)",
    )
    .bind(tenant_id)
    .bind(day)
    .fetch_one(pool)
    .await
}

/// What one kind of content takes in the content store (docs/design/storage-limits-and-logging-controls.md,
/// "Storage page"): `apps` (app installers and the packages that go with them, app icons),
/// `windows_updates` (Windows update files), `update_catalogs` (Windows update catalogs),
/// `drivers`, `agent_packages`, `boot_images`, `templates` (imported Administrative Templates),
/// `scripts` (script library bodies), `images` (web app icon sets and their source pictures) and
/// `other` (uploads only a policy names, such as branding images, and files nothing names). Read
/// only.
///
/// Columns named `…sha256` that are left out on purpose, because they hash something that isn't
/// a content-store file or only mention one another table owns: certificates
/// (`issued_certs`, `cert_authorities`, `device_sso_certificates`, `app_versions.signing_cert_sha256`),
/// policies and envelopes (`policy_versions`, `envelope_signatures`, `signed_agent_releases`,
/// `merged_policy_sha256`), device reports (`device_inventory`, `inventory_section_versions`,
/// `device_compliance`, `edge_reports`, `ransomware_incidents`, `file_lookups`), feed indexes,
/// backups (their own folder) and staging bundles and uploads (their own tables), and
/// `script_runs.sha256` (the script version's body, counted there).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct CategoryUse {
    pub category: String,
    pub files: i64,
    pub bytes: i64,
}

/// The content store by category. A file several things name counts once, under the first of
/// them in the order above; whether a file is in use is not decided here (that stays
/// `cleanup::in_use`, and the check's `unused_*` totals).
pub async fn content_by_category(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<CategoryUse>> {
    sqlx::query_as(
        "WITH named(sha, category, rank) AS (
            SELECT sha256, 'apps', 1 FROM app_upstream_versions WHERE tenant_id = $1
            UNION ALL SELECT lower(p #>> '{}'), 'apps', 1
              FROM app_upstream_versions v,
                   jsonb_path_query(v.setting, '$.mdm.package_sets[*].packages[*].sha256') p
             WHERE v.tenant_id = $1
            UNION ALL SELECT sha256, 'apps', 1 FROM app_versions WHERE tenant_id = $1
            UNION ALL SELECT sha256, 'apps', 1 FROM app_downloads WHERE tenant_id = $1
            UNION ALL SELECT icon_sha256, 'apps', 1 FROM apps WHERE tenant_id = $1
            UNION ALL SELECT icon_sha256, 'apps', 1 FROM package_icons WHERE tenant_id = $1
            UNION ALL SELECT content_sha256, 'windows_updates', 2 FROM os_update_files WHERE tenant_id = $1
            UNION ALL SELECT sha256, 'update_catalogs', 3 FROM os_update_catalogs WHERE tenant_id = $1
            UNION ALL SELECT catalog_sha256, 'update_catalogs', 3 FROM os_updates WHERE tenant_id = $1
            UNION ALL SELECT download_sha256, 'update_catalogs', 3 FROM os_catalog_sync WHERE tenant_id = $1
            UNION ALL SELECT imported_sha256, 'update_catalogs', 3 FROM os_catalog_sync WHERE tenant_id = $1
            UNION ALL SELECT file_sha256, 'drivers', 4 FROM driver_updates WHERE tenant_id = $1
            UNION ALL SELECT file_sha256, 'drivers', 4 FROM firmware_releases WHERE tenant_id = $1
            UNION ALL SELECT sha256, 'agent_packages', 5 FROM agent_releases WHERE tenant_id = $1
            UNION ALL SELECT sha256, 'agent_packages', 5 FROM agent_source_packages WHERE tenant_id = $1
            UNION ALL SELECT sha256, 'apps', 1 FROM removal_tools WHERE tenant_id = $1
            UNION ALL SELECT sha256, 'boot_images', 6 FROM boot_images WHERE tenant_id = $1
            UNION ALL SELECT sha256, 'boot_images', 6 FROM boot_image_downloads WHERE tenant_id = $1
            UNION ALL SELECT image_sha256, 'boot_images', 6 FROM boot_sessions WHERE tenant_id = $1
            UNION ALL SELECT sha256, 'templates', 7 FROM admx_templates WHERE tenant_id = $1
            UNION ALL SELECT sha256, 'scripts', 8 FROM script_versions WHERE tenant_id = $1
            UNION ALL SELECT i->>'sha256', 'images', 9
              FROM web_apps w, jsonb_array_elements(w.icons) i WHERE w.tenant_id = $1
            UNION ALL SELECT icon_source_sha256, 'images', 9 FROM web_apps WHERE tenant_id = $1),
         owner AS (
            SELECT DISTINCT ON (sha) sha, category FROM named
             WHERE sha IS NOT NULL ORDER BY sha, rank)
         SELECT coalesce(f.category, 'other') AS category, count(*) AS files,
                coalesce(sum(b.size), 0)::bigint AS bytes
           FROM content_blobs b LEFT JOIN owner f ON f.sha = b.sha256
          WHERE b.tenant_id = $1
          GROUP BY 1 ORDER BY 3 DESC, 1",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Files in the content store and their total size (docs/design/storage-limits-and-logging-controls.md).
pub async fn content_totals(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<(i64, i64)> {
    sqlx::query_as(
        "SELECT count(*), COALESCE(sum(size), 0)::bigint FROM content_blobs WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
}

/// Size of the whole database and of its largest tables (with their indexes and TOAST), for the
/// Storage panel. PostgreSQL usually lives on its own volume, so this is shown, not budgeted.
pub async fn database_sizes(pool: &PgPool, limit: i64) -> sqlx::Result<(i64, Vec<(String, i64)>)> {
    let total: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
        .fetch_one(pool)
        .await?;
    let tables: Vec<(String, i64)> = sqlx::query_as(
        // The months of a split table count as that table.
        "SELECT r.relname::text, sum(pg_total_relation_size(c.oid))::bigint
           FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
           JOIN pg_class r ON r.oid = COALESCE(pg_partition_root(c.oid), c.oid)
          WHERE c.relkind IN ('r', 'p') AND n.nspname = 'public'
          GROUP BY r.relname
          ORDER BY 2 DESC LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok((total, tables))
}

/// How many rows one statement of the history pruning deletes at most, so a large first run
/// never holds a long lock (docs/design/storage-limits-and-logging-controls.md, "Build spec:
/// pruning of server history").
pub const HISTORY_BATCH: i64 = 10_000;

/// One table the nightly cleanup prunes by age: rows the condition matches (`t` is the row, `$2`
/// the cutoff) are deleted; the condition also says what is always kept.
pub struct HistoryRule {
    /// Name in the cleanup report and the audit entry.
    pub table: &'static str,
    /// The setting with the days to keep (0 = keep forever).
    pub setting: &'static str,
    /// SQL condition on `t`, beside `t.tenant_id = $1`.
    pub cond: &'static str,
    /// Rows of another table that point at a deleted row without a cascade: (table, column),
    /// deleted in the same statement.
    pub child: Option<(&'static str, &'static str)>,
    /// The deleted row's key, as the child's column names it.
    pub key: &'static str,
    /// For a table split by month ("Build spec: monthly partitions" in docs/design/
    /// scalability-device-side-decisions-queues-and-server-pools.md): the column it is split by.
    /// Its rows are named by primary key: each month has its own file, so a `ctid` alone would
    /// also name rows of other months.
    pub split: Option<&'static str>,
}

/// Every history table the cleanup prunes, in order: script runs before commands, since a run
/// keeps its command.
pub const HISTORY: &[HistoryRule] = &[
    // Network troubleshooter reports (docs/design/network-troubleshooter.md), with the reports.
    HistoryRule {
        table: "device_network_reports",
        setting: "history.report_days",
        cond: "t.received_at < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "device_reports",
        setting: "history.report_days",
        // The newest report of each device stays: the device's state follows it.
        cond: "t.received_at < $2 AND EXISTS (SELECT 1 FROM device_reports n
                 WHERE n.device_id = t.device_id AND n.id > t.id)",
        child: None,
        key: "id",
        split: Some("received_at"),
    },
    HistoryRule {
        table: "compliance_results",
        setting: "history.compliance_days",
        // The newest result of each device, setting and rule stays (evidence, Compliance page).
        cond: "t.checked_at < $2 AND EXISTS (SELECT 1 FROM compliance_results n
                 WHERE n.device_id = t.device_id AND n.setting_id = t.setting_id
                   AND n.rule_id = t.rule_id AND n.id > t.id)",
        child: None,
        key: "id",
        split: Some("checked_at"),
    },
    HistoryRule {
        table: "script_runs",
        setting: "history.script_run_days",
        cond: "t.state NOT IN ('pending_approval', 'queued', 'held', 'running')
               AND coalesce(t.finished_at, t.reported_at, t.queued_at) < $2",
        child: None,
        key: "run_id",
        split: None,
    },
    HistoryRule {
        table: "device_commands",
        setting: "history.command_days",
        // Commands still waiting stay, and so do those a kept script run or password reset names.
        cond: "t.status NOT IN ('queued', 'pending')
               AND coalesce(t.result_at, t.expires_at, t.issued_at) < $2
               AND NOT EXISTS (SELECT 1 FROM script_runs r WHERE r.command_id = t.id)
               AND NOT EXISTS (SELECT 1 FROM password_resets p WHERE p.command_id = t.id)",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "wsus_events",
        setting: "history.wsus_event_days",
        cond: "t.received_at < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "user_signin_events",
        setting: "history.signin_event_days",
        cond: "t.created_at < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "admin_access_requests",
        setting: "history.request_days",
        cond: "t.status NOT IN ('pending', 'approved', 'granted')
               AND coalesce(t.removed_at, t.decided_at, t.request_expires_at, t.requested_at) < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "app_control_requests",
        setting: "history.request_days",
        // An approved request allows its program until `until`: it stays until then.
        cond: "t.status <> 'pending' AND (t.until IS NULL OR t.until < now())
               AND coalesce(t.until, t.decided_at, t.expires_at, t.requested_at) < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "usb_events",
        setting: "history.usb_event_days",
        cond: "t.at < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "port_observations",
        setting: "history.port_use_days",
        cond: "t.day < $2::timestamptz::date",
        child: None,
        // Its primary key has no single column; nothing points at its rows.
        key: "port_key",
        split: None,
    },
    HistoryRule {
        table: "usb_requests",
        setting: "history.request_days",
        // An approved request allows its device until `until`: it stays until then.
        cond: "t.status <> 'pending' AND (t.until IS NULL OR t.until < now())
               AND coalesce(t.until, t.decided_at, t.expires_at, t.requested_at) < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "unenroll_requests",
        setting: "history.request_days",
        cond: "t.state NOT IN ('pending', 'approved') AND t.finished_at < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "store_requests",
        setting: "history.request_days",
        cond: "t.state <> 'pending' AND coalesce(t.decided_at, t.requested_at) < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "credential_requests",
        setting: "history.request_days",
        cond: "t.status <> 'pending' AND t.expires_at < now()
               AND coalesce(t.used_at, t.decided_at, t.expires_at) < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "signin_requests",
        setting: "history.request_days",
        cond: "t.status NOT IN ('pending', 'authenticated') AND t.expires_at < now()
               AND coalesce(t.used_at, t.decided_at, t.expires_at) < $2",
        child: None,
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "boot_sessions",
        setting: "history.request_days",
        // Sessions an enrollment token still names stay; their events go with them.
        cond: "t.status NOT IN ('approved', 'installing', 'first_boot')
               AND coalesce(t.finished_at, t.expires_at, t.created_at) < $2
               AND NOT EXISTS (SELECT 1 FROM enrollment_tokens e WHERE e.boot_session_id = t.id)",
        child: Some(("boot_session_events", "session_id")),
        key: "id",
        split: None,
    },
    HistoryRule {
        table: "inventory_changes",
        setting: "history.inventory_change_days",
        cond: "t.received_at < $2",
        child: None,
        key: "id",
        split: Some("received_at"),
    },
    HistoryRule {
        // The daily compliance summary (compliance_trend.rs): whole days before the cutoff.
        table: "compliance_daily",
        setting: "history.compliance_trend_days",
        cond: "t.day < ($2::timestamptz AT TIME ZONE 'UTC')::date",
        child: None,
        key: "day",
        split: None,
    },
];

/// Rows of `rule` the cleanup would delete for this cutoff (the preview).
pub async fn history_count(
    pool: &PgPool,
    tenant_id: Uuid,
    rule: &HistoryRule,
    cutoff: DateTime<Utc>,
) -> sqlx::Result<i64> {
    let sql = format!(
        "SELECT count(*) FROM {} t WHERE t.tenant_id = $1 AND {}",
        rule.table, rule.cond
    );
    sqlx::query_scalar(&sql)
        .bind(tenant_id)
        .bind(cutoff)
        .fetch_one(pool)
        .await
}

/// Delete the rows of `rule` older than the cutoff, at most [`HISTORY_BATCH`] per statement
/// (each its own transaction), until none are left; the number deleted.
pub async fn prune_history(
    pool: &PgPool,
    tenant_id: Uuid,
    rule: &HistoryRule,
    cutoff: DateTime<Utc>,
) -> sqlx::Result<i64> {
    let (table, key) = (rule.table, rule.key);
    let child = rule
        .child
        .map(|(c, col)| format!(", c AS (DELETE FROM {c} WHERE {col} IN (SELECT {key} FROM gone))"))
        .unwrap_or_default();
    let row = match rule.split {
        Some(col) => format!("{key}, {col}"),
        None => "ctid".into(),
    };
    let sql = format!(
        "WITH gone AS (DELETE FROM {table} WHERE ({row}) IN (
             SELECT {row} FROM {table} t WHERE t.tenant_id = $1 AND {} LIMIT {HISTORY_BATCH})
           RETURNING {key}){child}
         SELECT count(*) FROM gone",
        rule.cond
    );
    let mut total = 0;
    loop {
        // Each batch is its own transaction; the flag lets the guards of the
        // append-only history tables allow this delete and nothing else. For a split table the value
        // says that the statement knows about months; their guards refuse the plain `on`.
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT set_config('mdm.history_prune', $1, true)")
            .bind(if rule.split.is_some() {
                "partitioned"
            } else {
                "on"
            })
            .execute(&mut *tx)
            .await?;
        let n: i64 = sqlx::query_scalar(&sql)
            .bind(tenant_id)
            .bind(cutoff)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        total += n;
        if n < HISTORY_BATCH {
            return Ok(total);
        }
    }
}

/// Make the months of the split history tables that are missing, up to three ahead; how many were
/// made. Rows that come without a month wait in the default partition, so a failure loses nothing.
pub async fn make_history_months(pool: &PgPool) -> sqlx::Result<i32> {
    sqlx::query_scalar("SELECT mdm_history_partitions()")
        .fetch_one(pool)
        .await
}

/// Drop the months of a split table that ended before `cutoff`, which must be the longest limit
/// of any tenant; the rows deleted per tenant. The newest row per device (and per rule) that the
/// table always keeps stays. Only outside a request: `mdm_app` may not call it.
pub async fn drop_history_months(
    pool: &PgPool,
    table: &str,
    cutoff: DateTime<Utc>,
) -> sqlx::Result<Vec<(Uuid, i64)>> {
    sqlx::query_as("SELECT tenant, deleted FROM mdm_history_drop_months($1, $2)")
        .bind(table)
        .bind(cutoff)
        .fetch_all(pool)
        .await
}

/// Every tenant, for limits that must hold for all of them.
pub async fn tenant_ids(pool: &PgPool) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar("SELECT id FROM tenants ORDER BY id")
        .fetch_all(pool)
        .await
}
