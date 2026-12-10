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
/// - app version installers only of versions not retired, rejected or withdrawn.
pub async fn referenced_blobs(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<BTreeSet<String>> {
    let columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text FROM information_schema.columns
          WHERE table_schema = current_schema() AND column_name LIKE '%sha256'
            AND data_type IN ('text', 'character varying')
            AND table_name NOT IN ('content_blobs', 'os_update_files', 'app_upstream_versions', 'cleanup_runs')",
    )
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
        "SELECT c.relname::text, pg_total_relation_size(c.oid)
           FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE c.relkind IN ('r', 'p') AND n.nspname = 'public'
          ORDER BY 2 DESC LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok((total, tables))
}
