// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Backup runs (docs/design/backup-upgrade-and-rollback.md, "First build"): table `backups`, one
//! row per run, finished in place once.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Backup {
    pub id: Uuid,
    pub backup_id: String,
    pub kind: String,
    pub target: String,
    pub actor: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub status: String,
    pub size_bytes: Option<i64>,
    pub files: Option<i32>,
    pub new_blobs: Option<i32>,
    pub manifest_sha256: Option<String>,
    pub kids: Vec<String>,
    pub verified_at: Option<DateTime<Utc>>,
    pub detail: Value,
}

const COLS: &str =
    "id, backup_id, kind, target, actor, started_at, finished_at, status, size_bytes, \
                    files, new_blobs, manifest_sha256, kids, verified_at, detail";

/// Start a run. `status` is `running`, or `skipped` (recorded finished at once).
pub async fn start(
    pool: &PgPool,
    tenant: Uuid,
    backup_id: &str,
    target: &str,
    actor: &str,
    status: &str,
    detail: Value,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO backups (id, tenant_id, backup_id, target, actor, status, detail, finished_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $6 = 'running' THEN NULL ELSE now() END)",
    )
    .bind(id)
    .bind(tenant)
    .bind(backup_id)
    .bind(target)
    .bind(actor)
    .bind(status)
    .bind(detail)
    .execute(pool)
    .await?;
    Ok(id)
}

/// Whether a run is going now (started in the last 24 hours and not finished).
pub async fn running(pool: &PgPool, tenant: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM backups WHERE tenant_id = $1 AND status = 'running'
                         AND started_at > now() - interval '24 hours')",
    )
    .bind(tenant)
    .fetch_one(pool)
    .await
}

/// Whether a scheduled backup ran (or was attempted) on this UTC day.
pub async fn ran_on(pool: &PgPool, tenant: Uuid, day: chrono::NaiveDate) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM backups WHERE tenant_id = $1 AND actor = 'system'
                         AND (started_at AT TIME ZONE 'UTC')::date = $2)",
    )
    .bind(tenant)
    .bind(day)
    .fetch_one(pool)
    .await
}

/// Finish a running row.
#[allow(clippy::too_many_arguments)]
pub async fn finish(
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    status: &str,
    size: Option<i64>,
    files: Option<i32>,
    new_blobs: Option<i32>,
    manifest_sha256: Option<&str>,
    kids: &[String],
    verified: bool,
    detail: Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE backups SET status = $2, finished_at = now(), size_bytes = $3, files = $4,
                new_blobs = $5, manifest_sha256 = $6, kids = $7,
                verified_at = CASE WHEN $8 THEN now() END, detail = $9
         WHERE id = $1 AND status = 'running'",
    )
    .bind(id)
    .bind(status)
    .bind(size)
    .bind(files)
    .bind(new_blobs)
    .bind(manifest_sha256)
    .bind(kids)
    .bind(verified)
    .bind(detail)
    .execute(conn)
    .await?;
    Ok(())
}

/// Recent runs, newest first.
pub async fn list(pool: &PgPool, tenant: Uuid, limit: i64) -> sqlx::Result<Vec<Backup>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM backups WHERE tenant_id = $1 ORDER BY started_at DESC LIMIT $2"
    ))
    .bind(tenant)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Row counts of every table in the `public` schema of the connected database (the restore
/// check compares the scratch copy with the source's table list).
pub async fn table_counts(pool: &PgPool) -> sqlx::Result<std::collections::BTreeMap<String, i64>> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' ORDER BY 1",
    )
    .fetch_all(pool)
    .await?;
    let mut out = std::collections::BTreeMap::new();
    for n in names {
        let q = format!("SELECT count(*) FROM \"{}\"", n.replace('"', "\"\""));
        let c: i64 = sqlx::query_scalar(&q).fetch_one(pool).await?;
        out.insert(n, c);
    }
    Ok(out)
}
