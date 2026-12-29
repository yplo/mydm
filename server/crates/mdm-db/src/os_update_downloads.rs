// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Which files of approved Windows updates the content store lacks, and how their download goes
//! (table `os_update_downloads`; docs/design/windows-updates-from-the-wsus-catalog.md,
//! "Downloading update files"). A file is wanted while an update that has it is approved for
//! installing or offered; `mdm-staging` downloads it, and [`crate::os_updates::set_content`]
//! links it.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// Files wanted and not held (`$1`: the tenant), one row per digest: several updates can carry
/// the same file. Removing an update needs no file, so `uninstall` approvals don't count.
const WANTED: &str = "SELECT f.digest, min(f.name) AS name, min(f.url) AS url,
            min(f.update_id) AS update_id, min(a.deadline) AS deadline,
            min(a.approved_at) AS approved_at
       FROM os_update_files f
       JOIN update_approvals a ON a.tenant_id = f.tenant_id AND a.item_kind = 'os_update'
            AND a.item_id = f.update_id AND a.revoked_at IS NULL
            AND a.action IN ('install', 'optional')
      WHERE f.tenant_id = $1 AND f.content_sha256 IS NULL
      GROUP BY f.digest";

/// One file to download.
#[derive(Debug, Clone, FromRow, PartialEq)]
pub struct Wanted {
    /// Base64 SHA-1 from the signed catalog.
    pub digest: String,
    pub name: String,
    /// As the catalog has it, often plain HTTP.
    pub url: String,
}

/// The next files to try at `now`: those with the nearest deadline first, then the oldest approval.
pub async fn due(
    pool: &PgPool,
    tenant_id: Uuid,
    now: DateTime<Utc>,
    limit: i64,
) -> sqlx::Result<Vec<Wanted>> {
    sqlx::query_as(&format!(
        "SELECT w.digest, w.name, w.url FROM ({WANTED}) w
           LEFT JOIN os_update_downloads d ON d.tenant_id = $1 AND d.digest = w.digest
          WHERE d.next_try_at IS NULL OR d.next_try_at <= $2
          ORDER BY w.deadline NULLS LAST, w.approved_at, w.digest LIMIT $3"
    ))
    .bind(tenant_id)
    .bind(now)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Every digest still wanted, whatever its state: parts of other files can go.
pub async fn wanted_digests(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(&format!("SELECT w.digest FROM ({WANTED}) w"))
        .bind(tenant_id)
        .fetch_all(pool)
        .await
}

/// Before a round, when nothing runs: rows a staging that stopped left `downloading`, and those of
/// files nobody wants any more, go.
pub async fn tidy(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(&format!(
        "DELETE FROM os_update_downloads d WHERE d.tenant_id = $1
            AND (d.status = 'downloading' OR d.digest NOT IN (SELECT w.digest FROM ({WANTED}) w))"
    ))
    .bind(tenant_id)
    .execute(pool)
    .await
    .map(|_| ())
}

/// A file with this digest that is linked already, for example by an update of an older catalog.
pub async fn held(pool: &PgPool, tenant_id: Uuid, digest: &str) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT content_sha256 FROM os_update_files
          WHERE tenant_id = $1 AND digest = $2 AND content_sha256 IS NOT NULL LIMIT 1",
    )
    .bind(tenant_id)
    .bind(digest)
    .fetch_optional(pool)
    .await
}

/// Bytes the update files in the content store take, downloaded or uploaded.
pub async fn held_bytes(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT COALESCE(sum(b.size), 0)::bigint FROM content_blobs b
          WHERE b.tenant_id = $1 AND b.location = 'stored'
            AND b.sha256 IN (SELECT content_sha256 FROM os_update_files
                              WHERE tenant_id = $1 AND content_sha256 IS NOT NULL)",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
}

/// A try starts.
pub async fn started(pool: &PgPool, tenant_id: Uuid, digest: &str) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO os_update_downloads (tenant_id, digest, status) VALUES ($1, $2, 'downloading')
         ON CONFLICT (tenant_id, digest) DO UPDATE SET status = 'downloading', next_try_at = NULL,
             progress_done = NULL, progress_total = NULL, updated_at = now()",
    )
    .bind(tenant_id)
    .bind(digest)
    .execute(pool)
    .await
    .map(|_| ())
}

/// How far a download is, in bytes.
pub async fn progress(
    pool: &PgPool,
    tenant_id: Uuid,
    digest: &str,
    done: i64,
    total: Option<i64>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE os_update_downloads SET progress_done = $3, progress_total = $4, updated_at = now()
          WHERE tenant_id = $1 AND digest = $2 AND status = 'downloading'",
    )
    .bind(tenant_id)
    .bind(digest)
    .bind(done)
    .bind(total)
    .execute(pool)
    .await
    .map(|_| ())
}

/// The wait after the `failures`th failed try in a row: an hour, doubling up to a day.
pub fn wait(failures: i32) -> Duration {
    Duration::hours(1i64 << failures.saturating_sub(1).clamp(0, 5)).min(Duration::days(1))
}

/// A try failed at `now`; the next one waits longer each time.
pub async fn failed(
    pool: &PgPool,
    tenant_id: Uuid,
    digest: &str,
    error: &str,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    let error: String = error.chars().take(500).collect();
    let mut tx = pool.begin().await?;
    let failures: i32 = sqlx::query_scalar(
        "INSERT INTO os_update_downloads AS d (tenant_id, digest, status, failures, last_error)
         VALUES ($1, $2, 'failed', 1, $3)
         ON CONFLICT (tenant_id, digest) DO UPDATE SET status = 'failed', last_error = $3,
             failures = d.failures + 1, progress_done = NULL, progress_total = NULL,
             updated_at = now()
         RETURNING failures",
    )
    .bind(tenant_id)
    .bind(digest)
    .bind(error)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE os_update_downloads SET next_try_at = $3 WHERE tenant_id = $1 AND digest = $2",
    )
    .bind(tenant_id)
    .bind(digest)
    .bind(now + wait(failures))
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// The content store holds the file: nothing left to say about its download.
pub async fn done(conn: &mut PgConnection, tenant_id: Uuid, digest: &str) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM os_update_downloads WHERE tenant_id = $1 AND digest = $2")
        .bind(tenant_id)
        .bind(digest)
        .execute(conn)
        .await
        .map(|_| ())
}

/// An admin wants the failed ones tried again now. Returns how many there are.
pub async fn retry(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE os_update_downloads SET next_try_at = NULL, failures = 0, updated_at = now()
          WHERE tenant_id = $1 AND status = 'failed'",
    )
    .bind(tenant_id)
    .execute(conn)
    .await?
    .rows_affected())
}

/// One wanted file as the console shows it.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Row {
    pub digest: String,
    pub name: String,
    /// One approved update that has the file.
    pub update_id: String,
    pub kb: Option<String>,
    pub title: Option<String>,
    /// `waiting`, `downloading` or `failed`.
    pub status: String,
    pub progress_done: Option<i64>,
    pub progress_total: Option<i64>,
    pub failures: i32,
    pub last_error: Option<String>,
    pub next_try_at: Option<DateTime<Utc>>,
}

/// Files wanted and not held: running ones first, then failed, then waiting.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<Row>> {
    sqlx::query_as(&format!(
        "SELECT w.digest, w.name, w.update_id, u.kb, u.title,
                COALESCE(d.status, 'waiting') AS status, d.progress_done, d.progress_total,
                COALESCE(d.failures, 0) AS failures, d.last_error, d.next_try_at
           FROM ({WANTED}) w
           LEFT JOIN os_update_downloads d ON d.tenant_id = $1 AND d.digest = w.digest
           LEFT JOIN os_updates u ON u.tenant_id = $1 AND u.update_id = w.update_id
          ORDER BY CASE d.status WHEN 'downloading' THEN 0 WHEN 'failed' THEN 1 ELSE 2 END,
                   w.deadline NULLS LAST, w.approved_at, w.digest
          LIMIT $2 OFFSET $3"
    ))
    .bind(tenant_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
}

/// How many files are wanted and not held, and how many of them failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, FromRow)]
pub struct Counts {
    pub missing: i64,
    pub failed: i64,
}

pub async fn counts(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Counts> {
    sqlx::query_as(&format!(
        "SELECT count(*) AS missing, count(*) FILTER (WHERE d.status = 'failed') AS failed
           FROM ({WANTED}) w
           LEFT JOIN os_update_downloads d ON d.tenant_id = $1 AND d.digest = w.digest"
    ))
    .bind(tenant_id)
    .fetch_one(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_longer_after_each_failure() {
        let hours: Vec<i64> = [1, 2, 3, 5, 6, 50]
            .iter()
            .map(|n| wait(*n).num_hours())
            .collect();
        assert_eq!(hours, [1, 2, 4, 16, 24, 24]);
        assert_eq!(wait(0).num_hours(), 1);
    }
}
