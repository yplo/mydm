// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Installers fetched by their address (table `app_downloads`;
//! docs/design/app-lifecycle-and-internal-app-store.md, "Apps from an address"). An admin queues
//! one, `mdm-staging` downloads, reads and scans it, the admin looks at the result and adds it.
//! Statuses: `queued` → `downloading` → `stored` → `added`, or `failed` or `cancelled`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// Downloads that may be queued or running at once.
pub const MAX_OPEN: i64 = 20;

/// Days a stored file waits to be added, then it is cancelled and its file let go.
pub const KEEP_STORED_DAYS: i32 = 7;

/// Days a finished download stays in the list.
const KEEP_FINISHED_DAYS: i32 = 90;

/// One scanner's answer about the file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scan {
    /// `clamav` or `virustotal`.
    pub scanner: String,
    /// `clean`, `detected`, `unknown`, `pending` or `error`.
    pub verdict: String,
    pub names: Vec<String>,
    pub detections: Option<i64>,
    pub engines: Option<i64>,
    pub detail: Option<String>,
    pub report_url: Option<String>,
}

/// What staging found out about a downloaded file, for the admin to look at before adding it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub sha256: String,
    pub size: i64,
    /// `msi`, `exe`, `deb`, `rpm` or `apk`, judged by the file's content.
    pub format: String,
    pub name: Option<String>,
    /// Package name (.deb, .rpm, APK) or product code (MSI).
    pub identifier: Option<String>,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub architecture: Option<String>,
    /// `signed` (the signature matches the file; who it is isn't checked), `unsigned`, `invalid`, or
    /// `not_checked` (.deb and .rpm).
    pub signature: String,
    /// Who signed an EXE or MSI, as the certificate says.
    pub signer: Option<String>,
    /// SHA-256 of an APK's signing certificate.
    pub signer_cert: Option<String>,
    /// Empty when no malware scanner is set up.
    pub scans: Vec<Scan>,
}

#[derive(Debug, Clone, FromRow)]
pub struct Download {
    pub id: Uuid,
    pub url: String,
    pub expected_hash: Option<String>,
    pub status: String,
    pub progress_done: Option<i64>,
    pub progress_total: Option<i64>,
    pub sha256: Option<String>,
    pub filename: Option<String>,
    pub report: Option<Json<Report>>,
    pub notes: Vec<String>,
    pub error: Option<String>,
    pub result: Option<Value>,
    pub requested_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const COLS: &str = "id, url, expected_hash, status, progress_done, progress_total, sha256, \
    filename, report, notes, error, result, requested_by, created_at, updated_at";

/// Queues a download; staging looks every few seconds. `None`: this address is queued or running already.
pub async fn queue(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    url: &str,
    expected_hash: Option<&str>,
    filename: Option<&str>,
    requested_by: &str,
) -> sqlx::Result<Option<Download>> {
    sqlx::query_as(&format!(
        "INSERT INTO app_downloads (tenant_id, url, expected_hash, filename, requested_by)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT DO NOTHING
         RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(url)
    .bind(expected_hash)
    .bind(filename)
    .bind(requested_by)
    .fetch_optional(conn)
    .await
}

/// How many are queued or running.
pub async fn open_count(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM app_downloads
         WHERE tenant_id = $1 AND status IN ('queued', 'downloading')",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
}

/// The newest downloads first.
pub async fn list(pool: &PgPool, tenant_id: Uuid, limit: i64) -> sqlx::Result<Vec<Download>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM app_downloads WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2"
    ))
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Download>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM app_downloads WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Staging takes the oldest queued download.
pub async fn claim(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<Download>> {
    sqlx::query_as(&format!(
        "UPDATE app_downloads SET status = 'downloading', updated_at = now()
         WHERE id = (SELECT id FROM app_downloads WHERE tenant_id = $1 AND status = 'queued'
                     ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

/// Downloads a staging that stopped left half done, queued again at its start.
pub async fn requeue_interrupted(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE app_downloads SET status = 'queued', updated_at = now()
         WHERE tenant_id = $1 AND status = 'downloading'",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?
    .rows_affected())
}

/// How far the download is. `false`: it was cancelled, so staging stops.
pub async fn progress(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
    done: i64,
    total: Option<i64>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE app_downloads SET progress_done = $3, progress_total = $4, updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND status = 'downloading'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(done)
    .bind(total)
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}

/// The file is in the content store, read and scanned. `false`: cancelled meanwhile.
pub async fn stored(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    report: &Report,
    notes: &[String],
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE app_downloads SET status = 'stored', sha256 = $3, report = $4, notes = $5,
             progress_done = NULL, progress_total = NULL, updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND status = 'downloading'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(&report.sha256)
    .bind(Json(report))
    .bind(notes)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// The download ended without a usable file; `error` says why in plain words. `report` holds what
/// was found out, e.g. the malware scan. `false`: cancelled meanwhile.
pub async fn failed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    error: &str,
    report: Option<&Report>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE app_downloads SET status = 'failed', error = $3, report = $4,
             progress_done = NULL, progress_total = NULL, updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND status = 'downloading'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(error)
    .bind(report.map(Json))
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Stops a download, or drops a stored file nobody wants to add. `None`: it has ended already.
pub async fn cancel(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Download>> {
    sqlx::query_as(&format!(
        "UPDATE app_downloads SET status = 'cancelled', sha256 = NULL, progress_done = NULL,
             progress_total = NULL, updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND status IN ('queued', 'downloading', 'stored')
         RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// The file was added like an upload. The row lets go of it: from here on it is kept by what uses
/// it, as every uploaded file. `None`: somebody else added or cancelled it.
pub async fn added(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    result: &Value,
) -> sqlx::Result<Option<Download>> {
    sqlx::query_as(&format!(
        "UPDATE app_downloads SET status = 'added', sha256 = NULL, result = $3, updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND status = 'stored'
         RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(result)
    .fetch_optional(conn)
    .await
}

/// Cancels stored files nobody added in time and removes old finished downloads.
pub async fn tidy(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_downloads SET status = 'cancelled', sha256 = NULL, updated_at = now(),
             error = 'Nobody added the file in time. Download it again if you still need it.'
         WHERE tenant_id = $1 AND status = 'stored'
           AND updated_at < now() - make_interval(days => $2)",
    )
    .bind(tenant_id)
    .bind(KEEP_STORED_DAYS)
    .execute(pool)
    .await?;
    sqlx::query(
        "DELETE FROM app_downloads
         WHERE tenant_id = $1 AND status IN ('added', 'failed', 'cancelled')
           AND updated_at < now() - make_interval(days => $2)",
    )
    .bind(tenant_id)
    .bind(KEEP_FINISHED_DAYS)
    .execute(pool)
    .await
    .map(|_| ())
}

/// The downloads whose partial files staging still needs.
pub async fn unfinished(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM app_downloads
         WHERE tenant_id = $1 AND status IN ('queued', 'downloading')",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}
