// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Malware scan results of staged packages (PLAN.md "Malware scan of staged packages before
//! approval"): insert-only, one row per scanner and scan, written by staging.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// One scan as stored.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Scan {
    pub id: Uuid,
    pub source_id: Uuid,
    pub version: String,
    pub scanned_hash: String,
    pub scanner: String,
    pub verdict: String,
    pub names: Vec<String>,
    pub detections: Option<i64>,
    pub engines: Option<i64>,
    pub engine_version: Option<String>,
    pub signature_version: Option<String>,
    pub report_url: Option<String>,
    pub detail: Option<String>,
    pub scanned_at: DateTime<Utc>,
}

/// A scan to store (what a scanner answered).
pub struct NewScan<'a> {
    pub scanner: &'a str,
    pub verdict: &'a str,
    pub names: &'a [String],
    pub detections: Option<i64>,
    pub engines: Option<i64>,
    pub engine_version: Option<&'a str>,
    pub signature_version: Option<&'a str>,
    pub report_url: Option<&'a str>,
    pub detail: Option<&'a str>,
}

const COLS: &str =
    "id, source_id, version, scanned_hash, scanner, verdict, names, detections, engines,
    engine_version, signature_version, report_url, detail, scanned_at";

pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    hash: &str,
    s: &NewScan<'_>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO package_scans (id, tenant_id, source_id, version, scanned_hash, scanner, verdict,
            names, detections, engines, engine_version, signature_version, report_url, detail)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(hash)
    .bind(s.scanner)
    .bind(s.verdict)
    .bind(s.names)
    .bind(s.detections)
    .bind(s.engines)
    .bind(s.engine_version)
    .bind(s.signature_version)
    .bind(s.report_url)
    .bind(s.detail)
    .execute(conn)
    .await?;
    Ok(())
}

/// Every scan of a version, newest first.
pub async fn of_version(
    pool: &PgPool,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
) -> sqlx::Result<Vec<Scan>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM package_scans WHERE tenant_id = $1 AND source_id = $2 AND version = $3
          ORDER BY scanned_at DESC, id DESC"
    ))
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .fetch_all(pool)
    .await
}

/// The newest scan per scanner of every version of a source (for lists).
pub async fn latest_of_source(
    pool: &PgPool,
    tenant_id: Uuid,
    source_id: Uuid,
) -> sqlx::Result<Vec<Scan>> {
    sqlx::query_as(&format!(
        "SELECT DISTINCT ON (version, scanner) {COLS} FROM package_scans
          WHERE tenant_id = $1 AND source_id = $2
          ORDER BY version, scanner, scanned_at DESC, id DESC"
    ))
    .bind(tenant_id)
    .bind(source_id)
    .fetch_all(pool)
    .await
}

/// Reject a version that is still open because a scanner detected malware (`scan.mode` block).
/// `false` when it was decided already (an approved version is halted by the caller instead).
pub async fn reject_detected(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    reason: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE app_upstream_versions SET status = 'rejected', status_reason = $4
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3
            AND status IN ('quarantined', 'ready', 'needs_review')",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// Ask staging to scan these versions again (only converted ones). Returns how many were queued.
pub async fn request_rescan(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    items: &[(Uuid, String)],
    actor: &str,
) -> sqlx::Result<u64> {
    let mut n = 0;
    for (source, version) in items {
        n += sqlx::query(
            "INSERT INTO package_scan_requests (tenant_id, source_id, version, requested_by)
             SELECT $1, $2, $3, $4 FROM app_upstream_versions
              WHERE tenant_id = $1 AND source_id = $2 AND version = $3 AND sha256 IS NOT NULL
             ON CONFLICT (tenant_id, source_id, version) DO UPDATE SET requested_at = now(), requested_by = $4",
        )
        .bind(tenant_id)
        .bind(source)
        .bind(version)
        .bind(actor)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    }
    sqlx::query("SELECT pg_notify('mdm_feed_lookup', 'rescan')")
        .execute(&mut *conn)
        .await?;
    Ok(n)
}

/// A queued rescan with what staging needs: the stored file and the version's state.
#[derive(Debug, Clone, FromRow)]
pub struct Rescan {
    pub source_id: Uuid,
    pub version: String,
    pub sha256: String,
    pub status: String,
    pub feed_id: Uuid,
    pub scan_mode: Option<String>,
    pub requested_by: String,
}

pub async fn pending_rescans(
    pool: &PgPool,
    tenant_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<Rescan>> {
    sqlx::query_as(
        "SELECT r.source_id, r.version, v.sha256, v.status, s.feed_id, s.scan_mode, r.requested_by
           FROM package_scan_requests r
           JOIN app_upstream_versions v ON v.tenant_id = r.tenant_id AND v.source_id = r.source_id AND v.version = r.version
           JOIN app_sources s ON s.tenant_id = r.tenant_id AND s.id = r.source_id
          WHERE r.tenant_id = $1 AND v.sha256 IS NOT NULL
          ORDER BY r.requested_at LIMIT $2",
    )
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

pub async fn rescan_done(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM package_scan_requests WHERE tenant_id = $1 AND source_id = $2 AND version = $3")
        .bind(tenant_id)
        .bind(source_id)
        .bind(version)
        .execute(conn)
        .await?;
    Ok(())
}

/// Add review notes to an open version (a later scan's findings), keeping the ones it has, and
/// move a ready or quarantined version to review.
pub async fn add_review_notes(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    notes: &[String],
) -> sqlx::Result<()> {
    if notes.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE app_upstream_versions
            SET review = (SELECT jsonb_agg(DISTINCT x) FROM jsonb_array_elements(review || $4::jsonb) x)
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3
            AND status IN ('quarantined', 'ready', 'needs_review')",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(serde_json::json!(notes))
    .execute(conn)
    .await?;
    Ok(())
}

/// The newest result per scanner of the given versions (one page of the versions list).
pub async fn latest_for(
    pool: &PgPool,
    tenant_id: Uuid,
    versions: &[(Uuid, String)],
) -> sqlx::Result<Vec<Scan>> {
    let (sources, vers): (Vec<Uuid>, Vec<String>) = versions.iter().cloned().unzip();
    sqlx::query_as(&format!(
        "SELECT DISTINCT ON (source_id, version, scanner) {COLS} FROM package_scans
          WHERE tenant_id = $1
            AND (source_id, version) IN (SELECT * FROM unnest($2::uuid[], $3::text[]))
          ORDER BY source_id, version, scanner, scanned_at DESC, id DESC"
    ))
    .bind(tenant_id)
    .bind(&sources)
    .bind(&vers)
    .fetch_all(pool)
    .await
}
