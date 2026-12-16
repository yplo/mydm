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

/// Review notes that say a scan hasn't given its answer yet (staging's `malware scan not
/// finished`, the engine's `... before automatic approval not finished`, and
/// [`NO_SCANNER_NOTE`]). A later clean scan takes them away again.
pub const UNFINISHED_NOTES: &[&str] = &[
    "malware scan not finished%",
    "malware scan before automatic approval not finished%",
    "malware rescan waits%",
];

/// The note on a version whose rescan waits because no scanner is configured.
pub const NO_SCANNER_NOTE: &str = "malware rescan waits: no scanner is configured (scan.clamd or a VirusTotal key). Automatic approval waits for it; configure a scanner, set scan.mode to off, or approve by hand with a reason";

/// A clean scan of an open version: drop the notes of scans that hadn't answered.
pub async fn drop_unfinished_notes(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
) -> sqlx::Result<()> {
    let patterns: Vec<String> = UNFINISHED_NOTES.iter().map(|p| p.to_string()).collect();
    sqlx::query(
        "UPDATE app_upstream_versions
            SET review = COALESCE((SELECT jsonb_agg(x) FROM jsonb_array_elements(review) x
                                    WHERE NOT ((x #>> '{}') LIKE ANY($4))), '[]'::jsonb)
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3
            AND status IN ('quarantined', 'ready', 'needs_review')",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(&patterns)
    .execute(conn)
    .await?;
    Ok(())
}

/// Move an open (quarantined or ready) version to review with these notes. `true` when it moved.
pub async fn hold_for_review(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    notes: &[String],
) -> sqlx::Result<bool> {
    add_review_notes(&mut *conn, tenant_id, source_id, version, notes).await?;
    Ok(sqlx::query(
        "UPDATE app_upstream_versions SET status = 'needs_review', status_reason = 'see review notes'
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3
            AND status IN ('quarantined', 'ready')",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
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

/// The newest result per scanner of one version, read inside the caller's transaction (the
/// app-update engine's check before an automatic approval).
pub async fn latest_of_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
) -> sqlx::Result<Vec<Scan>> {
    sqlx::query_as(&format!(
        "SELECT DISTINCT ON (scanner) {COLS} FROM package_scans
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3
          ORDER BY scanner, scanned_at DESC, id DESC"
    ))
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .fetch_all(conn)
    .await
}

/// Queue a rescan unless one is queued already (the engine asks on every pass, and must not push
/// a waiting request to the back of the queue). `true` when it was queued now.
pub async fn queue_rescan(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    actor: &str,
) -> sqlx::Result<bool> {
    let queued = sqlx::query(
        "INSERT INTO package_scan_requests (tenant_id, source_id, version, requested_by)
         SELECT $1, $2, $3, $4 FROM app_upstream_versions
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3 AND sha256 IS NOT NULL
         ON CONFLICT (tenant_id, source_id, version) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(actor)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        == 1;
    if queued {
        sqlx::query("SELECT pg_notify('mdm_feed_lookup', 'rescan')")
            .execute(&mut *conn)
            .await?;
    }
    Ok(queued)
}

/// What the engine does with a version that is due for automatic approval
/// (docs/design/app-lifecycle-and-internal-app-store.md, "When staging scans").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeforeApproval {
    /// Approve: never scanned (the first scan's rules decided), or a fresh result that is clean.
    Go,
    /// The newest result is older than `scan.max_age_hours`, or a scanner is still at it: scan
    /// again and wait for the answer.
    Rescan,
    /// The fresh result is not clean: hold for an admin, with these review notes.
    Hold(Vec<String>),
}

/// The rules for [`before_auto_approval`] (settings `scan.*`, the feed's visibility).
#[derive(Debug, Clone, Copy)]
pub struct Gate {
    pub max_age: chrono::Duration,
    pub require_result: bool,
    pub private: bool,
    pub private_clamav_only: bool,
}

/// Decide from the newest result per scanner. Only results younger than `max_age` count; a
/// missing, pending, failed or unclear one never counts as clean (`pending` is asked again,
/// `error` and `unknown` wait for an admin under `require_result`, a detection always does).
/// A version never scanned is left to the rules of its first scan.
pub fn before_auto_approval(latest: &[Scan], now: DateTime<Utc>, g: Gate) -> BeforeApproval {
    let Some(newest) = latest.iter().map(|s| s.scanned_at).max() else {
        return BeforeApproval::Go;
    };
    if now - newest > g.max_age {
        return BeforeApproval::Rescan;
    }
    let fresh: Vec<&Scan> = latest
        .iter()
        .filter(|s| now - s.scanned_at <= g.max_age)
        .collect();
    let mut notes = Vec::new();
    for s in fresh.iter().filter(|s| s.verdict == "detected") {
        let what = if s.names.is_empty() {
            "detected".to_string()
        } else {
            s.names.join(", ")
        };
        notes.push(format!(
            "malware scan before automatic approval detected something ({}: {what}): check before approving",
            s.scanner
        ));
    }
    if !notes.is_empty() {
        return BeforeApproval::Hold(notes);
    }
    if !g.require_result {
        return BeforeApproval::Go;
    }
    if fresh.iter().any(|s| s.verdict == "pending") {
        return BeforeApproval::Rescan;
    }
    let clamav_clean = fresh
        .iter()
        .any(|s| s.scanner == "clamav" && s.verdict == "clean");
    for s in &fresh {
        let open = match s.verdict.as_str() {
            "clean" => false,
            "unknown" => !(g.private && g.private_clamav_only && clamav_clean),
            // error, and any verdict this server doesn't know
            _ => true,
        };
        if open {
            notes.push(format!(
                "malware scan before automatic approval not finished ({} {}{}): approve by hand with a reason, or rescan",
                s.scanner,
                s.verdict,
                s.detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default()
            ));
        }
    }
    if notes.is_empty() {
        BeforeApproval::Go
    } else {
        BeforeApproval::Hold(notes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn scan(scanner: &str, verdict: &str, age_hours: i64, now: DateTime<Utc>) -> Scan {
        Scan {
            id: Uuid::nil(),
            source_id: Uuid::nil(),
            version: "1.0".into(),
            scanned_hash: "h".into(),
            scanner: scanner.into(),
            verdict: verdict.into(),
            names: if verdict == "detected" {
                vec!["Eicar".into()]
            } else {
                vec![]
            },
            detections: None,
            engines: None,
            engine_version: None,
            signature_version: None,
            report_url: None,
            detail: None,
            scanned_at: now - Duration::hours(age_hours),
        }
    }

    fn gate() -> Gate {
        Gate {
            max_age: Duration::hours(24),
            require_result: true,
            private: false,
            private_clamav_only: false,
        }
    }

    #[test]
    fn rescans_old_results_and_approves_only_fresh_clean_ones() {
        let now = Utc::now();
        let g = gate();
        // Never scanned: the first scan's rules decided already.
        assert_eq!(before_auto_approval(&[], now, g), BeforeApproval::Go);
        // Clean but older than the limit: scan again first.
        assert_eq!(
            before_auto_approval(&[scan("clamav", "clean", 30, now)], now, g),
            BeforeApproval::Rescan
        );
        // Fresh and clean.
        assert_eq!(
            before_auto_approval(
                &[
                    scan("clamav", "clean", 1, now),
                    scan("virustotal", "clean", 1, now)
                ],
                now,
                g
            ),
            BeforeApproval::Go
        );
        // A scanner no longer configured keeps its old row: the fresh results decide.
        assert_eq!(
            before_auto_approval(
                &[
                    scan("clamav", "clean", 1, now),
                    scan("virustotal", "error", 300, now)
                ],
                now,
                g
            ),
            BeforeApproval::Go
        );
    }

    #[test]
    fn unfinished_or_detected_rescans_never_count_as_clean() {
        let now = Utc::now();
        let g = gate();
        let hold = |v: &[Scan]| matches!(before_auto_approval(v, now, g), BeforeApproval::Hold(_));
        assert!(hold(&[scan("clamav", "detected", 0, now)]));
        assert!(hold(&[
            scan("clamav", "clean", 0, now),
            scan("virustotal", "error", 0, now)
        ]));
        assert!(hold(&[
            scan("clamav", "clean", 0, now),
            scan("virustotal", "unknown", 0, now)
        ]));
        assert!(hold(&[scan("clamav", "something-new", 0, now)]));
        assert_eq!(
            before_auto_approval(
                &[
                    scan("clamav", "clean", 0, now),
                    scan("virustotal", "pending", 0, now)
                ],
                now,
                g
            ),
            BeforeApproval::Rescan
        );
        // A detection holds even when results aren't required.
        let mut lax = g;
        lax.require_result = false;
        assert!(matches!(
            before_auto_approval(&[scan("clamav", "detected", 0, now)], now, lax),
            BeforeApproval::Hold(_)
        ));
        assert_eq!(
            before_auto_approval(&[scan("virustotal", "error", 0, now)], now, lax),
            BeforeApproval::Go
        );
        // A private package VirusTotal doesn't know: ClamAV's clean result is enough when allowed.
        let mut private = g;
        private.private = true;
        private.private_clamav_only = true;
        let mixed = [
            scan("clamav", "clean", 0, now),
            scan("virustotal", "unknown", 0, now),
        ];
        assert_eq!(
            before_auto_approval(&mixed, now, private),
            BeforeApproval::Go
        );
        assert!(hold(&mixed));
    }
}
