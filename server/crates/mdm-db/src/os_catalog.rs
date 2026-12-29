// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Downloading the Windows update catalog (table `os_catalog_sync`, one row per tenant;
//! docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading the catalog"). An admin or
//! the schedule queues a run, `mdm-staging` downloads and checks the file, `mdm-api` imports it.
//! Statuses: `idle` → `queued` → `downloading` → `verifying` → `downloaded` → `importing` →
//! `idle`, with `last_result` saying how the run ended.

use crate::settings::Values;
use chrono::{DateTime, Duration, Utc};
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// `NOTIFY` channel that wakes staging when an admin starts a run.
pub const CHANNEL: &str = "mdm_os_catalog";

/// An import that hasn't reported for this long belongs to a server that stopped.
const IMPORT_STALE_SECS: f64 = 180.0;

#[derive(Debug, Clone, Default, FromRow)]
pub struct Sync {
    pub status: String,
    pub started_by: Option<String>,
    pub requested_by: Option<String>,
    pub requested_at: Option<DateTime<Utc>>,
    pub progress_done: Option<i64>,
    pub progress_total: Option<i64>,
    pub download_sha256: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub size: Option<i64>,
    pub signer: Option<String>,
    pub signed_at: Option<DateTime<Utc>>,
    pub imported_sha256: Option<String>,
    pub imported_etag: Option<String>,
    pub imported_last_modified: Option<String>,
    pub imported_size: Option<i64>,
    pub last_result: Option<String>,
    pub last_error: Option<String>,
    pub last_finished_at: Option<DateTime<Utc>>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_updates: Option<i32>,
    pub failures: i32,
    pub staging_seen_at: Option<DateTime<Utc>>,
}

const COLS: &str =
    "status, started_by, requested_by, requested_at, progress_done, progress_total, \
    download_sha256, etag, last_modified, size, signer, signed_at, imported_sha256, imported_etag, \
    imported_last_modified, imported_size, last_result, last_error, last_finished_at, \
    last_success_at, last_updates, failures, staging_seen_at";

/// The tenant's row; an idle one when nothing ran yet.
pub async fn get(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Sync> {
    Ok(sqlx::query_as(&format!(
        "SELECT {COLS} FROM os_catalog_sync WHERE tenant_id = $1"
    ))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or_else(|| Sync {
        status: "idle".into(),
        ..Default::default()
    }))
}

/// Queue a run. `false` when one is queued or running already.
pub async fn queue(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    started_by: &str,
    actor: &str,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "INSERT INTO os_catalog_sync AS s (tenant_id, status, started_by, requested_by, requested_at)
         VALUES ($1, 'queued', $2, $3, now())
         ON CONFLICT (tenant_id) DO UPDATE SET status = 'queued', started_by = EXCLUDED.started_by,
             requested_by = EXCLUDED.requested_by, requested_at = now(), progress_done = NULL,
             progress_total = NULL, updated_at = now()
         WHERE s.status = 'idle'",
    )
    .bind(tenant_id)
    .bind(started_by)
    .bind(actor)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query("SELECT pg_notify($1, '')")
        .bind(CHANNEL)
        .execute(conn)
        .await?;
    Ok(n > 0)
}

/// What the schedule needs besides the settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, FromRow)]
pub struct Facts {
    /// When a catalog was last imported, by hand or not.
    pub last_import: Option<DateTime<Utc>>,
    /// An active Windows device is enrolled.
    pub windows_devices: bool,
}

pub async fn facts(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Facts> {
    sqlx::query_as(
        "SELECT (SELECT max(imported_at) FROM os_update_catalogs WHERE tenant_id = $1) AS last_import,
                EXISTS (SELECT 1 FROM devices WHERE tenant_id = $1 AND platform = 'windows'
                         AND status = 'active') AS windows_devices",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
}

/// When the schedule runs next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextRun {
    /// Only by hand (`os_catalog.mode`).
    ByHand,
    /// Not at all: PCs use the organization's own WSUS server (`settings::own_wsus`).
    OwnWsus,
    /// On a schedule, but nothing here needs the catalog yet: no Windows device and no import.
    NoWindowsDevice,
    /// Not before this time (now or earlier: at staging's next look).
    At(DateTime<Utc>),
}

/// The next scheduled run: the interval after the last success (or import by hand), or after a
/// failure an hour later, doubling up to a day.
pub fn next_run(s: &Sync, f: &Facts, values: &Values, now: DateTime<Utc>) -> NextRun {
    if crate::settings::own_wsus(values) {
        return NextRun::OwnWsus;
    }
    if values.str("os_catalog.mode") != "automatic" {
        return NextRun::ByHand;
    }
    if !f.windows_devices && f.last_import.is_none() {
        return NextRun::NoWindowsDevice;
    }
    if let (true, Some(t)) = (s.failures > 0, s.last_finished_at) {
        // An import by hand since the failure counts as the success.
        if f.last_import.is_none_or(|i| i <= t) {
            let hours = 1i64 << (s.failures - 1).clamp(0, 5);
            return NextRun::At(t + Duration::hours(hours.min(24)));
        }
    }
    let days = values.int("os_catalog.interval_days").max(1);
    NextRun::At(
        s.last_success_at
            .max(f.last_import)
            .map_or(now, |t| t + Duration::days(days)),
    )
}

/// Staging looked at the row (once a minute).
pub async fn staging_seen(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO os_catalog_sync (tenant_id, staging_seen_at) VALUES ($1, now())
         ON CONFLICT (tenant_id) DO UPDATE SET staging_seen_at = now()",
    )
    .bind(tenant_id)
    .execute(pool)
    .await
    .map(|_| ())
}

/// A run a previous staging process left half done starts again (and goes on with its part of
/// the file). One staging serves a tenant.
pub async fn requeue_interrupted(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE os_catalog_sync SET status = 'queued', updated_at = now()
         WHERE tenant_id = $1 AND status IN ('downloading', 'verifying')",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}

/// Staging takes the queued run. `false` when there is none.
pub async fn claim(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE os_catalog_sync SET status = 'downloading', progress_done = NULL,
             progress_total = NULL, updated_at = now()
         WHERE tenant_id = $1 AND status = 'queued'",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}

pub async fn progress(
    pool: &PgPool,
    tenant_id: Uuid,
    done: i64,
    total: Option<i64>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE os_catalog_sync SET progress_done = $2, progress_total = $3, updated_at = now()
         WHERE tenant_id = $1 AND status IN ('downloading', 'importing')",
    )
    .bind(tenant_id)
    .bind(done)
    .bind(total)
    .execute(pool)
    .await
    .map(|_| ())
}

/// The file is there; staging checks its signature.
pub async fn verifying(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE os_catalog_sync SET status = 'verifying', progress_done = NULL,
             progress_total = NULL, updated_at = now()
         WHERE tenant_id = $1 AND status = 'downloading'",
    )
    .bind(tenant_id)
    .execute(pool)
    .await
    .map(|_| ())
}

/// The downloaded file as staging checked and stored it.
pub struct Downloaded<'a> {
    pub sha256: &'a str,
    pub etag: Option<&'a str>,
    pub last_modified: Option<&'a str>,
    pub size: i64,
    pub signer: &'a str,
    pub signed_at: Option<DateTime<Utc>>,
}

/// The file is in the content store: `mdm-api` imports it.
pub async fn downloaded(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    d: &Downloaded<'_>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE os_catalog_sync SET status = 'downloaded', download_sha256 = $2, etag = $3,
             last_modified = $4, size = $5, signer = $6, signed_at = $7, updated_at = now()
         WHERE tenant_id = $1 AND status = 'verifying'",
    )
    .bind(tenant_id)
    .bind(d.sha256)
    .bind(d.etag)
    .bind(d.last_modified)
    .bind(d.size)
    .bind(d.signer)
    .bind(d.signed_at)
    .execute(conn)
    .await
    .map(|_| ())
}

/// `mdm-api` takes the downloaded file, or an import another server process left behind.
pub async fn claim_import(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<Sync>> {
    sqlx::query_as(&format!(
        "UPDATE os_catalog_sync SET status = 'importing', progress_done = NULL,
             progress_total = NULL, updated_at = now()
         WHERE tenant_id = $1 AND (status = 'downloaded'
            OR (status = 'importing' AND updated_at < now() - make_interval(secs => $2)))
         RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(IMPORT_STALE_SECS)
    .fetch_optional(pool)
    .await
}

/// The run ended with a new catalog: it is the one to compare with from now on.
pub async fn imported(conn: &mut PgConnection, tenant_id: Uuid, updates: i32) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE os_catalog_sync SET status = 'idle', last_result = 'imported', last_error = NULL,
             last_updates = $2, last_finished_at = now(), last_success_at = now(), failures = 0,
             imported_sha256 = download_sha256, imported_etag = etag,
             imported_last_modified = last_modified, imported_size = size, download_sha256 = NULL,
             progress_done = NULL, progress_total = NULL, updated_at = now()
         WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .bind(updates)
    .execute(conn)
    .await
    .map(|_| ())
}

/// The run found the catalog that is imported already. `d`: its description, when the file had
/// to be downloaded to find that out.
pub async fn unchanged(
    pool: &PgPool,
    tenant_id: Uuid,
    d: Option<&Downloaded<'_>>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE os_catalog_sync SET status = 'idle', last_result = 'unchanged', last_error = NULL,
             last_finished_at = now(), last_success_at = now(), failures = 0,
             imported_sha256 = coalesce($2, imported_sha256),
             imported_etag = CASE WHEN $2 IS NULL THEN imported_etag ELSE $3 END,
             imported_last_modified = CASE WHEN $2 IS NULL THEN imported_last_modified ELSE $4 END,
             imported_size = coalesce($5, imported_size), signer = coalesce($6, signer),
             signed_at = CASE WHEN $2 IS NULL THEN signed_at ELSE $7 END, download_sha256 = NULL,
             progress_done = NULL, progress_total = NULL, updated_at = now()
         WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .bind(d.map(|d| d.sha256))
    .bind(d.and_then(|d| d.etag))
    .bind(d.and_then(|d| d.last_modified))
    .bind(d.map(|d| d.size))
    .bind(d.map(|d| d.signer))
    .bind(d.and_then(|d| d.signed_at))
    .execute(pool)
    .await
    .map(|_| ())
}

/// The run failed; `error` says why, in the admin's words.
pub async fn failed(pool: &PgPool, tenant_id: Uuid, error: &str) -> sqlx::Result<()> {
    let error: String = error.chars().take(500).collect();
    sqlx::query(
        "UPDATE os_catalog_sync SET status = 'idle', last_result = 'failed', last_error = $2,
             last_finished_at = now(), failures = failures + 1, download_sha256 = NULL,
             progress_done = NULL, progress_total = NULL, updated_at = now()
         WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .bind(error)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Files of the newest `os_catalog.keep_files` catalogs.
pub async fn kept_catalogs(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<String>> {
    let keep = crate::settings::load(pool, tenant_id)
        .await?
        .int("os_catalog.keep_files")
        .max(1);
    sqlx::query_scalar(
        "SELECT lower(sha256) FROM os_update_catalogs WHERE tenant_id = $1
          ORDER BY imported_at DESC LIMIT $2",
    )
    .bind(tenant_id)
    .bind(keep)
    .fetch_all(pool)
    .await
}

/// Catalog files `created_by` stored that are older than the kept ones and still there.
pub async fn old_files(
    pool: &PgPool,
    tenant_id: Uuid,
    created_by: &str,
) -> sqlx::Result<Vec<crate::cleanup::Blob>> {
    let kept = kept_catalogs(pool, tenant_id).await?;
    sqlx::query_as(
        "SELECT b.sha256, b.size, b.media_type, b.filename, b.created_at
           FROM os_update_catalogs c
           JOIN content_blobs b ON b.tenant_id = c.tenant_id AND b.sha256 = c.sha256
          WHERE c.tenant_id = $1 AND b.created_by = $2 AND b.sha256 <> ALL($3)",
    )
    .bind(tenant_id)
    .bind(created_by)
    .bind(&kept)
    .fetch_all(pool)
    .await
}

/// A policy version some live group has.
#[derive(Debug, Clone, FromRow)]
pub struct InUse {
    pub policy_id: Uuid,
    pub name: String,
    pub version: i64,
    pub envelope: serde_json::Value,
    /// The stack it was resolved from; none for a plain policy.
    pub stack: Option<serde_json::Value>,
    /// It is the policy's newest version.
    pub newest: bool,
    /// Someone has unpublished changes of the policy.
    pub has_draft: bool,
    /// The groups, by name; the two lists go together.
    pub group_ids: Vec<Uuid>,
    pub group_names: Vec<String>,
}

/// Every assigned version of the policies that aren't deleted, for the caller to look for update
/// catalogs in (they are inside the signed payloads).
pub async fn versions_in_use(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Vec<InUse>> {
    sqlx::query_as(
        "WITH used AS (
             SELECT a.policy_id, a.version, array_agg(g.id ORDER BY g.name, g.id) AS group_ids,
                    array_agg(g.name ORDER BY g.name, g.id) AS group_names
               FROM group_policy_assignments a
               JOIN device_groups g ON g.tenant_id = a.tenant_id AND g.id = a.group_id
                    AND g.deleted_at IS NULL
              WHERE a.tenant_id = $1 GROUP BY a.policy_id, a.version)
         SELECT v.policy_id, p.name, v.version, v.envelope, v.stack,
                v.version = (SELECT max(w.version) FROM policy_versions w
                              WHERE w.tenant_id = v.tenant_id AND w.policy_id = v.policy_id) AS newest,
                EXISTS (SELECT 1 FROM policy_drafts d WHERE d.tenant_id = v.tenant_id
                         AND d.policy_id = v.policy_id) AS has_draft,
                u.group_ids, u.group_names
           FROM used u
           JOIN policy_versions v ON v.tenant_id = $1 AND v.policy_id = u.policy_id
                AND v.version = u.version
           JOIN policies p ON p.tenant_id = v.tenant_id AND p.id = v.policy_id
          WHERE p.deleted_at IS NULL
          ORDER BY p.name, v.policy_id, v.version DESC",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Stored;

    fn values(mode: &str, days: i64) -> Values {
        let row = |key: &str, value| Stored {
            key: key.into(),
            value: Some(value),
            secret_sealed: None,
            version: 1,
            updated_by: "test".into(),
            updated_at: Utc::now(),
        };
        Values::from_rows(vec![
            row("os_catalog.mode", serde_json::json!(mode)),
            row("os_catalog.interval_days", serde_json::json!(days)),
        ])
    }

    #[test]
    fn next_run_follows_success_failure_and_imports_by_hand() {
        let now = Utc::now();
        let ago = |h| Some(now - Duration::hours(h));
        let windows = Facts {
            last_import: None,
            windows_devices: true,
        };
        let auto = values("automatic", 7);
        let idle = Sync::default();
        assert_eq!(
            next_run(&idle, &windows, &values("manual", 7), now),
            NextRun::ByHand
        );
        assert_eq!(
            next_run(&idle, &Facts::default(), &auto, now),
            NextRun::NoWindowsDevice
        );
        assert_eq!(next_run(&idle, &windows, &auto, now), NextRun::At(now));

        // After a success, the interval; an import by hand counts too.
        let done = Sync {
            last_success_at: ago(48),
            last_finished_at: ago(48),
            ..Default::default()
        };
        let at = |t: Option<DateTime<Utc>>, h| NextRun::At(t.unwrap() + Duration::hours(h));
        assert_eq!(next_run(&done, &windows, &auto, now), at(ago(48), 7 * 24));
        let by_hand = Facts {
            last_import: ago(1),
            ..windows
        };
        assert_eq!(next_run(&done, &by_hand, &auto, now), at(ago(1), 7 * 24));

        // After failures, an hour doubling up to a day.
        for (failures, hours) in [(1, 1), (2, 2), (5, 16), (6, 24), (40, 24)] {
            let failed = Sync {
                failures,
                last_finished_at: ago(3),
                ..done.clone()
            };
            assert_eq!(next_run(&failed, &windows, &auto, now), at(ago(3), hours));
            assert_eq!(next_run(&failed, &by_hand, &auto, now), at(ago(1), 7 * 24));
        }
    }
}
