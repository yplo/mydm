// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Boot image downloads (table `boot_image_downloads`): a bundled Linux preset or an extra ISO,
//! queued by `mdm-api`, fetched and checked by `mdm-staging`, then added as a boot image by
//! `mdm-api` (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md,
//! "Demo mode"). A row whose `source_url` starts with [`FOLDER`] is an ISO `mdm-api` itself copies
//! from the mounted boot image folder; staging never touches those. Statuses: `queued` → `downloading` → `stored` → `added`, or `failed`.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Download {
    pub id: Uuid,
    pub preset_id: Option<String>,
    pub name: String,
    pub os_family: String,
    pub source_url: Option<String>,
    pub source_check: Option<String>,
    pub status: String,
    pub file_name: Option<String>,
    pub iso_url: Option<String>,
    pub checksums_url: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<i64>,
    pub error: Option<String>,
    pub image_id: Option<Uuid>,
    pub requested_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const COLS: &str = "id, preset_id, name, os_family, source_url, source_check, status, file_name, iso_url, checksums_url, sha256, size, error, image_id, requested_by, created_at, updated_at";

/// `source_url` prefix of ISOs from the mounted folder (`MDM_BOOT_IMAGE_DIR`): `folder:<path>`.
pub const FOLDER: &str = "folder:";

/// What to queue: a preset (`preset_id`) or an extra image (`source_url` and `source_check`).
pub struct NewDownload<'a> {
    pub preset_id: Option<&'a str>,
    pub name: &'a str,
    pub os_family: &'a str,
    pub source_url: Option<&'a str>,
    pub source_check: Option<&'a str>,
    pub requested_by: &'a str,
}

/// Queues a download. Returns `None` when the same preset or URL is already queued, downloading
/// or stored.
pub async fn queue(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    d: &NewDownload<'_>,
) -> sqlx::Result<Option<Download>> {
    sqlx::query_as(&format!(
        "INSERT INTO boot_image_downloads
             (tenant_id, preset_id, name, os_family, source_url, source_check, requested_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT DO NOTHING
         RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(d.preset_id)
    .bind(d.name)
    .bind(d.os_family)
    .bind(d.source_url)
    .bind(d.source_check)
    .bind(d.requested_by)
    .fetch_optional(conn)
    .await
}

/// Records an ISO of the mounted folder (`source_url`: [`FOLDER`] and its path) that `mdm-api`
/// copies now: `downloading` from the start, so staging never takes it. `None`: already running.
pub async fn start_folder_copy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
    os_family: &str,
    source_url: &str,
    requested_by: &str,
) -> sqlx::Result<Option<Download>> {
    sqlx::query_as(&format!(
        "INSERT INTO boot_image_downloads
             (tenant_id, name, os_family, source_url, status, requested_by)
         VALUES ($1, $2, $3, $4, 'downloading', $5)
         ON CONFLICT DO NOTHING
         RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(name)
    .bind(os_family)
    .bind(source_url)
    .bind(requested_by)
    .fetch_optional(conn)
    .await
}

/// Folder copies a previous `mdm-api` left half done, marked failed at its start so they can be
/// added again.
pub async fn fail_interrupted_copies(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE boot_image_downloads
         SET status = 'failed', error = 'the server restarted during the copy', updated_at = now()
         WHERE tenant_id = $1 AND status = 'downloading' AND source_url LIKE 'folder:%'",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?
    .rows_affected())
}

/// Every download, newest first.
pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Download>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM boot_image_downloads WHERE tenant_id = $1 ORDER BY created_at DESC"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Takes the oldest queued download for staging (or one left `downloading` for `stale_hours` by
/// a staging that stopped), marking it `downloading`.
pub async fn claim(
    pool: &PgPool,
    tenant_id: Uuid,
    stale_hours: i32,
) -> sqlx::Result<Option<Download>> {
    sqlx::query_as(&format!(
        "UPDATE boot_image_downloads SET status = 'downloading', error = NULL, updated_at = now()
         WHERE id = (
             SELECT id FROM boot_image_downloads
             WHERE tenant_id = $1
               AND coalesce(source_url, '') NOT LIKE 'folder:%'
               AND (status = 'queued'
                    OR (status = 'downloading' AND updated_at < now() - make_interval(hours => $2)))
             ORDER BY created_at
             LIMIT 1
             FOR UPDATE SKIP LOCKED)
         RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(stale_hours)
    .fetch_optional(pool)
    .await
}

/// Downloads a previous staging process left half done (it stopped or restarted), queued again
/// at the start, so they don't wait out the stale time. One staging serves a tenant.
pub async fn requeue_interrupted(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE boot_image_downloads SET status = 'queued', updated_at = now()
         WHERE tenant_id = $1 AND status = 'downloading'
           AND coalesce(source_url, '') NOT LIKE 'folder:%'",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?
    .rows_affected())
}

/// Staging found which file the download is (before fetching it).
pub async fn set_resolved(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
    file_name: &str,
    iso_url: &str,
    checksums_url: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE boot_image_downloads
         SET file_name = $3, iso_url = $4, checksums_url = $5, updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(file_name)
    .bind(iso_url)
    .bind(checksums_url)
    .execute(pool)
    .await
    .map(|_| ())
}

/// The ISO is in the content store, its hash checked.
pub async fn set_stored(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    sha256: &str,
    size: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE boot_image_downloads
         SET status = 'stored', sha256 = $3, size = $4, error = NULL, updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(sha256)
    .bind(size)
    .execute(conn)
    .await
    .map(|_| ())
}

/// The download or the image check failed; `error` says why.
pub async fn set_failed(pool: &PgPool, tenant_id: Uuid, id: Uuid, error: &str) -> sqlx::Result<()> {
    let error: String = error.chars().take(500).collect();
    sqlx::query(
        "UPDATE boot_image_downloads SET status = 'failed', error = $3, updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(error)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Stored downloads waiting to become boot images.
pub async fn stored(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Download>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM boot_image_downloads
         WHERE tenant_id = $1 AND status = 'stored' ORDER BY created_at"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// The stored download is now boot image `image_id`.
pub async fn set_added(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    image_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE boot_image_downloads SET status = 'added', image_id = $3, updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(image_id)
    .execute(conn)
    .await
    .map(|_| ())
}
