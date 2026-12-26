// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The queue of packages whose icon is to be read, and the icons in their sizes
//! (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: icon queue, sizes and
//! refresh").

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// Put a stored package in the queue. `false` when it is there already or isn't kept here.
pub async fn enqueue(pool: &PgPool, tenant_id: Uuid, package: &str) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "INSERT INTO package_jobs (tenant_id, package)
         SELECT tenant_id, sha256 FROM content_blobs
          WHERE tenant_id = $1 AND sha256 = $2 AND location = 'stored'
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(package)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Queue packages to read again: those an older `reader` looked at, and those whose reading was cut
/// short more than `days` ago (0: never). Returns how many.
pub async fn enqueue_again(
    pool: &PgPool,
    tenant_id: Uuid,
    reader: i32,
    days: i64,
) -> sqlx::Result<u64> {
    let r = sqlx::query(
        "INSERT INTO package_jobs (tenant_id, package)
         SELECT i.tenant_id, i.package FROM package_icons i
           JOIN content_blobs b ON b.tenant_id = i.tenant_id AND b.sha256 = i.package
            AND b.location = 'stored'
          WHERE i.tenant_id = $1 AND i.checked_at IS NOT NULL
            AND (i.reader < $2
                 OR (i.again AND $3 > 0 AND i.checked_at < now() - make_interval(days => $3::int)))
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(reader)
    .bind(days)
    .execute(pool)
    .await?;
    Ok(r.rows_affected())
}

/// A package whose turn may have come.
#[derive(Debug, Clone, FromRow)]
pub struct Waiting {
    pub package: String,
    pub size: i64,
    pub state: String,
    pub queued_at: DateTime<Utc>,
    pub asked: bool,
}

/// The packages that may be taken now, in order: asked for by an admin, never looked at, then the
/// longest waiting. `large`: over `large_bytes`, else up to it.
pub async fn due(
    pool: &PgPool,
    tenant_id: Uuid,
    large_bytes: i64,
    large: bool,
) -> sqlx::Result<Vec<Waiting>> {
    sqlx::query_as(
        "SELECT j.package, b.size, j.state, j.queued_at, j.asked FROM package_jobs j
           JOIN content_blobs b ON b.tenant_id = j.tenant_id AND b.sha256 = j.package
           LEFT JOIN package_icons i ON i.tenant_id = j.tenant_id AND i.package = j.package
          WHERE j.tenant_id = $1 AND j.not_before <= now() AND (b.size > $2) = $3
          ORDER BY j.asked DESC, i.checked_at IS NOT NULL, j.queued_at, j.package LIMIT 50",
    )
    .bind(tenant_id)
    .bind(large_bytes)
    .bind(large)
    .fetch_all(pool)
    .await
}

/// Take a package for `minutes`; after them another server may. Returns which attempt it is
/// (1 is the first), or `None` when another server was first.
pub async fn take(
    pool: &PgPool,
    tenant_id: Uuid,
    package: &str,
    minutes: i32,
) -> sqlx::Result<Option<i32>> {
    sqlx::query_scalar(
        "UPDATE package_jobs SET state = 'reading', attempts = attempts + 1,
                not_before = now() + make_interval(mins => $3)
          WHERE tenant_id = $1 AND package = $2 AND not_before <= now() RETURNING attempts",
    )
    .bind(tenant_id)
    .bind(package)
    .bind(minutes)
    .fetch_optional(pool)
    .await
}

/// Write down why a package still waits.
pub async fn waits(pool: &PgPool, tenant_id: Uuid, package: &str, state: &str) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE package_jobs SET state = $3
          WHERE tenant_id = $1 AND package = $2 AND state <> $3 AND state <> 'reading'",
    )
    .bind(tenant_id)
    .bind(package)
    .bind(state)
    .execute(pool)
    .await?;
    Ok(())
}

/// Give a package back: storage failed, so it is tried again after `minutes`, and this attempt doesn't
/// count.
pub async fn retry(
    pool: &PgPool,
    tenant_id: Uuid,
    package: &str,
    minutes: i32,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE package_jobs SET state = 'retry', attempts = greatest(attempts - 1, 0),
                not_before = now() + make_interval(mins => $3)
          WHERE tenant_id = $1 AND package = $2",
    )
    .bind(tenant_id)
    .bind(package)
    .bind(minutes)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn done(conn: &mut PgConnection, tenant_id: Uuid, package: &str) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM package_jobs WHERE tenant_id = $1 AND package = $2")
        .bind(tenant_id)
        .bind(package)
        .execute(conn)
        .await?;
    Ok(())
}

/// An admin wants it now. `false` when it doesn't wait.
pub async fn ask(conn: &mut PgConnection, tenant_id: Uuid, package: &str) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE package_jobs SET asked = true,
                not_before = CASE WHEN state = 'reading' THEN not_before ELSE now() END
          WHERE tenant_id = $1 AND package = $2",
    )
    .bind(tenant_id)
    .bind(package)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// A package in the queue, for the console.
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Job {
    /// The package's SHA-256.
    pub package: String,
    pub filename: Option<String>,
    pub size: i64,
    /// `queued`, `busy` (the server has other work), `memory` (too little is free), `reading` or
    /// `retry` (storage failed).
    pub state: String,
    pub queued_at: DateTime<Utc>,
    pub asked: bool,
    /// Its icon was read before and is being refreshed.
    pub refresh: bool,
    /// The catalog apps it belongs to: `{id, name, platform, version}`.
    pub apps: Value,
}

/// One page of the queue in the order it is worked off, and how many there are.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    package: Option<&str>,
    app: Option<Uuid>,
    offset: i64,
    limit: i64,
) -> sqlx::Result<(Vec<Job>, i64)> {
    const OF: &str = "FROM package_jobs j
           JOIN content_blobs b ON b.tenant_id = j.tenant_id AND b.sha256 = j.package
           LEFT JOIN package_icons i ON i.tenant_id = j.tenant_id AND i.package = j.package
           CROSS JOIN LATERAL (
             SELECT coalesce(jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name,
                      'platform', p.platform, 'version', p.version) ORDER BY p.name, p.id), '[]') AS apps,
                    coalesce(array_agg(p.id), '{}') AS ids
               FROM (SELECT a.id, a.name, a.platform, coalesce(v.version_name, v.version_code::text) AS version
                       FROM app_versions v JOIN apps a ON a.tenant_id = v.tenant_id AND a.id = v.app_id
                      WHERE v.tenant_id = j.tenant_id AND v.sha256 = j.package
                     UNION
                     SELECT a.id, a.name, a.platform, u.version
                       FROM app_upstream_versions u
                       JOIN app_sources s ON s.tenant_id = u.tenant_id AND s.id = u.source_id
                       JOIN apps a ON a.tenant_id = s.tenant_id AND a.id = s.app_id
                      WHERE u.tenant_id = j.tenant_id AND u.sha256 = j.package) p) n
          WHERE j.tenant_id = $1 AND ($2::text IS NULL OR j.package = $2)
            AND ($3::uuid IS NULL OR $3 = ANY(n.ids))";
    let total = sqlx::query_scalar(&format!("SELECT count(*) {OF}"))
        .bind(tenant_id)
        .bind(package)
        .bind(app)
        .fetch_one(pool)
        .await?;
    let jobs = sqlx::query_as(&format!(
        "SELECT j.package, b.filename, b.size, j.state, j.queued_at, j.asked,
                coalesce(i.checked_at IS NOT NULL, false) AS refresh, n.apps {OF}
          ORDER BY j.state = 'reading' DESC, j.asked DESC, i.checked_at IS NOT NULL, j.queued_at,
                   j.package OFFSET $4 LIMIT $5"
    ))
    .bind(tenant_id)
    .bind(package)
    .bind(app)
    .bind(offset)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok((jobs, total))
}

/// Keep one size of an icon.
pub async fn keep_picture(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    icon: &str,
    px: i32,
    media_type: &str,
    picture: &[u8],
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO icon_pictures (tenant_id, icon, px, media_type, picture)
         SELECT tenant_id, sha256, $3, $4, $5 FROM content_blobs
          WHERE tenant_id = $1 AND sha256 = $2
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(icon)
    .bind(px)
    .bind(media_type)
    .bind(picture)
    .execute(conn)
    .await?;
    Ok(())
}

/// An icon in the smallest size of at least `px` pixels, else its largest: (px, type, picture).
pub async fn picture(
    pool: &PgPool,
    tenant_id: Uuid,
    icon: &str,
    px: i32,
) -> sqlx::Result<Option<(i32, String, Vec<u8>)>> {
    sqlx::query_as(
        "SELECT px, media_type, picture FROM icon_pictures WHERE tenant_id = $1 AND icon = $2
          ORDER BY px >= $3 DESC, CASE WHEN px >= $3 THEN px ELSE -px END LIMIT 1",
    )
    .bind(tenant_id)
    .bind(icon)
    .bind(px)
    .fetch_optional(pool)
    .await
}

/// Icons apps have from their feeds that aren't in the database yet: (icon, type, px).
pub async fn feed_icons_to_keep(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(String, String, i32)>> {
    sqlx::query_as(
        "SELECT DISTINCT ON (z.icon) z.icon, coalesce(a.icon_type, 'application/octet-stream'), z.px
           FROM apps a JOIN icon_sizes z ON z.tenant_id = a.tenant_id AND z.icon = a.icon_sha256
          WHERE a.tenant_id = $1 AND NOT EXISTS (SELECT 1 FROM icon_pictures p
                 WHERE p.tenant_id = $1 AND p.icon = z.icon)
          ORDER BY z.icon LIMIT 500",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Every icon the database holds.
pub async fn icons(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar("SELECT DISTINCT icon FROM icon_pictures WHERE tenant_id = $1 ORDER BY 1")
        .bind(tenant_id)
        .fetch_all(pool)
        .await
}
