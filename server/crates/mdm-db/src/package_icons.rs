// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons read from app packages (docs/design/console-look-and-feel-icons-and-layout.md, "Build
//! spec: app icons from packages").

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// The icon an app `a` (a row of `apps`) brings itself: its feed's, else that of its newest package
/// which has one. Uploaded versions come before versions from a feed.
macro_rules! own_icon_sql {
    () => {
        "coalesce(a.icon_sha256, (SELECT i.icon_sha256 FROM (
            SELECT v.sha256, 1 AS uploaded, v.version_code AS code, v.created_at AS since
              FROM app_versions v WHERE v.tenant_id = a.tenant_id AND v.app_id = a.id
            UNION ALL
            SELECT u.sha256, 0, 0, u.first_seen_at
              FROM app_sources s JOIN app_upstream_versions u
                ON u.tenant_id = s.tenant_id AND u.source_id = s.id
             WHERE s.tenant_id = a.tenant_id AND s.app_id = a.id) p
            JOIN package_icons i ON i.tenant_id = a.tenant_id AND i.package = p.sha256
            WHERE i.icon_sha256 IS NOT NULL
            ORDER BY p.uploaded DESC, p.code DESC, p.since DESC LIMIT 1))"
    };
}
pub(crate) use own_icon_sql;

/// The icon an app `a` shows: a sharper one in place of its own small one (`mdm-api`
/// `sharper_icons`), else its own; none when that is too small to show.
macro_rules! app_icon_sql {
    () => {
        concat!(
            "CASE WHEN a.icon_too_small THEN NULL ELSE coalesce(a.better_icon_sha256, ",
            $crate::package_icons::own_icon_sql!(),
            ") END"
        )
    };
}
pub(crate) use app_icon_sql;

/// What is known of a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Known {
    /// Nobody looked at it yet.
    No,
    /// Being read, or the server ended while it was read.
    Started,
    /// Read: its icon, if it has one.
    Read(Option<String>),
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, package: &str) -> sqlx::Result<Known> {
    let row: Option<(Option<String>, bool)> = sqlx::query_as(
        "SELECT icon_sha256, checked_at IS NOT NULL FROM package_icons
          WHERE tenant_id = $1 AND package = $2",
    )
    .bind(tenant_id)
    .bind(package)
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        None => Known::No,
        Some((_, false)) => Known::Started,
        Some((icon, true)) => Known::Read(icon),
    })
}

/// Write down that a package is about to be read, before anything in it is. `false` when it is
/// gone or already written down.
pub async fn start(pool: &PgPool, tenant_id: Uuid, package: &str) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "INSERT INTO package_icons (tenant_id, package)
         SELECT tenant_id, sha256 FROM content_blobs WHERE tenant_id = $1 AND sha256 = $2
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(package)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Take [`start`] back: the package couldn't be read now (a disk error), later it may.
pub async fn forget(pool: &PgPool, tenant_id: Uuid, package: &str) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM package_icons WHERE tenant_id = $1 AND package = $2 AND checked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(package)
    .execute(pool)
    .await?;
    Ok(())
}

/// Record what version `reader` found in a package. `again`: reading was cut short, so the refresh
/// tries again. `keep`: it could not be read, so an icon found earlier stays. `false` when the package is gone meanwhile.
pub async fn record(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    package: &str,
    icon_sha256: Option<&str>,
    reader: i32,
    again: bool,
    keep: bool,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE package_icons SET icon_sha256 = CASE WHEN $6 THEN coalesce($3, icon_sha256) ELSE $3 END,
                checked_at = now(), reader = $4, again = $5
          WHERE tenant_id = $1 AND package = $2",
    )
    .bind(tenant_id)
    .bind(package)
    .bind(icon_sha256)
    .bind(reader)
    .bind(again)
    .bind(keep)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// The newest package of each app without an icon, or with one smaller than `small` pixels, where
/// nobody looked at it yet and which isn't in the queue. Packages that aren't kept here
/// (pass-through) are left out.
pub async fn unseen(
    pool: &PgPool,
    tenant_id: Uuid,
    small: i32,
    limit: i64,
) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT DISTINCT n.sha256 FROM apps a
          CROSS JOIN LATERAL (SELECT p.sha256 FROM (
            SELECT v.sha256, 1 AS uploaded, v.version_code AS code, v.created_at AS since
              FROM app_versions v WHERE v.tenant_id = a.tenant_id AND v.app_id = a.id
            UNION ALL
            SELECT u.sha256, 0, 0, u.first_seen_at
              FROM app_sources s JOIN app_upstream_versions u
                ON u.tenant_id = s.tenant_id AND u.source_id = s.id
             WHERE s.tenant_id = a.tenant_id AND s.app_id = a.id AND u.sha256 IS NOT NULL) p
            ORDER BY p.uploaded DESC, p.code DESC, p.since DESC LIMIT 1) n
          JOIN content_blobs b ON b.tenant_id = a.tenant_id AND b.sha256 = n.sha256
           AND b.location = 'stored'
          WHERE a.tenant_id = $1 AND (a.icon_sha256 IS NULL OR EXISTS (
                SELECT 1 FROM icon_sizes z
                 WHERE z.tenant_id = a.tenant_id AND z.icon = a.icon_sha256
                   AND z.px > 0 AND z.px < $2))
            AND NOT EXISTS (SELECT 1 FROM package_icons i
                             WHERE i.tenant_id = a.tenant_id AND i.package = n.sha256)
            AND NOT EXISTS (SELECT 1 FROM package_jobs j
                             WHERE j.tenant_id = a.tenant_id AND j.package = n.sha256)
          ORDER BY 1 LIMIT $3",
    )
    .bind(tenant_id)
    .bind(small)
    .bind(limit)
    .fetch_all(pool)
    .await
}
