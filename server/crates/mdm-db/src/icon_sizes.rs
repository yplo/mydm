// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How large the apps' icons are, and what an app shows instead of a small one
//! (docs/design/console-look-and-feel-icons-and-layout.md, "Build spec: sharper icons").

use crate::package_icons::own_icon_sql;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// Icons of catalog apps and their packages that weren't measured yet.
pub async fn unmeasured(pool: &PgPool, tenant_id: Uuid, limit: i64) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT i.icon FROM (
            SELECT icon_sha256 AS icon FROM apps WHERE tenant_id = $1
            UNION SELECT icon_sha256 FROM package_icons WHERE tenant_id = $1) i
           JOIN content_blobs b ON b.tenant_id = $1 AND b.sha256 = i.icon AND b.location = 'stored'
          WHERE NOT EXISTS (SELECT 1 FROM icon_sizes z WHERE z.tenant_id = $1 AND z.icon = i.icon
                                AND z.solid IS NOT NULL)
          ORDER BY 1 LIMIT $2",
    )
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Record an icon's shorter side (0 = not known) and whether it is on a solid background. Nothing
/// happens when it is gone meanwhile.
pub async fn record(
    pool: &PgPool,
    tenant_id: Uuid,
    icon: &str,
    px: i32,
    solid: bool,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO icon_sizes (tenant_id, icon, px, solid)
         SELECT tenant_id, sha256, $3, $4 FROM content_blobs WHERE tenant_id = $1 AND sha256 = $2
         ON CONFLICT (tenant_id, icon) DO UPDATE SET px = EXCLUDED.px, solid = EXCLUDED.solid",
    )
    .bind(tenant_id)
    .bind(icon)
    .bind(px)
    .bind(solid)
    .execute(pool)
    .await?;
    Ok(())
}

/// What an app has and what it shows now.
#[derive(Debug, Clone, FromRow)]
pub struct AppIcon {
    pub id: Uuid,
    /// Its own icon (feed, else newest package) with its measured size; 0 = not known.
    pub own: Option<String>,
    pub own_type: String,
    pub own_px: Option<i32>,
    /// Whether it is on a solid background.
    pub own_solid: bool,
    pub platform: String,
    pub identifier: String,
    pub better_icon_sha256: Option<String>,
    pub icon_too_small: bool,
    /// The bundled icon it shows (`mdm-api` `substitute_icons`), by key.
    pub substitute_icon: Option<String>,
}

pub async fn apps(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<AppIcon>> {
    sqlx::query_as(concat!(
        "SELECT x.*, z.px AS own_px, coalesce(z.solid, false) AS own_solid
           FROM (SELECT a.id, a.platform, a.identifier, ",
        own_icon_sql!(),
        " AS own, CASE WHEN a.icon_sha256 IS NULL THEN 'image/png'
                  ELSE coalesce(a.icon_type, 'application/octet-stream') END AS own_type,
            a.better_icon_sha256, a.icon_too_small, a.substitute_icon
           FROM apps a WHERE a.tenant_id = $1) x
           LEFT JOIN icon_sizes z ON z.tenant_id = $1 AND z.icon = x.own"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// The best icon (PNG) among the packages of each of these apps: (app, icon, px, on a solid
/// background). A sharp one with a transparent background goes first, then the largest; of several
/// as large the newest package's.
pub async fn from_packages(
    pool: &PgPool,
    tenant_id: Uuid,
    apps: &[Uuid],
    sharp: i32,
) -> sqlx::Result<Vec<(Uuid, String, i32, bool)>> {
    sqlx::query_as(
        "SELECT DISTINCT ON (p.app_id) p.app_id, i.icon_sha256, z.px,
                coalesce(z.solid, false) FROM (
            SELECT v.app_id, v.sha256, v.created_at AS since FROM app_versions v
             WHERE v.tenant_id = $1 AND v.app_id = ANY($2)
            UNION ALL
            SELECT s.app_id, u.sha256, u.first_seen_at
              FROM app_sources s JOIN app_upstream_versions u
                ON u.tenant_id = s.tenant_id AND u.source_id = s.id
             WHERE s.tenant_id = $1 AND s.app_id = ANY($2)) p
           JOIN package_icons i ON i.tenant_id = $1 AND i.package = p.sha256
           JOIN icon_sizes z ON z.tenant_id = $1 AND z.icon = i.icon_sha256
          ORDER BY p.app_id, (z.px >= $3 AND NOT coalesce(z.solid, false)) DESC, z.px DESC, p.since DESC",
    )
    .bind(tenant_id)
    .bind(apps)
    .bind(sharp)
    .fetch_all(pool)
    .await
}

/// What an app shows instead of its own icon: a better one (with its media type; `substitute`: the
/// bundled one it is), or none at all.
pub async fn set_shown(
    pool: &PgPool,
    tenant_id: Uuid,
    app_id: Uuid,
    better: Option<(&str, &str)>,
    substitute: Option<&str>,
    too_small: bool,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE apps SET better_icon_sha256 = $3, better_icon_type = $4, icon_too_small = $5,
                substitute_icon = $6
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(app_id)
    .bind(better.map(|b| b.0))
    .bind(better.map(|b| b.1))
    .bind(too_small)
    .bind(substitute)
    .execute(pool)
    .await?;
    Ok(())
}
