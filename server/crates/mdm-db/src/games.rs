// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Games across the fleet, read from the inventory section `games`
//! (docs/design/games-inventory.md). A device without the section, or one that turned reporting
//! off, doesn't report; it is never counted as having no games.

use serde::Serialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// Most folders listed per game.
const MAX_PATHS: i32 = 20;

#[derive(Debug, Clone, Default)]
pub struct GameFilter<'a> {
    /// Device groups the caller may see; `None` = all.
    pub scope: Option<&'a [Uuid]>,
    pub group: Option<Uuid>,
    pub platform: Option<&'a str>,
    pub launcher: Option<&'a str>,
    pub q: Option<&'a str>,
}

/// One game with how many devices have it.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct GameRow {
    pub platform: String,
    pub launcher: String,
    pub id: String,
    pub name: String,
    pub app_key: Option<String>,
    pub devices: i64,
    /// The folders it is in, the first 20; `~` stands for a person's home folder.
    pub paths: Vec<String>,
    #[serde(skip)]
    pub total: i64,
}

/// The games of the fleet, the most common first.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &GameFilter<'_>,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<GameRow>> {
    sqlx::query_as(
        "WITH g AS (
            SELECT d.platform, d.id AS device_id, x.launcher, x.id, x.name, x.path, x.app_key
              FROM device_inventory i JOIN devices d ON d.id = i.device_id
             CROSS JOIN LATERAL jsonb_to_recordset(i.data->'games')
                        AS x(launcher text, id text, name text, path text, app_key text)
             WHERE d.tenant_id = $1 AND i.section = 'games' AND d.status <> 'retired'
               AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
               AND ($3::uuid IS NULL OR d.device_group_id = $3)
               AND ($4::text IS NULL OR d.platform = $4)
               AND ($5::text IS NULL OR x.launcher = $5)
               AND ($6::text IS NULL OR x.name ILIKE '%' || $6 || '%')
         )
         SELECT platform, launcher, id, max(name) AS name, max(app_key) AS app_key,
                count(DISTINCT device_id) AS devices,
                coalesce((array_agg(DISTINCT path) FILTER (WHERE path IS NOT NULL))[1:$7], '{}') AS paths,
                count(*) OVER () AS total
           FROM g GROUP BY platform, launcher, id
          ORDER BY devices DESC, name, platform, launcher, id
          LIMIT $8 OFFSET $9",
    )
    .bind(tenant_id)
    .bind(f.scope)
    .bind(f.group)
    .bind(f.platform)
    .bind(f.launcher)
    .bind(f.q)
    .bind(MAX_PATHS)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
}

/// How many devices report games at all.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct GameCoverage {
    pub devices: i64,
    pub reporting: i64,
}

pub async fn coverage(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &GameFilter<'_>,
) -> sqlx::Result<GameCoverage> {
    sqlx::query_as(
        "SELECT count(*) AS devices,
                count(*) FILTER (WHERE i.data IS NOT NULL AND NOT coalesce((i.data->>'off')::boolean, false)) AS reporting
           FROM devices d LEFT JOIN device_inventory i ON i.device_id = d.id AND i.section = 'games'
          WHERE d.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR d.device_group_id = $3)
            AND ($4::text IS NULL OR d.platform = $4)",
    )
    .bind(tenant_id)
    .bind(f.scope)
    .bind(f.group)
    .bind(f.platform)
    .fetch_one(pool)
    .await
}

/// A launcher found on devices, and on how many its list could not be read.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct LauncherRow {
    pub platform: String,
    pub id: String,
    /// Its entry in the app list, to block it by.
    pub app_key: Option<String>,
    pub devices: i64,
    pub unreadable: i64,
}

pub async fn launchers(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &GameFilter<'_>,
) -> sqlx::Result<Vec<LauncherRow>> {
    sqlx::query_as(
        "SELECT d.platform, x.id, max(x.app_key) AS app_key, count(*) AS devices,
                count(*) FILTER (WHERE x.state IS DISTINCT FROM 'read') AS unreadable
           FROM device_inventory i JOIN devices d ON d.id = i.device_id
          CROSS JOIN LATERAL jsonb_to_recordset(i.data->'launchers') AS x(id text, state text, app_key text)
          WHERE d.tenant_id = $1 AND i.section = 'games' AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR d.device_group_id = $3)
            AND ($4::text IS NULL OR d.platform = $4)
          GROUP BY d.platform, x.id ORDER BY devices DESC, d.platform, x.id",
    )
    .bind(tenant_id)
    .bind(f.scope)
    .bind(f.group)
    .bind(f.platform)
    .fetch_all(pool)
    .await
}

/// A device that has a game.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct GameDevice {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub path: Option<String>,
    pub size_bytes: Option<i64>,
}

pub async fn devices_with(
    pool: &PgPool,
    tenant_id: Uuid,
    scope: Option<&[Uuid]>,
    platform: &str,
    launcher: &str,
    id: &str,
) -> sqlx::Result<Vec<GameDevice>> {
    sqlx::query_as(
        "SELECT d.id AS device_id, d.hostname, d.platform, x.path,
                least(x.size_bytes, 9223372036854775807)::bigint AS size_bytes
           FROM device_inventory i JOIN devices d ON d.id = i.device_id
          CROSS JOIN LATERAL jsonb_to_recordset(i.data->'games')
                     AS x(launcher text, id text, path text, size_bytes numeric)
          WHERE d.tenant_id = $1 AND i.section = 'games' AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND d.platform = $3 AND x.launcher = $4 AND x.id = $5
          ORDER BY d.hostname, d.id LIMIT 1000",
    )
    .bind(tenant_id)
    .bind(scope)
    .bind(platform)
    .bind(launcher)
    .bind(id)
    .fetch_all(pool)
    .await
}
