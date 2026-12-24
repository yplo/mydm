// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons of installed apps, as devices report them (docs/design/console-look-and-feel-icons-and-
//! layout.md, "Build spec: icons of installed apps"): what to ask a device for, what it sent, and
//! the server's own drawing of it.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// Most icons asked of a device at a time.
pub const ASK_MAX: i64 = 20;
/// Most reported icons kept.
pub const KEEP_MAX: i64 = 5_000;
/// After this many hours without the picture, another device that has it is asked.
const ASK_AGAIN_HOURS: i32 = 24;

/// The icons to ask `device_id` for: named by its app list, not here yet and not asked of another
/// device within a day.
pub async fn wanted(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Vec<String>> {
    sqlx::query(
        "UPDATE reported_icons SET asked_of = $2, asked_at = now()
          WHERE tenant_id = $1 AND state = 'wanted' AND asked_of IS DISTINCT FROM $2
            AND asked_at < now() - make_interval(hours => $3)
            AND icon IN (SELECT icon FROM device_apps WHERE device_id = $2 AND icon IS NOT NULL)",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(ASK_AGAIN_HOURS)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO reported_icons (tenant_id, icon, asked_of)
         SELECT $1, n.icon, $2
           FROM (SELECT DISTINCT icon FROM device_apps WHERE device_id = $2 AND icon IS NOT NULL) n
          WHERE NOT EXISTS (SELECT 1 FROM reported_icons r WHERE r.tenant_id = $1 AND r.icon = n.icon)
          ORDER BY n.icon
          LIMIT greatest(0, least($3, $4 - (SELECT count(*) FROM reported_icons WHERE tenant_id = $1)))
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(ASK_MAX)
    .bind(KEEP_MAX)
    .execute(&mut *conn)
    .await?;
    sqlx::query_scalar(
        "SELECT icon FROM reported_icons
          WHERE tenant_id = $1 AND state = 'wanted' AND asked_of = $2
            AND icon IN (SELECT icon FROM device_apps WHERE device_id = $2 AND icon IS NOT NULL)
          ORDER BY icon LIMIT $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(ASK_MAX)
    .fetch_all(conn)
    .await
}

/// Keep what a device sent for an icon it was asked for; `None`: it can't be a usable picture.
/// `false` when this device wasn't asked for it, or it is here already.
pub async fn receive(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    icon: &str,
    picture: Option<&[u8]>,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE reported_icons
            SET upload = $4, state = CASE WHEN $4::bytea IS NULL THEN 'unreadable' ELSE 'uploaded' END
          WHERE tenant_id = $1 AND icon = $2 AND asked_of = $3 AND state = 'wanted'",
    )
    .bind(tenant_id)
    .bind(icon)
    .bind(device_id)
    .bind(picture)
    .execute(conn)
    .await?;
    Ok(n.rows_affected() > 0)
}

/// Whether `device_id` was asked for `icon` and hasn't sent it.
pub async fn is_asked(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    icon: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM reported_icons
           WHERE tenant_id = $1 AND icon = $2 AND asked_of = $3 AND state = 'wanted')",
    )
    .bind(tenant_id)
    .bind(icon)
    .bind(device_id)
    .fetch_one(conn)
    .await
}

/// Pictures waiting to be read.
pub async fn uploads(
    pool: &PgPool,
    tenant_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<(String, Vec<u8>)>> {
    sqlx::query_as(
        "SELECT icon, upload FROM reported_icons
          WHERE tenant_id = $1 AND state = 'uploaded' AND upload IS NOT NULL
          ORDER BY asked_at, icon LIMIT $2",
    )
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// The server's drawing of an uploaded picture; `None`: it can't be read. What the device sent goes.
pub async fn record(
    pool: &PgPool,
    tenant_id: Uuid,
    icon: &str,
    png: Option<&[u8]>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE reported_icons
            SET png = $3, upload = NULL,
                state = CASE WHEN $3::bytea IS NULL THEN 'unreadable' ELSE 'ready' END
          WHERE tenant_id = $1 AND icon = $2 AND state = 'uploaded'",
    )
    .bind(tenant_id)
    .bind(icon)
    .bind(png)
    .execute(pool)
    .await?;
    Ok(())
}

/// The drawing, once there is one.
pub async fn png(pool: &PgPool, tenant_id: Uuid, icon: &str) -> sqlx::Result<Option<Vec<u8>>> {
    sqlx::query_scalar(
        "SELECT png FROM reported_icons WHERE tenant_id = $1 AND icon = $2 AND state = 'ready'",
    )
    .bind(tenant_id)
    .bind(icon)
    .fetch_optional(pool)
    .await
    .map(Option::flatten)
}

/// Nightly: note which icons devices still name and delete those none has named since `cutoff`.
pub async fn prune(
    pool: &PgPool,
    tenant_id: Uuid,
    now: DateTime<Utc>,
    cutoff: DateTime<Utc>,
) -> sqlx::Result<u64> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE reported_icons r SET named_at = $2
          WHERE r.tenant_id = $1 AND EXISTS (
            SELECT 1 FROM device_apps a JOIN devices d ON d.id = a.device_id
             WHERE a.icon = r.icon AND d.tenant_id = $1 AND d.status <> 'retired')",
    )
    .bind(tenant_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let gone = sqlx::query("DELETE FROM reported_icons WHERE tenant_id = $1 AND named_at < $2")
        .bind(tenant_id)
        .bind(cutoff)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(gone)
}
