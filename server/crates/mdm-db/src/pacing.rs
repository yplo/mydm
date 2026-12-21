// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Download pacing per device group (docs/design/scalability-device-side-decisions-queues-and-server-pools.md,
//! "Build spec: download pacing per group"): a group's own number of downloads at once. The
//! counting itself is in memory, in `mdm-device`.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// The group's own number; `None`: it follows the server setting.
pub async fn group(pool: &PgPool, tenant_id: Uuid, group_id: Uuid) -> sqlx::Result<Option<i32>> {
    sqlx::query_scalar(
        "SELECT downloads_at_once FROM group_pacing WHERE tenant_id = $1 AND device_group_id = $2",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_optional(pool)
    .await
}

/// A device's group and that group's own number.
pub async fn for_device(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<(Option<Uuid>, Option<i32>)> {
    Ok(sqlx::query_as(
        "SELECT d.device_group_id, p.downloads_at_once
           FROM devices d
           LEFT JOIN group_pacing p
             ON p.tenant_id = d.tenant_id AND p.device_group_id = d.device_group_id
          WHERE d.tenant_id = $1 AND d.id = $2",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

/// Set the group's own number, or remove it (`None`).
pub async fn set(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    downloads_at_once: Option<i32>,
    actor: &str,
) -> sqlx::Result<()> {
    match downloads_at_once {
        Some(n) => {
            sqlx::query(
                "INSERT INTO group_pacing (tenant_id, device_group_id, downloads_at_once, updated_by)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, device_group_id) DO UPDATE
                    SET downloads_at_once = $3, updated_by = $4, updated_at = now()",
            )
            .bind(tenant_id)
            .bind(group_id)
            .bind(n)
            .bind(actor)
            .execute(conn)
            .await?;
        }
        None => {
            sqlx::query("DELETE FROM group_pacing WHERE tenant_id = $1 AND device_group_id = $2")
                .bind(tenant_id)
                .bind(group_id)
                .execute(conn)
                .await?;
        }
    }
    Ok(())
}
