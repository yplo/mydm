// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Erased Windows and Linux devices (docs/contracts/v1.md §53): what a device can do, when its
//! erase began, and whether it called in again afterwards.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Erase {
    pub command_id: Uuid,
    pub how: String,
    pub started_at: DateTime<Utc>,
    /// The device called in again: the erase didn't finish.
    pub back_at: Option<DateTime<Utc>>,
}

/// A device may still finish its round after it said it starts; later than this it is back.
const SETTLE_MINUTES: i32 = 10;

/// The device's `mdm` inventory section, which says whether it can be erased.
pub async fn mdm_section(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<serde_json::Value> {
    Ok(sqlx::query_scalar(
        "SELECT i.data FROM device_inventory i JOIN devices d ON d.id = i.device_id
          WHERE d.tenant_id = $1 AND i.device_id = $2 AND i.section = 'mdm'",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, device_id: Uuid) -> sqlx::Result<Option<Erase>> {
    sqlx::query_as(
        "SELECT command_id, how, started_at, back_at FROM device_erases
          WHERE tenant_id = $1 AND device_id = $2",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await
}

/// The erase is about to begin (again, when the device repeats the call).
pub async fn started(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    command_id: Uuid,
    how: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO device_erases (device_id, tenant_id, command_id, how) VALUES ($1, $2, $3, $4)
         ON CONFLICT (device_id) DO UPDATE
            SET command_id = $3, how = $4, started_at = now(), back_at = NULL",
    )
    .bind(device_id)
    .bind(tenant_id)
    .bind(command_id)
    .bind(how)
    .execute(conn)
    .await?;
    Ok(())
}

/// Params of an open `wipe` command of this device: not expired and not answered.
pub async fn open_wipe(
    conn: &mut PgConnection,
    device_id: Uuid,
    command_id: Uuid,
) -> sqlx::Result<Option<serde_json::Value>> {
    sqlx::query_scalar(
        "SELECT params FROM device_commands
          WHERE id = $1 AND device_id = $2 AND type = 'wipe' AND status IN ('queued', 'pending')
            AND expires_at > now()",
    )
    .bind(command_id)
    .bind(device_id)
    .fetch_optional(conn)
    .await
}

/// A certificate this server once gave a device that is being erased called in: the device is
/// still there. Marked the first time only; returns the tenant and device then. The certificate
/// is revoked and stays refused.
pub async fn came_back(pool: &PgPool, cert_sha256: &str) -> sqlx::Result<Option<(Uuid, Uuid)>> {
    sqlx::query_as(
        "UPDATE device_erases e SET back_at = now()
           FROM issued_certs c, devices d
          WHERE c.sha256 = $1 AND c.device_id = e.device_id AND c.tenant_id = e.tenant_id
            AND d.id = e.device_id AND d.status = 'retired'
            AND e.back_at IS NULL AND e.started_at < now() - make_interval(mins => $2)
          RETURNING e.tenant_id, e.device_id",
    )
    .bind(cert_sha256)
    .bind(SETTLE_MINUTES)
    .fetch_optional(pool)
    .await
}
