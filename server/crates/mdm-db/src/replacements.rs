// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device replacements (docs/contracts/v1.md §43): an admin names the device new hardware
//! replaces; enrollment links the new record to it; a background step wipes and retires the old
//! one as chosen. Status `pending → enrolled → done`, or `cancelled` / `expired`.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// What the admin chose for the old hardware (§43.3).
pub const RETIRE_OLD: &[&str] = &["wipe_now", "wipe_on_contact", "retire", "overlap"];

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Replacement {
    pub id: Uuid,
    pub old_device_id: Uuid,
    pub new_device_id: Option<Uuid>,
    pub method: String,
    pub serial: Option<String>,
    pub platform: String,
    pub retire_old: String,
    pub overlap_days: i32,
    pub token_id: Option<Uuid>,
    pub status: String,
    pub wipe_command_id: Option<Uuid>,
    pub requested_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub enrolled_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    /// Old device's hostname and serial, for lists (joined, not stored).
    #[sqlx(default)]
    pub old_hostname: Option<String>,
    #[sqlx(default)]
    pub old_serial: Option<String>,
    /// Status of the old record (joined): `retired` once it is gone.
    #[sqlx(default)]
    pub old_status: Option<String>,
    /// Old device's group (joined), for device-group scopes.
    #[sqlx(default)]
    pub old_group_id: Option<Uuid>,
}

const COLS: &str = "r.id, r.old_device_id, r.new_device_id, r.method, r.serial, r.platform, r.retire_old, r.overlap_days, r.token_id, r.status, r.wipe_command_id, r.requested_by, r.created_at, r.expires_at, r.enrolled_at, r.completed_at, d.hostname AS old_hostname, d.serial AS old_serial, d.status AS old_status, d.device_group_id AS old_group_id";
const FROM: &str = "device_replacements r JOIN devices d ON d.id = r.old_device_id";

pub struct NewReplacement<'a> {
    pub old_device_id: Uuid,
    pub method: &'a str,
    pub serial: Option<&'a str>,
    pub platform: &'a str,
    pub retire_old: &'a str,
    pub overlap_days: i32,
    pub token_id: Option<Uuid>,
    pub requested_by: &'a str,
    pub expires_at: DateTime<Utc>,
}

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewReplacement<'_>,
) -> sqlx::Result<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO device_replacements
           (id, tenant_id, old_device_id, method, serial, platform, retire_old, overlap_days, token_id, requested_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(r.old_device_id)
    .bind(r.method)
    .bind(r.serial)
    .bind(r.platform)
    .bind(r.retire_old)
    .bind(r.overlap_days)
    .bind(r.token_id)
    .bind(r.requested_by)
    .bind(r.expires_at)
    .fetch_one(conn)
    .await
}

pub async fn get(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Replacement>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM {FROM} WHERE r.tenant_id = $1 AND r.id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// The open (pending or enrolled) replacement of a device, if any.
pub async fn open_for(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    old_device_id: Uuid,
) -> sqlx::Result<Option<Replacement>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM {FROM}
          WHERE r.tenant_id = $1 AND r.old_device_id = $2 AND r.status IN ('pending', 'enrolled')"
    ))
    .bind(tenant_id)
    .bind(old_device_id)
    .fetch_optional(conn)
    .await
}

pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    status: Option<&str>,
    limit: i64,
) -> sqlx::Result<Vec<Replacement>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM {FROM}
          WHERE r.tenant_id = $1 AND ($2::text IS NULL OR r.status = $2)
          ORDER BY r.created_at DESC LIMIT $3"
    ))
    .bind(tenant_id)
    .bind(status)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// The pending replacement a new enrollment fulfils, locked: the one made with this token, or
/// else a `serial` replacement naming this platform and serial. Expired rows never match.
pub async fn take_for_enrollment(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    token_id: Uuid,
    platform: &str,
    serial: Option<&str>,
) -> sqlx::Result<Option<Replacement>> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM device_replacements
          WHERE tenant_id = $1 AND status = 'pending' AND expires_at > now()
            AND (token_id = $2
                 OR (method = 'serial' AND platform = $3 AND $4::text IS NOT NULL
                     AND lower(trim(serial)) = lower(trim($4))))
          ORDER BY (token_id = $2) DESC NULLS LAST, created_at
          LIMIT 1
          FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(token_id)
    .bind(platform)
    .bind(serial)
    .fetch_optional(&mut *conn)
    .await?;
    match id {
        Some(id) => get(conn, tenant_id, id).await,
        None => Ok(None),
    }
}

pub async fn mark_enrolled(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    new_device_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE device_replacements SET status = 'enrolled', new_device_id = $3, enrolled_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(new_device_id)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn set_wipe_command(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    command_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE device_replacements SET wipe_command_id = $3 WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(command_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Move a replacement to a final status (`done`, `cancelled`, `expired`) unless it already is.
/// Returns whether it moved.
pub async fn finish(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    status: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE device_replacements SET status = $3, completed_at = now()
          WHERE tenant_id = $1 AND id = $2 AND status IN ('pending', 'enrolled')",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(status)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Open replacements the background step looks at: pending ones (expiry) and enrolled ones
/// (wipe due, old record retired).
pub async fn open(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Replacement>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM {FROM}
          WHERE r.tenant_id = $1 AND r.status IN ('pending', 'enrolled')
          ORDER BY r.created_at"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Copy what a replacement carries over from the old record to the new one (§43.3 step 1):
/// device group and Android management mode. The device user goes through
/// `devices::inherit_primary_user` (audited by the caller).
pub async fn carry_over(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    new_id: Uuid,
    old_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE devices n SET
             device_group_id = COALESCE(o.device_group_id, n.device_group_id),
             management_mode = COALESCE(n.management_mode, o.management_mode)
           FROM devices o
          WHERE n.tenant_id = $1 AND n.id = $2 AND o.tenant_id = $1 AND o.id = $3",
    )
    .bind(tenant_id)
    .bind(new_id)
    .bind(old_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// The new record's change log gets `hardware: serial A → serial B` (§43.3 step 4), so its
/// timeline starts with where it came from.
pub async fn log_hardware_change(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    new_id: Uuid,
    old: serde_json::Value,
    new: serde_json::Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO inventory_changes
           (tenant_id, device_id, section, item, change, old_value, new_value, observed_at)
         VALUES ($1, $2, 'hardware', 'replaced', 'changed', $3, $4, now())",
    )
    .bind(tenant_id)
    .bind(new_id)
    .bind(old)
    .bind(new)
    .execute(conn)
    .await?;
    Ok(())
}
