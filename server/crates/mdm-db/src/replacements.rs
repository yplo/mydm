// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device replacements (docs/contracts/v1.md §43): an admin names the device new hardware
//! replaces; enrollment links the new record to it; a background step wipes and retires the old
//! one as chosen. Status `pending → enrolled → done`, or `cancelled` / `expired`. With the setting
//! `devices.replace_approval` on it starts as `waiting_approval`: a second admin makes it
//! `approved` or `denied`, and starting it makes it `pending`.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// What the admin chose for the old hardware (§43.3).
pub const RETIRE_OLD: &[&str] = &["wipe_now", "wipe_on_contact", "retire", "overlap"];

/// A replacement (`r`) of a live device (`d`) that waits for a second admin.
pub const WAITING_SQL: &str =
    "d.status <> 'retired' AND r.status = 'waiting_approval' AND r.expires_at > now()";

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
    /// Boot profile the old Linux computer is reinstalled with (§53).
    pub erase_profile_id: Option<Uuid>,
    pub status: String,
    pub wipe_command_id: Option<Uuid>,
    pub requested_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub enrolled_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    /// How long the token or the serial waits once the replacement starts.
    pub wait_hours: i32,
    /// The second admin who approved or denied it, where one had to.
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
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

const COLS: &str = "r.id, r.old_device_id, r.new_device_id, r.method, r.serial, r.platform, r.retire_old, r.overlap_days, r.token_id, r.erase_profile_id, r.status, r.wipe_command_id, r.requested_by, r.created_at, r.expires_at, r.enrolled_at, r.completed_at, r.wait_hours, r.decided_by, r.decided_at, d.hostname AS old_hostname, d.serial AS old_serial, d.status AS old_status, d.device_group_id AS old_group_id";
const FROM: &str = "device_replacements r JOIN devices d ON d.id = r.old_device_id";

pub struct NewReplacement<'a> {
    pub old_device_id: Uuid,
    pub method: &'a str,
    pub serial: Option<&'a str>,
    pub platform: &'a str,
    pub retire_old: &'a str,
    pub overlap_days: i32,
    pub token_id: Option<Uuid>,
    pub erase_profile_id: Option<Uuid>,
    pub requested_by: &'a str,
    pub expires_at: DateTime<Utc>,
    pub wait_hours: i32,
    /// `pending`, or `waiting_approval` when a second admin has to approve it first.
    pub status: &'a str,
}

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewReplacement<'_>,
) -> sqlx::Result<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO device_replacements
           (id, tenant_id, old_device_id, method, serial, platform, retire_old, overlap_days, token_id, requested_by, expires_at, wait_hours, status, erase_profile_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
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
    .bind(r.wait_hours)
    .bind(r.status)
    .bind(r.erase_profile_id)
    .fetch_one(conn)
    .await
}

/// The second admin's answer to a waiting request; an approved one waits `wait_hours` again to be
/// started. Returns whether it was still waiting.
pub async fn decide(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    approve: bool,
    by: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE device_replacements
            SET status = CASE WHEN $3 THEN 'approved' ELSE 'denied' END,
                decided_by = $4, decided_at = now(),
                expires_at = CASE WHEN $3 THEN now() + wait_hours * interval '1 hour' ELSE expires_at END,
                completed_at = CASE WHEN $3 THEN NULL ELSE now() END
          WHERE tenant_id = $1 AND id = $2 AND status = 'waiting_approval' AND expires_at > now()",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(approve)
    .bind(by)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Start an approved replacement: it waits for its hardware from now on. Returns whether it was
/// still approved (two admins starting it at once: one gets it).
pub async fn start(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    token_id: Option<Uuid>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE device_replacements
            SET status = 'pending', token_id = $3, expires_at = now() + wait_hours * interval '1 hour'
          WHERE tenant_id = $1 AND id = $2 AND status = 'approved' AND expires_at > now()",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(token_id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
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

/// The replacement of a device that is under way (asked for, waiting or enrolled), if any.
pub async fn open_for(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    old_device_id: Uuid,
) -> sqlx::Result<Option<Replacement>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM {FROM}
          WHERE r.tenant_id = $1 AND r.old_device_id = $2 AND r.status IN ('waiting_approval', 'approved', 'pending', 'enrolled')"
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
          WHERE tenant_id = $1 AND id = $2 AND status IN ('waiting_approval', 'approved', 'pending', 'enrolled')",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(status)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Open replacements the background step looks at: those not enrolled yet (expiry) and enrolled ones
/// (wipe due, old record retired).
pub async fn open(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Replacement>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM {FROM}
          WHERE r.tenant_id = $1 AND r.status IN ('waiting_approval', 'approved', 'pending', 'enrolled')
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
