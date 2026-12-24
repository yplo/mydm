// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Waiting devices (docs/design/waiting-devices-and-pairing-codes.md): prepared by an admin,
//! taken over by the device that enrolls with their pairing code.
//!
//! Whoever changes one touches its token first and the waiting device second, as enrollment does,
//! so a new code, a deletion and an enrollment at the same moment never block each other.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct WaitingDevice {
    pub id: Uuid,
    pub name: String,
    pub platform: String,
    /// Android: `fully_managed` or `cope_work_profile`.
    pub management_mode: Option<String>,
    pub device_group_id: Option<Uuid>,
    /// Whether that group was deleted since.
    pub group_deleted: bool,
    pub primary_user_id: Option<Uuid>,
    pub primary_user_name: Option<String>,
    /// `no_code`, `waiting`, `expired` (or its code was revoked) or `paired`.
    pub status: String,
    pub code_expires_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    pub token_id: Option<Uuid>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub paired_device_id: Option<Uuid>,
    pub paired_at: Option<DateTime<Utc>>,
}

const SELECT: &str = "SELECT w.id, w.name, w.platform, w.management_mode, w.device_group_id,
       COALESCE(g.deleted_at IS NOT NULL, false) AS group_deleted, w.primary_user_id,
       COALESCE(NULLIF(u.display_name, ''), u.username) AS primary_user_name,
       CASE WHEN w.paired_at IS NOT NULL THEN 'paired'
            WHEN t.id IS NULL THEN 'no_code'
            WHEN t.revoked_at IS NOT NULL OR t.expires_at <= now() OR t.use_count >= t.max_uses THEN 'expired'
            ELSE 'waiting' END AS status,
       t.expires_at AS code_expires_at, w.token_id, w.created_by, w.created_at,
       w.paired_device_id, w.paired_at
  FROM waiting_devices w
  LEFT JOIN enrollment_tokens t ON t.id = w.token_id
  LEFT JOIN device_groups g ON g.id = w.device_group_id
  LEFT JOIN end_users u ON u.id = w.primary_user_id
 WHERE w.tenant_id = $1 AND w.deleted_at IS NULL";

pub struct NewWaitingDevice<'a> {
    pub name: &'a str,
    pub platform: &'a str,
    pub management_mode: Option<&'a str>,
    pub device_group_id: Option<Uuid>,
    pub primary_user_id: Option<Uuid>,
    pub created_by: &'a str,
}

/// Adds one without a code.
pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    w: &NewWaitingDevice<'_>,
) -> sqlx::Result<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO waiting_devices
           (id, tenant_id, name, platform, management_mode, device_group_id, primary_user_id, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(w.name)
    .bind(w.platform)
    .bind(w.management_mode)
    .bind(w.device_group_id)
    .bind(w.primary_user_id)
    .bind(w.created_by)
    .fetch_one(conn)
    .await
}

/// Those still waiting (with `paired`, also those that became devices), newest first, limited to
/// `groups` for a caller who may only see these.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    paired: bool,
) -> sqlx::Result<Vec<WaitingDevice>> {
    sqlx::query_as(&format!(
        "{SELECT} AND ($2::uuid[] IS NULL OR w.device_group_id = ANY($2))
            AND ($3 OR w.paired_at IS NULL)
          ORDER BY w.created_at DESC, w.id DESC LIMIT 1000"
    ))
    .bind(tenant_id)
    .bind(groups)
    .bind(paired)
    .fetch_all(pool)
    .await
}

pub async fn get(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<WaitingDevice>> {
    sqlx::query_as(&format!("{SELECT} AND w.id = $2"))
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// Puts the code `new` in the place of `old`, whose token the caller has revoked in this
/// transaction. `false`: it was paired, deleted or given another code meanwhile.
pub async fn set_token(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    old: Option<Uuid>,
    new: Uuid,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE waiting_devices SET token_id = $4
          WHERE tenant_id = $1 AND id = $2 AND token_id IS NOT DISTINCT FROM $3
            AND paired_at IS NULL AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(old)
    .bind(new)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Deletes one whose code (`old`) the caller has revoked in this transaction. `false` as for
/// [`set_token`].
pub async fn delete(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    old: Option<Uuid>,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE waiting_devices SET deleted_at = now()
          WHERE tenant_id = $1 AND id = $2 AND token_id IS NOT DISTINCT FROM $3
            AND paired_at IS NULL AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(old)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// What a waiting device hands to the device that enrolled with its code.
#[derive(Debug, Clone, FromRow)]
pub struct Paired {
    pub id: Uuid,
    pub name: String,
    pub primary_user_id: Option<Uuid>,
}

/// The waiting device whose code is the token just used, now paired with `device_id`.
pub async fn pair(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    token_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<Paired>> {
    sqlx::query_as(
        "UPDATE waiting_devices SET paired_at = now(), paired_device_id = $3
          WHERE tenant_id = $1 AND token_id = $2 AND paired_at IS NULL AND deleted_at IS NULL
          RETURNING id, name, primary_user_id",
    )
    .bind(tenant_id)
    .bind(token_id)
    .bind(device_id)
    .fetch_optional(conn)
    .await
}
