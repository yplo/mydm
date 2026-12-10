// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remote password resets (docs/contracts/v1.md §40): who asked, who approved, and what the device
//! made of it. Never the password.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Reset {
    pub id: Uuid,
    pub device_id: Uuid,
    /// `None`: an Android device's passcode.
    pub account: Option<String>,
    pub is_admin: bool,
    pub reason: String,
    pub reset_factors: bool,
    /// As stored, or `lapsed` (not approved or not sent in time) and `not_delivered` (the device
    /// didn't come online before the command expired).
    pub status: String,
    pub requested_by: String,
    pub requested_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub command_id: Option<Uuid>,
    pub sent_at: Option<DateTime<Utc>>,
    pub set_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub detail: Option<String>,
}

const COLS: &str = "id, device_id, account, is_admin, reason, reset_factors,
    CASE WHEN status IN ('awaiting_approval', 'approved') AND expires_at <= now() THEN 'lapsed'
         WHEN status = 'sent' AND EXISTS (SELECT 1 FROM device_commands c
              WHERE c.id = command_id AND c.status IN ('queued', 'pending', 'expired')
                AND c.expires_at <= now()) THEN 'not_delivered'
         ELSE status END AS status,
    requested_by, requested_at, expires_at, decided_by, decided_at, command_id, sent_at, set_at,
    finished_at, detail";

pub struct New<'a> {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub account: Option<&'a str>,
    pub is_admin: bool,
    pub reason: &'a str,
    pub reset_factors: bool,
    pub requested_by: &'a str,
    /// Set: it waits for a second admin this long.
    pub approval_until: Option<DateTime<Utc>>,
}

/// A new request: waiting for approval, or `approved` at once (the caller sends it next).
pub async fn insert(conn: &mut PgConnection, n: &New<'_>) -> sqlx::Result<Reset> {
    sqlx::query_as(&format!(
        "INSERT INTO password_resets (id, tenant_id, device_id, account, is_admin, reason,
                                      reset_factors, requested_by, status, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                 CASE WHEN $9::timestamptz IS NULL THEN 'approved' ELSE 'awaiting_approval' END, $9)
         RETURNING {COLS}"
    ))
    .bind(n.id)
    .bind(n.tenant_id)
    .bind(n.device_id)
    .bind(n.account)
    .bind(n.is_admin)
    .bind(n.reason)
    .bind(n.reset_factors)
    .bind(n.requested_by)
    .bind(n.approval_until)
    .fetch_one(conn)
    .await
}

/// One reset of the device, locked for the caller's transaction.
pub async fn lock(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Reset>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM password_resets
          WHERE tenant_id = $1 AND device_id = $2 AND id = $3 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<Reset>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM password_resets WHERE tenant_id = $1 AND device_id = $2
          ORDER BY requested_at DESC, id DESC LIMIT $3"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// A second admin's decision; an approval must be used within `valid`.
pub async fn decide(
    conn: &mut PgConnection,
    id: Uuid,
    approve: bool,
    by: &str,
    valid: Duration,
) -> sqlx::Result<Option<Reset>> {
    sqlx::query_as(&format!(
        "UPDATE password_resets
            SET status = CASE WHEN $2 THEN 'approved' ELSE 'denied' END, decided_by = $3,
                decided_at = now(), expires_at = CASE WHEN $2 THEN now() + $4 END
          WHERE id = $1 AND status = 'awaiting_approval' AND expires_at > now()
          RETURNING {COLS}"
    ))
    .bind(id)
    .bind(approve)
    .bind(by)
    .bind(valid)
    .fetch_optional(conn)
    .await
}

/// The command is in the outbox. Earlier resets of the same account still under way are replaced:
/// the newest password is the one that counts.
pub async fn sent(
    conn: &mut PgConnection,
    r: &Reset,
    command_id: Uuid,
) -> sqlx::Result<Option<Reset>> {
    sqlx::query(
        "UPDATE password_resets SET status = 'replaced', finished_at = now()
          WHERE device_id = $1 AND lower(account) IS NOT DISTINCT FROM lower($2) AND id <> $3
            AND status IN ('sent', 'set')",
    )
    .bind(r.device_id)
    .bind(&r.account)
    .bind(r.id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "UPDATE password_resets SET status = 'sent', command_id = $2, sent_at = now(), expires_at = NULL
          WHERE id = $1 AND status = 'approved' RETURNING {COLS}"
    ))
    .bind(r.id)
    .bind(command_id)
    .fetch_optional(conn)
    .await
}

/// The device answered the command.
pub async fn answered(
    conn: &mut PgConnection,
    device_id: Uuid,
    command_id: Uuid,
    ok: bool,
    detail: Option<&str>,
) -> sqlx::Result<Option<Reset>> {
    sqlx::query_as(&format!(
        "UPDATE password_resets
            SET status = CASE WHEN $3 THEN 'set' ELSE 'failed' END, detail = $4,
                set_at = CASE WHEN $3 THEN now() END, finished_at = CASE WHEN $3 THEN NULL ELSE now() END
          WHERE command_id = $1 AND device_id = $2 AND status = 'sent' RETURNING {COLS}"
    ))
    .bind(command_id)
    .bind(device_id)
    .bind(ok)
    .bind(detail)
    .fetch_optional(conn)
    .await
}

/// The person changed the temporary password (`changed`), or it ran out (`expired`).
pub async fn finished(
    conn: &mut PgConnection,
    device_id: Uuid,
    id: Uuid,
    status: &str,
    at: DateTime<Utc>,
) -> sqlx::Result<Option<Reset>> {
    sqlx::query_as(&format!(
        "UPDATE password_resets SET status = $3, finished_at = $4
          WHERE id = $1 AND device_id = $2 AND status IN ('sent', 'set') RETURNING {COLS}"
    ))
    .bind(id)
    .bind(device_id)
    .bind(status)
    .bind(at)
    .fetch_optional(conn)
    .await
}
