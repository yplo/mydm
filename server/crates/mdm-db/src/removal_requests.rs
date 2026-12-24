// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal requests (docs/design/removal-requests.md): `unenroll_requests`. A device has at most
//! one open request (`pending` or `approved`). `pending` becomes `withdrawn`, `declined`,
//! `approved` or, when the device leaves in another way, `closed`; `approved` becomes `cancelled`,
//! `completed` or `failed`. Every other state is final, except that a device which ran a cancelled
//! command anyway turns `cancelled` into `completed`.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Request {
    pub id: Uuid,
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub management_mode: Option<String>,
    /// The device's assigned person.
    pub owner: Option<String>,
    pub user_name: Option<String>,
    pub reason: Option<String>,
    pub state: String,
    pub automatic: bool,
    pub notice_secs: i32,
    pub note: Option<String>,
    pub options: Option<Value>,
    pub command_id: Option<Uuid>,
    pub requested_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decided_by: Option<String>,
    pub finished_at: Option<DateTime<Utc>>,
}

const SELECT: &str = "SELECT r.id, r.device_id, d.hostname, d.platform, d.management_mode,
    (SELECT coalesce(nullif(u.display_name, ''), u.username) FROM end_users u
      WHERE u.tenant_id = d.tenant_id AND u.id = d.primary_user_id) AS owner,
    r.user_name, r.reason, r.state, r.automatic, r.notice_secs, r.note, r.options, r.command_id,
    r.requested_at, r.decided_at, r.decided_by, r.finished_at
    FROM unenroll_requests r JOIN devices d ON d.id = r.device_id";

pub struct New<'a> {
    pub device_id: Uuid,
    pub user_name: Option<&'a str>,
    pub reason: &'a str,
    pub automatic: bool,
    pub notice_secs: i32,
}

/// Record a request; `None` when the device has an open one already.
pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &New<'_>,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "INSERT INTO unenroll_requests (id, tenant_id, device_id, user_name, reason, automatic, notice_secs)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (tenant_id, device_id) WHERE state IN ('pending', 'approved') DO NOTHING
         RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(r.device_id)
    .bind(r.user_name)
    .bind(r.reason)
    .bind(r.automatic)
    .bind(r.notice_secs)
    .fetch_optional(conn)
    .await
}

/// The device's newest request.
pub async fn latest(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(&format!(
        "{SELECT} WHERE r.tenant_id = $1 AND r.device_id = $2
          ORDER BY r.requested_at DESC, r.id DESC LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(conn)
    .await
}

/// One request, locked for a decision.
pub async fn get(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(&format!(
        "{SELECT} WHERE r.tenant_id = $1 AND r.id = $2 FOR UPDATE OF r"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

#[derive(Default)]
pub struct Filter<'a> {
    pub state: Option<&'a str>,
    pub device_id: Option<Uuid>,
    /// Device groups the caller may see (`None`: all).
    pub groups: Option<&'a [Uuid]>,
    pub limit: i64,
    pub offset: i64,
}

/// Requests, newest first, and how many match.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &Filter<'_>,
) -> sqlx::Result<(Vec<Request>, i64)> {
    const COND: &str = "r.tenant_id = $1 AND ($2::text IS NULL OR r.state = $2)
          AND ($3::uuid IS NULL OR r.device_id = $3)
          AND ($4::uuid[] IS NULL OR d.device_group_id = ANY($4))";
    let rows = sqlx::query_as(&format!(
        "{SELECT} WHERE {COND} ORDER BY r.requested_at DESC, r.id DESC LIMIT $5 OFFSET $6"
    ))
    .bind(tenant_id)
    .bind(f.state)
    .bind(f.device_id)
    .bind(f.groups)
    .bind(f.limit)
    .bind(f.offset)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM unenroll_requests r JOIN devices d ON d.id = r.device_id WHERE {COND}"
    ))
    .bind(tenant_id)
    .bind(f.state)
    .bind(f.device_id)
    .bind(f.groups)
    .fetch_one(pool)
    .await?;
    Ok((rows, total))
}

/// Pending requests the server approves by itself.
pub async fn automatic_pending(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM unenroll_requests WHERE tenant_id = $1 AND state = 'pending' AND automatic
          ORDER BY requested_at LIMIT 200",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// The person takes a pending request back. Returns its ID.
pub async fn withdraw(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "UPDATE unenroll_requests SET state = 'withdrawn', finished_at = now()
          WHERE tenant_id = $1 AND device_id = $2 AND state = 'pending' RETURNING id",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(conn)
    .await
}

pub async fn approve(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    by: &str,
    note: Option<&str>,
    options: &Value,
    command_id: Uuid,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE unenroll_requests SET state = 'approved', decided_at = now(), decided_by = $3,
                note = $4, options = $5, command_id = $6
          WHERE tenant_id = $1 AND id = $2 AND state = 'pending'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(by)
    .bind(note)
    .bind(options)
    .bind(command_id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

pub async fn decline(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    by: &str,
    note: Option<&str>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE unenroll_requests SET state = 'declined', decided_at = now(), decided_by = $3,
                note = $4, finished_at = now()
          WHERE tenant_id = $1 AND id = $2 AND state = 'pending'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(by)
    .bind(note)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Take an approval back and stop handing out its command. `false` when the device ran it first.
pub async fn cancel(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    let command: Option<Uuid> = sqlx::query_scalar(
        "UPDATE unenroll_requests SET state = 'cancelled', finished_at = now()
          WHERE tenant_id = $1 AND id = $2 AND state = 'approved' RETURNING command_id",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?
    .flatten();
    let Some(command) = command else {
        return Ok(false);
    };
    sqlx::query(
        "UPDATE device_commands SET status = 'expired', result_detail = 'cancelled', result_at = now()
          WHERE tenant_id = $1 AND id = $2 AND status IN ('queued', 'pending')",
    )
    .bind(tenant_id)
    .bind(command)
    .execute(conn)
    .await?;
    Ok(true)
}

/// A device reports the command of a cancelled request done: it had the command before the admin
/// took the approval back. Marks the request completed; `false` for any other command.
pub async fn ran_cancelled(
    conn: &mut PgConnection,
    device_id: Uuid,
    command_id: Uuid,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE unenroll_requests SET state = 'completed', finished_at = now()
          WHERE device_id = $1 AND command_id = $2 AND state = 'cancelled'",
    )
    .bind(device_id)
    .bind(command_id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Approved requests whose command failed or ran out become `failed`, so an open request never
/// blocks a new one for ever. Returns (request, device) of each.
pub async fn fail_ended(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(Uuid, Uuid)>> {
    sqlx::query_as(
        "UPDATE unenroll_requests r SET state = 'failed', finished_at = now()
           FROM device_commands c
          WHERE r.tenant_id = $1 AND r.state = 'approved' AND c.id = r.command_id
            AND (c.status IN ('failed', 'rejected', 'unsupported', 'unknown', 'expired')
                 OR (c.status IN ('queued', 'pending') AND c.expires_at <= now()))
         RETURNING r.id, r.device_id",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}

/// The device left management: an approved request is completed, a pending one closed.
pub async fn device_left(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE unenroll_requests
            SET state = CASE WHEN state = 'approved' THEN 'completed' ELSE 'closed' END,
                finished_at = now()
          WHERE device_id = $1 AND state IN ('pending', 'approved')",
    )
    .bind(device_id)
    .execute(conn)
    .await
    .map(|_| ())
}
