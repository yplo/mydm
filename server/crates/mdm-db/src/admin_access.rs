// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Temporary admin rights requests (PLAN.md, "Temporary admin rights"; docs/contracts/v1.md §18).
//!
//! One row per request holds its current state; the history is in the audit log, written by the
//! callers in the same transaction. Status moves only forward:
//!
//! ```text
//! pending ──> approved ──> granted ──> removed
//!    │           │            └──────> failed
//!    │           ├──> failed / cancelled / expired
//!    ├──> denied / expired / cancelled / failed
//!    └──> granted (automatic approval on the device)
//! ```

use chrono::{DateTime, Utc};
use mdm_core::admin_access::{GrantState, Item, REQUEST_HOURS};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Request {
    pub id: Uuid,
    pub device_id: Uuid,
    pub account_id: Option<String>,
    pub account_name: String,
    pub minutes: i32,
    pub reason: Option<String>,
    pub requested_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub request_expires_at: Option<DateTime<Utc>>,
    pub status: String,
    pub approval: Option<String>,
    pub requested_by: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decision_note: Option<String>,
    pub approved_minutes: Option<i32>,
    pub command_id: Option<Uuid>,
    pub revoke_command_id: Option<Uuid>,
    pub granted_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub removed_at: Option<DateTime<Utc>>,
    pub removed_reason: Option<String>,
    pub detail: Option<String>,
    pub updated_at: DateTime<Utc>,
    /// Linux: the command queued with the request (argv, program hash, run state and result).
    pub command: Option<sqlx::types::Json<mdm_core::admin_access::QueuedCommand>>,
    /// Windows: programs started from the administrator prompt during the grant.
    #[sqlx(default)]
    pub launches: sqlx::types::Json<Vec<mdm_core::admin_access::Launch>>,
    /// What an approval must carry for the command to run ([`command_digest`]); filled on read.
    #[sqlx(skip)]
    pub command_digest: Option<String>,
    /// The device's host name, for lists.
    #[sqlx(default)]
    pub hostname: Option<String>,
    /// Two-admin approval (setting `admin_access.two_admin`): the first approval, while the
    /// request waits for a second admin.
    #[sqlx(default)]
    pub first_approved_by: Option<String>,
    #[sqlx(default)]
    pub first_approved_at: Option<DateTime<Utc>>,
    #[sqlx(default)]
    pub first_note: Option<String>,
    #[sqlx(default)]
    pub first_minutes: Option<i32>,
}

const COLS: &str = "r.id, r.device_id, r.account_id, r.account_name, r.minutes, r.reason, \
    r.requested_at, r.received_at, r.request_expires_at, r.status, r.approval, r.requested_by, r.decided_by, \
    r.decided_at, r.decision_note, r.approved_minutes, r.command_id, r.revoke_command_id, \
    r.granted_at, r.expires_at, r.removed_at, r.removed_reason, r.detail, r.updated_at, r.command, \
    r.launches, d.hostname, r.first_approved_by, r.first_approved_at, r.first_note, r.first_minutes";

fn with_digest(mut r: Request) -> Request {
    r.command_digest = r
        .command
        .as_ref()
        .map(|c| mdm_core::admin_access::command_digest(&c.0));
    r
}

/// Whether a request may move from `from` to `to` (both server statuses).
pub fn may_move(from: &str, to: &str) -> bool {
    match from {
        "pending" => matches!(
            to,
            "approved" | "denied" | "expired" | "cancelled" | "failed" | "granted"
        ),
        "approved" => matches!(to, "granted" | "failed" | "cancelled" | "expired"),
        "granted" => matches!(to, "removed" | "failed"),
        _ => false,
    }
}

/// The server status a device state maps to.
pub fn status_of(s: GrantState) -> Option<&'static str> {
    Some(match s {
        GrantState::Requested => "pending",
        GrantState::Granted => "granted",
        GrantState::Removed => "removed",
        GrantState::Denied => "denied",
        GrantState::Failed => "failed",
        GrantState::Cancelled => "cancelled",
        GrantState::Expired => "expired",
        GrantState::Unknown => return None,
    })
}

pub async fn get(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM admin_access_requests r JOIN devices d ON d.id = r.device_id
          WHERE r.tenant_id = $1 AND r.id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
    .map(|r| r.map(with_digest))
}

/// Pending requests past their `request_expires_at` (default: [`REQUEST_HOURS`] after they
/// arrived), and approved ones whose `grant_admin` command expired undelivered, become
/// `expired`. Returns them.
pub async fn expire_stale(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Vec<Request>> {
    sqlx::query_as(&format!(
        "WITH x AS (
            UPDATE admin_access_requests SET status = 'expired', updated_at = now()
             WHERE tenant_id = $1 AND (
                   (status = 'pending'
                    AND COALESCE(request_expires_at, received_at + $2 * interval '1 hour') < now())
                OR (status = 'approved' AND command_id IN (
                    SELECT id FROM device_commands
                     WHERE tenant_id = $1 AND (status = 'expired' OR
                           (status IN ('queued', 'pending') AND expires_at < now())))))
            RETURNING *)
         SELECT {COLS} FROM x r JOIN devices d ON d.id = r.device_id"
    ))
    .bind(tenant_id)
    .bind(REQUEST_HOURS as f64)
    .fetch_all(conn)
    .await
}

pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Option<Uuid>,
    open_only: bool,
    limit: i64,
) -> sqlx::Result<Vec<Request>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM admin_access_requests r JOIN devices d ON d.id = r.device_id
          WHERE r.tenant_id = $1 AND ($2::uuid IS NULL OR r.device_id = $2)
            AND (NOT $3 OR r.status IN ('pending', 'approved', 'granted'))
          ORDER BY (r.status = 'pending') DESC, r.requested_at DESC LIMIT $4"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(open_only)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map(|v| v.into_iter().map(with_digest).collect())
}

/// What [`record`] did with one reported item.
#[derive(Debug)]
pub struct Recorded {
    /// The status before (None: a new request).
    pub before: Option<String>,
    pub row: Request,
    /// The row changed.
    pub changed: bool,
    /// Programs started from the administrator prompt that are new or changed state with this
    /// report (as stored: program and hash as first reported).
    pub launches_changed: Vec<mdm_core::admin_access::Launch>,
}

/// Store what the device says about one of its requests. New requests are inserted (as
/// `pending`, or `granted` for an automatic grant); known ones move forward when the device's
/// state allows it; anything else is left as it is. Never touches another device's rows.
pub async fn record(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    i: &Item,
) -> sqlx::Result<Option<Recorded>> {
    let Some(to) = status_of(i.state) else {
        return Ok(None);
    };
    let approval = i.approval.and_then(|a| match a {
        mdm_core::admin_access::Approval::Auto => Some("auto"),
        mdm_core::admin_access::Approval::Admin => Some("admin"),
        mdm_core::admin_access::Approval::Unknown => None,
    });
    let removed_reason = i.removed_reason.map(|r| r.as_str());
    let existing: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT device_id, status FROM admin_access_requests WHERE id = $1 AND tenant_id = $2 FOR UPDATE",
    )
    .bind(i.request_id)
    .bind(tenant_id)
    .fetch_optional(&mut *conn)
    .await?;
    let before = match existing {
        Some((d, _)) if d != device_id => return Ok(None), // another device's id: ignore
        Some((_, s)) => Some(s),
        None => None,
    };
    let changed = match &before {
        None => {
            // A device can only start a request (pending) or report an automatic grant and
            // what followed it; anything else for an unknown id is ignored.
            let auto = approval == Some("auto");
            if !(to == "pending" || auto) {
                return Ok(None);
            }
            sqlx::query(
                "INSERT INTO admin_access_requests
                   (id, tenant_id, device_id, account_id, account_name, minutes, reason, requested_at,
                    status, approval, requested_by, decided_by, decided_at, approved_minutes,
                    granted_at, expires_at, removed_at, removed_reason, detail, request_expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                         CASE WHEN $10 = 'auto' THEN 'policy' END,
                         CASE WHEN $10 = 'auto' THEN now() END,
                         CASE WHEN $10 = 'auto' THEN $6 END,
                         $12, $13, $14, $15, $16,
                         -- at most a week after it arrived, whatever the device's clock says
                         -- (LEAST ignores NULL, so keep an older agent's NULL as it is)
                         CASE WHEN $17::timestamptz IS NOT NULL
                              THEN LEAST($17::timestamptz, now() + interval '7 days') END)",
            )
            .bind(i.request_id)
            .bind(tenant_id)
            .bind(device_id)
            .bind(&i.account.id)
            .bind(&i.account.name)
            .bind(i.minutes as i32)
            .bind(&i.reason)
            .bind(i.requested_at)
            .bind(to)
            .bind(approval)
            .bind(format!("device:{device_id}"))
            .bind(i.granted_at)
            .bind(i.expires_at)
            .bind(i.removed_at)
            .bind(removed_reason)
            .bind(&i.detail)
            .bind(i.request_expires_at)
            .execute(&mut *conn)
            .await?;
            true
        }
        Some(from) if from == to => {
            // Same status: only fill in what was missing (e.g. the SID of an admin grant).
            sqlx::query(
                "UPDATE admin_access_requests SET
                    account_id = COALESCE(account_id, $3),
                    granted_at = COALESCE(granted_at, $4), expires_at = COALESCE(expires_at, $5),
                    updated_at = now()
                  WHERE id = $1 AND device_id = $2",
            )
            .bind(i.request_id)
            .bind(device_id)
            .bind(&i.account.id)
            .bind(i.granted_at)
            .bind(i.expires_at)
            .execute(&mut *conn)
            .await?;
            false
        }
        Some(from) if may_move(from, to) => {
            sqlx::query(
                "UPDATE admin_access_requests SET status = $3,
                    account_id = COALESCE(account_id, $4),
                    account_name = CASE WHEN account_id IS NULL THEN $5 ELSE account_name END,
                    approval = COALESCE(approval, $6),
                    granted_at = COALESCE($7, granted_at), expires_at = COALESCE($8, expires_at),
                    removed_at = COALESCE($9, removed_at), removed_reason = COALESCE($10, removed_reason),
                    detail = COALESCE($11, detail), updated_at = now()
                  WHERE id = $1 AND device_id = $2",
            )
            .bind(i.request_id)
            .bind(device_id)
            .bind(to)
            .bind(&i.account.id)
            .bind(&i.account.name)
            .bind(approval)
            .bind(i.granted_at)
            .bind(i.expires_at)
            .bind(i.removed_at)
            .bind(removed_reason)
            .bind(&i.detail)
            .execute(&mut *conn)
            .await?;
            true
        }
        Some(_) => false,
    };
    if let Some(c) = &i.command {
        // The command text and program hash stay as first reported (an approval is bound to
        // them); later reports only bring its state and result.
        sqlx::query(
            "UPDATE admin_access_requests SET
                command = CASE WHEN command IS NULL THEN $3
                               ELSE $3 || jsonb_build_object('argv', command->'argv',
                                          'program_sha256', command->'program_sha256',
                                          'cwd', command->'cwd',
                                          'launch', COALESCE(command->'launch', 'false'::jsonb),
                                          'via', command->'via') END,
                updated_at = now()
              WHERE id = $1 AND device_id = $2",
        )
        .bind(i.request_id)
        .bind(device_id)
        .bind(sqlx::types::Json(c))
        .execute(&mut *conn)
        .await?;
    }
    let mut launches_changed = vec![];
    if !i.launches.is_empty() {
        // Like the command: program and hash as first reported, later reports bring the state.
        let have: Option<sqlx::types::Json<Vec<mdm_core::admin_access::Launch>>> =
            sqlx::query_scalar(
                "SELECT launches FROM admin_access_requests WHERE id = $1 AND device_id = $2",
            )
            .bind(i.request_id)
            .bind(device_id)
            .fetch_optional(&mut *conn)
            .await?;
        let mut list = have.map(|h| h.0).unwrap_or_default();
        for l in i.launches.iter().take(mdm_core::admin_access::MAX_LAUNCHES) {
            let room = list.len() < mdm_core::admin_access::MAX_LAUNCHES;
            match list.iter_mut().find(|x| x.id == l.id) {
                Some(x) if x.state != l.state || x.detail != l.detail => {
                    x.state = l.state;
                    x.detail = l.detail.clone();
                    x.started_at = x.started_at.or(l.started_at);
                    launches_changed.push(x.clone());
                }
                Some(_) => {}
                None if room => {
                    list.push(l.clone());
                    launches_changed.push(l.clone());
                }
                None => {}
            }
        }
        if !launches_changed.is_empty() {
            sqlx::query(
                "UPDATE admin_access_requests SET launches = $3, updated_at = now()
                  WHERE id = $1 AND device_id = $2",
            )
            .bind(i.request_id)
            .bind(device_id)
            .bind(sqlx::types::Json(&list))
            .execute(&mut *conn)
            .await?;
        }
    }
    let row = get(conn, tenant_id, i.request_id).await?;
    Ok(row.map(|row| Recorded {
        before,
        row,
        changed,
        launches_changed,
    }))
}

/// An admin's decision on a pending request. `None` when it is no longer pending.
#[allow(clippy::too_many_arguments)]
pub async fn decide(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    approve: bool,
    by: &str,
    note: Option<&str>,
    minutes: Option<i32>,
    command_id: Option<Uuid>,
) -> sqlx::Result<Option<Request>> {
    let n = sqlx::query(
        "UPDATE admin_access_requests SET status = $3, decided_by = $4, decided_at = now(),
            decision_note = $5, approved_minutes = $6, command_id = $7, approval = CASE WHEN $3 = 'approved' THEN 'admin' END,
            updated_at = now()
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(if approve { "approved" } else { "denied" })
    .bind(by)
    .bind(note)
    .bind(minutes)
    .bind(command_id)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n == 0 {
        return Ok(None);
    }
    get(conn, tenant_id, id).await
}

/// Record the first of two approvals; the request stays pending. `None` when it is no longer
/// pending or already has a first approval.
pub async fn first_approval(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    by: &str,
    note: Option<&str>,
    minutes: i32,
) -> sqlx::Result<Option<Request>> {
    let n = sqlx::query(
        "UPDATE admin_access_requests SET first_approved_by = $3, first_approved_at = now(),
            first_note = $4, first_minutes = $5, updated_at = now()
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND first_approved_by IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(by)
    .bind(note)
    .bind(minutes)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n == 0 {
        return Ok(None);
    }
    get(conn, tenant_id, id).await
}

/// An admin's own grant that waits for a second admin (two-admin approval): a pending request
/// with the first approval already recorded.
#[allow(clippy::too_many_arguments)]
pub async fn insert_pending_admin_grant(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    device_id: Uuid,
    account_name: &str,
    minutes: i32,
    reason: Option<&str>,
    by: &str,
) -> sqlx::Result<Request> {
    sqlx::query(
        "INSERT INTO admin_access_requests
           (id, tenant_id, device_id, account_name, minutes, reason, requested_at, status,
            requested_by, first_approved_by, first_approved_at, first_minutes)
         VALUES ($1, $2, $3, $4, $5, $6, now(), 'pending', $7, $7, now(), $5)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(device_id)
    .bind(account_name)
    .bind(minutes)
    .bind(reason)
    .bind(by)
    .execute(&mut *conn)
    .await?;
    Ok(get(conn, tenant_id, id).await?.expect("just inserted"))
}

/// Requests from one device still waiting, and those received in the last 24 hours (for the
/// per-device limits).
pub async fn device_counts(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<(i64, i64)> {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE status = 'pending'),
                count(*) FILTER (WHERE received_at > now() - interval '24 hours')
           FROM admin_access_requests
          WHERE tenant_id = $1 AND device_id = $2 AND requested_by = 'device:' || $2::text",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_one(conn)
    .await
}

/// A grant an admin starts from the console, without a request from the device.
#[allow(clippy::too_many_arguments)]
pub async fn insert_admin_grant(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    device_id: Uuid,
    account_name: &str,
    minutes: i32,
    reason: Option<&str>,
    by: &str,
    command_id: Uuid,
) -> sqlx::Result<Request> {
    sqlx::query(
        "INSERT INTO admin_access_requests
           (id, tenant_id, device_id, account_name, minutes, reason, requested_at, status, approval,
            requested_by, decided_by, decided_at, approved_minutes, command_id)
         VALUES ($1, $2, $3, $4, $5, $6, now(), 'approved', 'admin', $7, $7, now(), $5, $8)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(device_id)
    .bind(account_name)
    .bind(minutes)
    .bind(reason)
    .bind(by)
    .bind(command_id)
    .execute(&mut *conn)
    .await?;
    Ok(get(conn, tenant_id, id).await?.expect("just inserted"))
}

/// The device refused or failed a `grant_admin` command (its ack): close the approved request.
pub async fn fail_by_command(
    conn: &mut PgConnection,
    device_id: Uuid,
    command_id: Uuid,
    detail: &str,
) -> sqlx::Result<Option<Request>> {
    let id: Option<(Uuid, Uuid)> = sqlx::query_as(
        "UPDATE admin_access_requests SET status = 'failed', detail = $3, updated_at = now()
          WHERE device_id = $1 AND command_id = $2 AND status = 'approved'
         RETURNING id, tenant_id",
    )
    .bind(device_id)
    .bind(command_id)
    .bind(detail)
    .fetch_optional(&mut *conn)
    .await?;
    match id {
        Some((id, tenant)) => get(conn, tenant, id).await,
        None => Ok(None),
    }
}

/// Note the `revoke_admin` command sent for a request.
pub async fn set_revoke_command(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    command_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE admin_access_requests SET revoke_command_id = $3, updated_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(command_id)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_only_moves_forward() {
        assert!(may_move("pending", "approved"));
        assert!(may_move("pending", "granted"));
        assert!(may_move("approved", "granted"));
        assert!(may_move("granted", "removed"));
        assert!(!may_move("removed", "granted"));
        assert!(!may_move("denied", "granted"));
        assert!(!may_move("granted", "pending"));
        assert!(!may_move("expired", "approved"));
        assert_eq!(status_of(GrantState::Requested), Some("pending"));
        assert_eq!(status_of(GrantState::Unknown), None);
    }
}
