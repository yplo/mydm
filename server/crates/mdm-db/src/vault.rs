// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Credential vault storage (PLAN.md, "Credential vault: rotating device admin accounts").
//!
//! `device_credentials` holds one row per managed account (current state, rollback flag, pending
//! rotation requests); `credential_versions` holds every escrowed version. Versions are never
//! deleted here; their status moves `pending → applied | failed | uncertain`.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Account {
    pub device_id: Uuid,
    pub account: String,
    pub current_counter: Option<i64>,
    pub state: String,
    pub reported_counter: Option<i64>,
    #[serde(skip)]
    pub reported_epoch: Option<String>,
    pub reported_at: Option<DateTime<Utc>>,
    pub grace_hours: i32,
    pub rollback_detected_at: Option<DateTime<Utc>>,
    pub rollback_counter: Option<i64>,
    pub rotate_requested_at: Option<DateTime<Utc>>,
    pub rotate_requested_by: Option<String>,
    pub rotate_after: Option<DateTime<Utc>>,
    pub last_viewed_at: Option<DateTime<Utc>>,
    pub last_viewed_by: Option<String>,
    pub rotated_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub checked_out_by: Option<String>,
    pub checked_out_at: Option<DateTime<Utc>>,
    pub checked_out_until: Option<DateTime<Utc>>,
    /// BitLocker accounts: where the volume is mounted (`C:`).
    pub label: Option<String>,
}

const ACOLS: &str =
    "device_id, account, current_counter, state, reported_counter, reported_epoch, \
    reported_at, grace_hours, rollback_detected_at, rollback_counter, rotate_requested_at, \
    rotate_requested_by, rotate_after, last_viewed_at, last_viewed_by, rotated_at, created_at, \
    checked_out_by, checked_out_at, checked_out_until, label";

/// A version without its sealed secret (for lists).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Version {
    pub id: Uuid,
    pub account: String,
    pub counter: i64,
    #[serde(skip)]
    pub epoch: String,
    pub vault_kid: String,
    pub status: String,
    pub reason: String,
    pub boot_id: Option<String>,
    pub detail: Option<String>,
    pub created_at: DateTime<Utc>,
    pub applied_at: Option<DateTime<Utc>>,
    /// BitLocker accounts: the recovery key ID (protector GUID).
    pub key_id: Option<String>,
}

const VCOLS: &str =
    "id, account, counter, epoch, vault_kid, status, reason, boot_id, detail, created_at, applied_at, key_id";

/// The account row, created on first sight. Locks it for the rest of the transaction, so two
/// escrows or reports for the same account are serialised.
pub async fn lock_account(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
) -> sqlx::Result<Account> {
    sqlx::query(
        "INSERT INTO device_credentials (tenant_id, device_id, account) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "SELECT {ACOLS} FROM device_credentials
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .fetch_one(conn)
    .await
}

pub async fn accounts(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Vec<Account>> {
    sqlx::query_as(&format!(
        "SELECT {ACOLS} FROM device_credentials WHERE tenant_id = $1 AND device_id = $2 ORDER BY account"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .fetch_all(pool)
    .await
}

pub async fn get_account(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
) -> sqlx::Result<Option<Account>> {
    sqlx::query_as(&format!(
        "SELECT {ACOLS} FROM device_credentials WHERE tenant_id = $1 AND device_id = $2 AND account = $3"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .fetch_optional(pool)
    .await
}

/// Versions of one account, newest first.
pub async fn versions(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
) -> sqlx::Result<Vec<Version>> {
    sqlx::query_as(&format!(
        "SELECT {VCOLS} FROM credential_versions
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3 ORDER BY counter DESC"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .fetch_all(conn)
    .await
}

/// Every version of a device, newest first (console list).
pub async fn device_versions(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<Version>> {
    sqlx::query_as(&format!(
        "SELECT {VCOLS} FROM credential_versions
          WHERE tenant_id = $1 AND device_id = $2 ORDER BY account, counter DESC LIMIT $3"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// One version with its sealed item and key id.
pub async fn sealed(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    counter: i64,
) -> sqlx::Result<Option<(Version, Value)>> {
    let v: Option<Version> = sqlx::query_as(&format!(
        "SELECT {VCOLS} FROM credential_versions
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3 AND counter = $4"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(counter)
    .fetch_optional(pool)
    .await?;
    let Some(v) = v else { return Ok(None) };
    let s: Value = sqlx::query_scalar("SELECT sealed FROM credential_versions WHERE id = $1")
        .bind(v.id)
        .fetch_one(pool)
        .await?;
    Ok(Some((v, s)))
}

pub struct NewVersion<'a> {
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub account: &'a str,
    pub epoch: &'a str,
    pub vault_kid: &'a str,
    pub sealed: &'a Value,
    pub reason: &'a str,
    pub boot_id: Option<&'a str>,
    pub key_id: Option<&'a str>,
}

/// Store the next version as `pending`, with the next free counter (never reused). Any version
/// still pending becomes `uncertain`: its rotation was interrupted. The account must be locked.
pub async fn insert_version(conn: &mut PgConnection, v: &NewVersion<'_>) -> sqlx::Result<i64> {
    sqlx::query(
        "UPDATE credential_versions SET status = 'uncertain'
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3 AND status = 'pending'",
    )
    .bind(v.tenant_id)
    .bind(v.device_id)
    .bind(v.account)
    .execute(&mut *conn)
    .await?;
    let counter: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(counter), 0) + 1 FROM credential_versions
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3",
    )
    .bind(v.tenant_id)
    .bind(v.device_id)
    .bind(v.account)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO credential_versions
           (id, tenant_id, device_id, account, counter, epoch, vault_kid, sealed, reason, boot_id,
            key_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(Uuid::now_v7())
    .bind(v.tenant_id)
    .bind(v.device_id)
    .bind(v.account)
    .bind(counter)
    .bind(v.epoch)
    .bind(v.vault_kid)
    .bind(v.sealed)
    .bind(v.reason)
    .bind(v.boot_id)
    .bind(v.key_id)
    .execute(conn)
    .await?;
    Ok(counter)
}

/// Mark a version set on the account: it becomes current, the account is `ok`, and rotation
/// requests and view grace periods end. Returns false if there is no such pending/uncertain version.
pub async fn mark_applied(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    counter: i64,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE credential_versions SET status = 'applied', applied_at = COALESCE(applied_at, now())
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3 AND counter = $4
            AND status IN ('pending', 'uncertain', 'applied')",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(counter)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n == 0 {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE device_credentials SET current_counter = $4, state = 'ok', rotated_at = now(),
                rotate_requested_at = NULL, rotate_requested_by = NULL, rotate_after = NULL,
                checked_out_by = NULL, checked_out_at = NULL, checked_out_until = NULL
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3
            AND (current_counter IS NULL OR current_counter < $4)",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(counter)
    .execute(conn)
    .await?;
    Ok(true)
}

/// BitLocker: record the recovery key ID Windows gave a version once it was added.
pub async fn set_key_id(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    counter: i64,
    key_id: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE credential_versions SET key_id = $5
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3 AND counter = $4",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(counter)
    .bind(key_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// BitLocker: where the volume is mounted, as last reported.
pub async fn set_label(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    label: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE device_credentials SET label = $4
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3 AND label IS DISTINCT FROM $4",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(label)
    .execute(conn)
    .await?;
    Ok(())
}

/// A recovery key found by its ID (no secret): what the helpdesk needs to pick the right device
/// and version when a user reads the key ID off the BitLocker recovery screen.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct KeyMatch {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub serial: Option<String>,
    pub device_status: String,
    pub device_group_id: Option<Uuid>,
    pub account: String,
    pub label: Option<String>,
    pub counter: i64,
    pub key_id: String,
    pub status: String,
    pub current: bool,
    pub created_at: DateTime<Utc>,
    pub applied_at: Option<DateTime<Utc>>,
}

/// Recovery keys whose ID starts with `prefix` (upper case hex and dashes, braces stripped; the
/// recovery screen shows the first 8 characters), newest first.
pub async fn find_keys(
    pool: &PgPool,
    tenant_id: Uuid,
    prefix: &str,
    limit: i64,
) -> sqlx::Result<Vec<KeyMatch>> {
    sqlx::query_as(
        "SELECT v.device_id, d.hostname, d.serial, d.status AS device_status, d.device_group_id,
                v.account, c.label, v.counter, v.key_id, v.status,
                COALESCE(c.current_counter = v.counter, false) AS current, v.created_at, v.applied_at
           FROM credential_versions v
           JOIN device_credentials c
             ON c.tenant_id = v.tenant_id AND c.device_id = v.device_id AND c.account = v.account
           JOIN devices d ON d.id = v.device_id AND d.tenant_id = v.tenant_id
          WHERE v.tenant_id = $1 AND v.key_id LIKE '{' || $2 || '%'
          ORDER BY v.created_at DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(prefix)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// The device could not set a version: it was never applied; the current one stays.
pub async fn mark_failed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    counter: i64,
    detail: Option<&str>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE credential_versions SET status = 'failed', detail = $5
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3 AND counter = $4
            AND status IN ('pending', 'uncertain')",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(counter)
    .bind(detail)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Record what the device reported, and the account state the server derived from it.
#[allow(clippy::too_many_arguments)]
pub async fn record_report(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    counter: Option<i64>,
    epoch: Option<&str>,
    grace_hours: i32,
    state: &str,
    rollback_counter: Option<i64>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE device_credentials SET reported_counter = $4, reported_epoch = $5, reported_at = now(),
                grace_hours = $6, state = $7,
                rollback_counter = CASE WHEN $7 = 'rollback' THEN $8 ELSE rollback_counter END,
                rollback_detected_at = CASE WHEN $7 = 'rollback' AND state <> 'rollback' THEN now()
                                            ELSE rollback_detected_at END
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(counter)
    .bind(epoch)
    .bind(grace_hours)
    .bind(state)
    .bind(rollback_counter)
    .execute(conn)
    .await?;
    Ok(())
}

/// Ask for a rotation at the device's next round.
pub async fn request_rotation(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    by: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE device_credentials SET rotate_requested_at = now(), rotate_requested_by = $4
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(by)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Record a view; viewing the current version schedules its rotation after the grace period.
pub async fn record_view(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    by: &str,
    current: bool,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE device_credentials SET last_viewed_at = now(), last_viewed_by = $4,
                rotate_after = CASE WHEN $5 THEN COALESCE(rotate_after, now() + make_interval(hours => grace_hours))
                                    ELSE rotate_after END
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(by)
    .bind(current)
    .execute(conn)
    .await?;
    Ok(())
}

/// Every stored version sealed to `kid` (for re-sealing when the vault key rolls).
pub async fn sealed_with_kid(
    pool: &PgPool,
    tenant_id: Uuid,
    kid: &str,
    limit: i64,
) -> sqlx::Result<Vec<(Uuid, Uuid, String, Value)>> {
    sqlx::query_as(
        "SELECT id, device_id, account, sealed FROM credential_versions
          WHERE tenant_id = $1 AND vault_kid = $2 ORDER BY id LIMIT $3",
    )
    .bind(tenant_id)
    .bind(kid)
    .bind(limit)
    .fetch_all(pool)
    .await
}

pub async fn replace_sealed(
    conn: &mut PgConnection,
    id: Uuid,
    old_kid: &str,
    new_kid: &str,
    sealed: &Value,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE credential_versions SET vault_kid = $3, sealed = $4 WHERE id = $1 AND vault_kid = $2",
    )
    .bind(id)
    .bind(old_kid)
    .bind(new_kid)
    .bind(sealed)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Prune one account's history (PLAN.md: "pruned by count and age; pruning is audited"). Deletes
/// only versions older than `keep_days` that are below the current version, are not the version a
/// restored device was last seen holding, and are not among the `keep_min` newest. Returns the
/// deleted counters. The account must be locked.
pub async fn prune(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    keep_days: i32,
    keep_min: i64,
) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar(
        "DELETE FROM credential_versions v
          USING device_credentials a
          WHERE v.tenant_id = $1 AND v.device_id = $2 AND v.account = $3
            AND a.tenant_id = v.tenant_id AND a.device_id = v.device_id AND a.account = v.account
            AND a.current_counter IS NOT NULL AND v.counter < a.current_counter
            AND v.counter IS DISTINCT FROM a.rollback_counter
            AND v.created_at < now() - make_interval(days => $4)
            AND v.counter NOT IN (
                SELECT counter FROM credential_versions
                 WHERE tenant_id = $1 AND device_id = $2 AND account = $3
                 ORDER BY counter DESC LIMIT $5)
          RETURNING v.counter",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(keep_days)
    .bind(keep_min)
    .fetch_all(conn)
    .await
}

/// Test helper and admin tooling: move a version's creation time (e.g. to exercise pruning).
pub async fn backdate(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    days: i32,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE credential_versions SET created_at = created_at - make_interval(days => $4)
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(days)
    .execute(conn)
    .await?;
    Ok(())
}

// ---- four-eyes view requests ----

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ViewRequest {
    pub id: Uuid,
    pub device_id: Uuid,
    pub account: String,
    pub counter: Option<i64>,
    pub reason: String,
    pub requested_by: String,
    pub requested_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub status: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub used_at: Option<DateTime<Utc>>,
    /// The device's name, in lists (`requests`); absent where a query doesn't read it.
    #[sqlx(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

const RCOLS: &str =
    "id, device_id, account, counter, reason, requested_by, requested_at, expires_at, \
    status, decided_by, decided_at, used_at";

#[allow(clippy::too_many_arguments)]
pub async fn create_request(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    counter: Option<i64>,
    reason: &str,
    by: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<ViewRequest> {
    sqlx::query_as(&format!(
        "INSERT INTO credential_requests (id, tenant_id, device_id, account, counter, reason, requested_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {RCOLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(counter)
    .bind(reason)
    .bind(by)
    .bind(expires_at)
    .fetch_one(conn)
    .await
}

/// Requests, newest first; `device_id` and `open` (pending or approved, not expired) filter.
pub async fn requests(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Option<Uuid>,
    open: bool,
    groups: Option<&[Uuid]>,
    limit: i64,
) -> sqlx::Result<Vec<ViewRequest>> {
    let cols = RCOLS
        .split(", ")
        .map(|c| format!("r.{}", c.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    sqlx::query_as(&format!(
        "SELECT {cols}, d.hostname FROM credential_requests r JOIN devices d ON d.id = r.device_id
          WHERE r.tenant_id = $1 AND ($2::uuid IS NULL OR r.device_id = $2)
            AND (NOT $3 OR (r.status IN ('pending', 'approved') AND r.expires_at > now()))
            AND ($5::uuid[] IS NULL OR d.device_group_id = ANY($5))
          ORDER BY r.requested_at DESC LIMIT $4"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(open)
    .bind(limit)
    .bind(groups)
    .fetch_all(pool)
    .await
}

pub async fn get_request(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<ViewRequest>> {
    sqlx::query_as(&format!(
        "SELECT {RCOLS} FROM credential_requests WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Approve or deny a pending, unexpired request. An approval is good for `valid` from now.
pub async fn decide(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    approve: bool,
    by: &str,
    valid: chrono::Duration,
) -> sqlx::Result<Option<ViewRequest>> {
    sqlx::query_as(&format!(
        "UPDATE credential_requests
            SET status = CASE WHEN $3 THEN 'approved' ELSE 'denied' END, decided_by = $4, decided_at = now(),
                expires_at = CASE WHEN $3 THEN now() + $5 ELSE expires_at END
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND expires_at > now()
          RETURNING {RCOLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(approve)
    .bind(by)
    .bind(valid)
    .fetch_optional(conn)
    .await
}

pub async fn use_request(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE credential_requests SET status = 'used', used_at = now() WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

// ---- checkout ----

/// Check the current password out to `by` until `until`: it is rotated then (or at check-in),
/// whatever the view grace period says.
pub async fn checkout(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    by: &str,
    until: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE device_credentials SET checked_out_by = $4, checked_out_at = now(),
                checked_out_until = $5, rotate_after = $5
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(by)
    .bind(until)
    .execute(conn)
    .await?;
    Ok(())
}

/// End a checkout early: rotate at the device's next round. Returns who had it, or `None` if the
/// password was not checked out.
pub async fn checkin(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    by: &str,
) -> sqlx::Result<Option<String>> {
    let holder: Option<Option<String>> = sqlx::query_scalar(
        "SELECT checked_out_by FROM device_credentials
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3
            AND checked_out_by IS NOT NULL AND checked_out_until > now() FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(holder) = holder.flatten() else {
        return Ok(None);
    };
    sqlx::query(
        "UPDATE device_credentials SET checked_out_until = now(), rotate_after = now(),
                rotate_requested_at = now(), rotate_requested_by = $4
          WHERE tenant_id = $1 AND device_id = $2 AND account = $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(account)
    .bind(by)
    .execute(conn)
    .await?;
    Ok(Some(holder))
}
