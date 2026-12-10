// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device users signing in on enrolled devices (PLAN.md, "User sign-in on enrolled devices and
//! kiosk hardening"): MyDM passwords of device users, lockout, the attempt history per device and
//! the local accounts the sign-in created.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// What a sign-in needs to know about a user. Read with `FOR UPDATE`, so two sign-ins of the same
/// user count their failures one after the other.
#[derive(Debug, Clone, FromRow)]
pub struct Credential {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub disabled: bool,
    pub password_hash: Option<String>,
    pub must_change: bool,
    pub failed_attempts: i32,
    pub locked_until: Option<DateTime<Utc>>,
}

pub async fn find_for_signin(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    username: &str,
) -> sqlx::Result<Option<Credential>> {
    sqlx::query_as(
        "SELECT id, username, display_name, disabled_at IS NOT NULL AS disabled, password_hash,
                must_change, failed_attempts, locked_until
           FROM end_users WHERE tenant_id = $1 AND lower(username) = lower($2)
            FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(username)
    .fetch_optional(conn)
    .await
}

/// The same as [`find_for_signin`], by the user's ID: a person who signed in at the identity
/// provider through the sign-in broker (work account, contract §23.8).
pub async fn find_by_id(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Credential>> {
    sqlx::query_as(
        "SELECT id, username, display_name, disabled_at IS NOT NULL AS disabled, password_hash,
                must_change, failed_attempts, locked_until
           FROM end_users WHERE tenant_id = $1 AND id = $2
            FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Count a wrong password; locks the user for `lock_minutes` once `max_failures` is reached.
/// Returns the lock's end when this failure locked the user.
pub async fn record_failure(
    conn: &mut PgConnection,
    id: Uuid,
    max_failures: i32,
    lock_minutes: i32,
) -> sqlx::Result<Option<DateTime<Utc>>> {
    let until = Utc::now() + Duration::minutes(lock_minutes.into());
    sqlx::query_scalar(
        "UPDATE end_users
            SET failed_attempts = CASE WHEN failed_attempts + 1 >= $2 THEN 0 ELSE failed_attempts + 1 END,
                locked_until = CASE WHEN failed_attempts + 1 >= $2 THEN $3 ELSE locked_until END
          WHERE id = $1
      RETURNING CASE WHEN locked_until = $3 THEN locked_until END",
    )
    .bind(id)
    .bind(max_failures.max(1))
    .bind(until)
    .fetch_one(conn)
    .await
}

pub async fn record_success(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE end_users SET failed_attempts = 0, locked_until = NULL WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Store a new password hash. `must_change`: a one-time password the person must replace at their
/// first sign-in. Also ends a lockout. Returns false when the user doesn't exist.
pub async fn set_password(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    hash: &str,
    must_change: bool,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE end_users SET password_hash = $3, must_change = $4, password_set_at = now(),
                failed_attempts = 0, locked_until = NULL, updated_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(hash)
    .bind(must_change)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Remove the password: the user can no longer sign in on devices.
pub async fn clear_password(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE end_users SET password_hash = NULL, must_change = false, password_set_at = NULL,
                failed_attempts = 0, locked_until = NULL, updated_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Password state shown in the console (never the hash).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct PasswordState {
    pub has_password: bool,
    pub must_change: bool,
    pub password_set_at: Option<DateTime<Utc>>,
    pub locked_until: Option<DateTime<Utc>>,
}

pub async fn password_state(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<PasswordState>> {
    sqlx::query_as(
        "SELECT password_hash IS NOT NULL AS has_password, must_change, password_set_at,
                CASE WHEN locked_until > now() THEN locked_until END AS locked_until
           FROM end_users WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn insert_event(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    end_user_id: Option<Uuid>,
    username: &str,
    result: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO user_signin_events (id, tenant_id, device_id, end_user_id, username, result)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(device_id)
    .bind(end_user_id)
    .bind(username)
    .bind(result)
    .execute(conn)
    .await?;
    Ok(())
}

/// Failed attempts from one device since a time (any username): the per-device rate limit, so a
/// device can't try many usernames.
pub async fn device_failures_since(
    conn: &mut PgConnection,
    device_id: Uuid,
    since: DateTime<Utc>,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM user_signin_events
          WHERE device_id = $1 AND created_at >= $2 AND result IN ('bad_credentials', 'locked')",
    )
    .bind(device_id)
    .bind(since)
    .fetch_one(conn)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Account {
    pub end_user_id: Uuid,
    pub username: Option<String>,
    pub account_name: String,
    pub account_type: String,
    pub created_at: DateTime<Utc>,
    pub last_signin_at: DateTime<Utc>,
}

/// Record (or refresh) the local account a sign-in made for a person on a device.
pub async fn upsert_account(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    end_user_id: Uuid,
    account_name: &str,
    account_type: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO device_user_accounts (tenant_id, device_id, end_user_id, account_name, account_type)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (device_id, end_user_id)
         DO UPDATE SET account_name = $4, account_type = $5, last_signin_at = now(),
                       sso_revoked_at = NULL",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(end_user_id)
    .bind(account_name)
    .bind(account_type)
    .execute(conn)
    .await?;
    Ok(())
}

/// The local account name already used on this device by another person, if any.
pub async fn account_taken(
    conn: &mut PgConnection,
    device_id: Uuid,
    end_user_id: Uuid,
    account_name: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_user_accounts
                         WHERE device_id = $1 AND end_user_id <> $2 AND account_name = $3)",
    )
    .bind(device_id)
    .bind(end_user_id)
    .bind(account_name)
    .fetch_one(conn)
    .await
}

pub async fn accounts_for_device(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Vec<Account>> {
    sqlx::query_as(
        "SELECT a.end_user_id, u.username, a.account_name, a.account_type, a.created_at, a.last_signin_at
           FROM device_user_accounts a LEFT JOIN end_users u ON u.id = a.end_user_id
          WHERE a.tenant_id = $1 AND a.device_id = $2
          ORDER BY a.created_at",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_all(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Event {
    pub username: String,
    pub end_user_id: Option<Uuid>,
    pub result: String,
    pub created_at: DateTime<Utc>,
}

pub async fn events_for_device(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<Event>> {
    sqlx::query_as(
        "SELECT username, end_user_id, result, created_at FROM user_signin_events
          WHERE tenant_id = $1 AND device_id = $2 ORDER BY created_at DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}
