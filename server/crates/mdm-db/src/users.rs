// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Local console accounts, their second factors and pending sign-ins (PLAN.md, "Console sign-in:
//! local accounts and second factors").

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct User {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub username: String,
    pub display: String,
    #[serde(skip)]
    pub password_hash: String,
    pub role: String,
    pub device_group_ids: Option<Vec<Uuid>>,
    pub require_phishing_resistant: bool,
    #[serde(skip)]
    pub failed_logins: i32,
    pub locked_until: Option<DateTime<Utc>>,
    pub disabled_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    /// The emergency account (`crate::break_glass`).
    pub break_glass: bool,
    /// Unknown for passwords set before this was recorded.
    pub password_set_at: Option<DateTime<Utc>>,
}

pub(crate) const UCOLS: &str = "id, tenant_id, username, display, password_hash, role, device_group_ids, require_phishing_resistant, failed_logins, locked_until, disabled_at, created_by, created_at, break_glass, password_set_at";

#[allow(clippy::too_many_arguments)]
pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    username: &str,
    display: &str,
    password_hash: &str,
    role: &str,
    device_group_ids: Option<&[Uuid]>,
    require_phishing_resistant: bool,
    actor: &str,
) -> sqlx::Result<User> {
    sqlx::query_as(&format!(
        "INSERT INTO admin_users (id, tenant_id, username, display, password_hash, role, device_group_ids, require_phishing_resistant, created_by, password_set_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now()) RETURNING {UCOLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(username)
    .bind(display)
    .bind(password_hash)
    .bind(role)
    .bind(device_group_ids)
    .bind(require_phishing_resistant)
    .bind(actor)
    .fetch_one(conn)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<User>> {
    sqlx::query_as(&format!(
        "SELECT {UCOLS} FROM admin_users WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY username"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<User>> {
    sqlx::query_as(&format!(
        "SELECT {UCOLS} FROM admin_users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// The account, locked until the transaction ends.
pub async fn lock(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<User>> {
    sqlx::query_as(&format!(
        "SELECT {UCOLS} FROM admin_users
          WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn by_username(
    pool: &PgPool,
    tenant_id: Uuid,
    username: &str,
) -> sqlx::Result<Option<User>> {
    sqlx::query_as(&format!(
        "SELECT {UCOLS} FROM admin_users WHERE tenant_id = $1 AND lower(username) = lower($2) AND deleted_at IS NULL"
    ))
    .bind(tenant_id)
    .bind(username)
    .fetch_optional(pool)
    .await
}

/// Count a failed password; lock for `lock_minutes` once `max` is reached.
pub async fn login_failed(
    pool: &PgPool,
    id: Uuid,
    max: i32,
    lock_minutes: i32,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE admin_users SET failed_logins = failed_logins + 1,
             locked_until = CASE WHEN failed_logins + 1 >= $2 THEN now() + make_interval(mins => $3) ELSE locked_until END
         WHERE id = $1",
    )
    .bind(id)
    .bind(max)
    .bind(lock_minutes)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn login_ok(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE admin_users SET failed_logins = 0, locked_until = NULL WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn set_password(conn: &mut PgConnection, id: Uuid, hash: &str) -> sqlx::Result<()> {
    sqlx::query("UPDATE admin_users SET password_hash = $2, password_set_at = now() WHERE id = $1")
        .bind(id)
        .bind(hash)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn set_disabled(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    disabled: bool,
) -> sqlx::Result<Option<User>> {
    sqlx::query_as(&format!(
        "UPDATE admin_users SET disabled_at = CASE WHEN $3 THEN now() ELSE NULL END WHERE tenant_id = $1 AND id = $2 RETURNING {UCOLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(disabled)
    .fetch_optional(conn)
    .await
}

/// Change an account's name, role, device-group scope or security-key requirement (`None` keeps
/// a field; `scope: Some(None)` removes the scope).
pub async fn update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    display: Option<&str>,
    role: Option<&str>,
    scope: Option<Option<&[Uuid]>>,
    require_phishing_resistant: Option<bool>,
) -> sqlx::Result<Option<User>> {
    sqlx::query_as(&format!(
        "UPDATE admin_users SET display = COALESCE($3, display), role = COALESCE($4, role),
             device_group_ids = CASE WHEN $5 THEN $6 ELSE device_group_ids END,
             require_phishing_resistant = COALESCE($7, require_phishing_resistant)
          WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING {UCOLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(display)
    .bind(role)
    .bind(scope.is_some())
    .bind(scope.flatten())
    .bind(require_phishing_resistant)
    .fetch_optional(conn)
    .await
}

/// Delete an account: kept as a row for its history, disabled, renamed so the username is free
/// again, its second factors and pending sign-ins removed.
pub async fn delete(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    let done = sqlx::query(
        "UPDATE admin_users SET deleted_at = now(), disabled_at = COALESCE(disabled_at, now()),
             username = 'deleted:' || id::text || ':' || username
          WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        == 1;
    if done {
        delete_all_factors(&mut *conn, id).await?;
        sqlx::query("DELETE FROM login_challenges WHERE user_id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(done)
}

/// Whether the account asked not to be prompted to set up a second step at sign-in.
pub async fn prompt_off(pool: &PgPool, user: Uuid) -> sqlx::Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT second_factor_prompt_off FROM admin_users WHERE id = $1")
            .bind(user)
            .fetch_optional(pool)
            .await?
            .unwrap_or(false),
    )
}

/// Remember (or forget) that choice.
pub async fn set_prompt_off(conn: &mut PgConnection, user: Uuid, off: bool) -> sqlx::Result<()> {
    sqlx::query("UPDATE admin_users SET second_factor_prompt_off = $2 WHERE id = $1")
        .bind(user)
        .bind(off)
        .execute(conn)
        .await?;
    Ok(())
}

/// Enabled Owner accounts other than `except` (the emergency account never counts), locked until
/// the transaction ends so two admins can't each remove one of the last two Owners at the same time.
pub async fn other_owners(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    except: Uuid,
) -> sqlx::Result<usize> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM admin_users WHERE tenant_id = $1 AND role = 'owner' AND id <> $2 AND NOT break_glass
            AND disabled_at IS NULL AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(except)
    .fetch_all(conn)
    .await?;
    Ok(ids.len())
}

/// Whether an enabled Owner account can sign in with its password (the emergency account is looked
/// up by itself). `security_keys`: the console takes them; without that, an account that must use
/// its key can't get in.
pub async fn owner_can_sign_in(
    pool: &PgPool,
    tenant_id: Uuid,
    security_keys: bool,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM admin_users u
          WHERE u.tenant_id = $1 AND u.role = 'owner' AND NOT u.break_glass
            AND u.disabled_at IS NULL AND u.deleted_at IS NULL
            AND ($2 OR NOT u.require_phishing_resistant OR NOT EXISTS (
                SELECT 1 FROM user_factors f
                 WHERE f.user_id = u.id AND f.kind = 'webauthn' AND f.confirmed)))",
    )
    .bind(tenant_id)
    .bind(security_keys)
    .fetch_one(pool)
    .await
}

/// End every console session of a local account (after a role, scope, password or state change:
/// sessions carry the role they were opened with), and those others opened with its rights.
pub async fn end_sessions(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now()
          WHERE tenant_id = $1 AND (subject = $2 OR impersonated_user_id = $3) AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(format!("local:{id}"))
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected())
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Factor {
    pub id: Uuid,
    pub user_id: Uuid,
    pub kind: String,
    pub label: String,
    #[serde(skip)]
    pub secret_enc: Option<String>,
    #[serde(skip)]
    pub counter: i64,
    pub credential_id: Option<String>,
    #[serde(skip)]
    pub public_key: Option<String>,
    pub aaguid: Option<String>,
    pub confirmed: bool,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

const FCOLS: &str = "id, user_id, kind, label, secret_enc, counter, credential_id, public_key, aaguid, confirmed, created_at, last_used_at";

#[allow(clippy::too_many_arguments)]
pub async fn add_factor(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    user_id: Uuid,
    kind: &str,
    label: &str,
    secret_enc: Option<&str>,
    counter: i64,
    credential: Option<(&str, &str, &str)>,
    confirmed: bool,
) -> sqlx::Result<Factor> {
    sqlx::query_as(&format!(
        "INSERT INTO user_factors (id, tenant_id, user_id, kind, label, secret_enc, counter, credential_id, public_key, aaguid, confirmed)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING {FCOLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(user_id)
    .bind(kind)
    .bind(label)
    .bind(secret_enc)
    .bind(counter)
    .bind(credential.map(|c| c.0))
    .bind(credential.map(|c| c.1))
    .bind(credential.map(|c| c.2))
    .bind(confirmed)
    .fetch_one(conn)
    .await
}

pub async fn factors(pool: &PgPool, user_id: Uuid) -> sqlx::Result<Vec<Factor>> {
    sqlx::query_as(&format!(
        "SELECT {FCOLS} FROM user_factors WHERE user_id = $1 ORDER BY created_at"
    ))
    .bind(user_id)
    .fetch_all(pool)
    .await
}

/// Record a use: the new counter (HOTP), sign count (WebAuthn) or TOTP step, and the time.
pub async fn factor_used(
    conn: &mut PgConnection,
    id: Uuid,
    counter: i64,
    secret_enc: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE user_factors SET counter = $2, secret_enc = COALESCE($3, secret_enc), last_used_at = now(), confirmed = true WHERE id = $1")
        .bind(id)
        .bind(counter)
        .bind(secret_enc)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn delete_factor(conn: &mut PgConnection, user_id: Uuid, id: Uuid) -> sqlx::Result<u64> {
    Ok(
        sqlx::query("DELETE FROM user_factors WHERE user_id = $1 AND id = $2")
            .bind(user_id)
            .bind(id)
            .execute(conn)
            .await?
            .rows_affected(),
    )
}

pub async fn delete_all_factors(conn: &mut PgConnection, user_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query("DELETE FROM user_factors WHERE user_id = $1")
        .bind(user_id)
        .execute(conn)
        .await?
        .rows_affected())
}

pub async fn start_challenge(
    pool: &PgPool,
    tenant_id: Uuid,
    user_id: Uuid,
    token_hash: &str,
    webauthn: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM login_challenges WHERE created_at < now() - interval '5 minutes'")
        .execute(pool)
        .await?;
    sqlx::query("INSERT INTO login_challenges (token_hash, tenant_id, user_id, webauthn_challenge) VALUES ($1, $2, $3, $4)")
        .bind(token_hash)
        .bind(tenant_id)
        .bind(user_id)
        .bind(webauthn)
        .execute(pool)
        .await?;
    Ok(())
}

/// A live challenge (5 minutes, at most 5 attempts); counts this attempt.
pub async fn challenge(
    pool: &PgPool,
    hashes: &[String],
) -> sqlx::Result<Option<(Uuid, Uuid, Option<String>)>> {
    sqlx::query_as(
        "UPDATE login_challenges SET attempts = attempts + 1
          WHERE token_hash = ANY($1) AND created_at > now() - interval '5 minutes' AND attempts < 5
          RETURNING tenant_id, user_id, webauthn_challenge",
    )
    .bind(hashes)
    .fetch_optional(pool)
    .await
}

pub async fn end_challenge(conn: &mut PgConnection, hashes: &[String]) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM login_challenges WHERE token_hash = ANY($1)")
        .bind(hashes)
        .execute(conn)
        .await?;
    Ok(())
}

/// Finish a WebAuthn registration: the credential, its public key and authenticator model.
pub async fn set_webauthn(
    conn: &mut PgConnection,
    id: Uuid,
    credential_id: &str,
    public_key: &str,
    aaguid: &str,
    sign_count: i64,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE user_factors SET credential_id = $2, public_key = $3, aaguid = $4, counter = $5, secret_enc = NULL, confirmed = true WHERE id = $1")
        .bind(id)
        .bind(credential_id)
        .bind(public_key)
        .bind(aaguid)
        .bind(sign_count)
        .execute(conn)
        .await?;
    Ok(())
}
