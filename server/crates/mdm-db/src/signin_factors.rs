// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Sign-in factors (docs/design/identity-sso-and-sign-in-security.md, "Second factors at the OS
//! sign-in"; contract §35): holders, the local accounts they cover on each device, their factors
//! and recovery codes. A factor moves `pending` → `active` when the person types a correct code
//! (`activate`), and `pending` or `active` → `removed` (`remove`, `reset`); a pending one past its
//! `expires_at` is never activated and is deleted by `drop_stale`.
//!
//! Hardware tokens (`signin_tokens`, contract §35.8): imported (`insert_token`), assigned to a
//! device user (`assign_token`), turned into a pending factor when the person starts it in the
//! tray (`token_for_start`), unassigned (`unassign_token`) and retired (`retire_token`, which
//! erases the seed). A token's state is read from its row and its factor ([`token_state`]).

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Holder {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub end_user_id: Option<Uuid>,
    pub device_id: Option<Uuid>,
    pub account: Option<String>,
    pub grace_from: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Factor {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub holder_id: Uuid,
    pub kind: String,
    pub label: String,
    pub status: String,
    #[serde(skip)]
    pub secret_sealed: Option<String>,
    pub hotp_counter: i64,
    pub credential_id: Option<String>,
    pub public_key: Option<String>,
    pub registered_device_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub confirmed_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub removed_at: Option<DateTime<Utc>>,
    pub removed_by: Option<String>,
    pub removed_reason: Option<String>,
    /// The hardware token this factor was made from.
    #[sqlx(default)]
    pub token_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct RecoveryCode {
    pub id: Uuid,
    pub holder_id: Uuid,
    #[serde(skip)]
    pub hash: String,
    pub created_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub used_device_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Binding {
    pub holder_id: Uuid,
    pub device_id: Uuid,
    pub account: String,
    pub created_at: DateTime<Utc>,
}

/// The holder whose factors cover `account` on `device_id`, made and bound on first use: the
/// holder already bound to that account; else the device's assigned user, when they aren't bound
/// to another account on this device yet; else a holder for that local account alone.
pub async fn holder_for(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    account: &str,
    primary_user: Option<Uuid>,
) -> sqlx::Result<Holder> {
    if let Some(h) = sqlx::query_as::<_, Holder>(
        "SELECT h.* FROM signin_factor_bindings b JOIN signin_factor_holders h ON h.id = b.holder_id
         WHERE b.device_id = $1 AND lower(b.account) = lower($2)",
    )
    .bind(device_id)
    .bind(account)
    .fetch_optional(&mut *conn)
    .await?
    {
        return Ok(h);
    }
    let mut holder = None;
    if let Some(user) = primary_user {
        let h = person_holder(conn, tenant_id, user).await?;
        let bound_here: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM signin_factor_bindings WHERE holder_id = $1 AND device_id = $2)",
        )
        .bind(h.id)
        .bind(device_id)
        .fetch_one(&mut *conn)
        .await?;
        if !bound_here {
            holder = Some(h);
        }
    }
    let holder = match holder {
        Some(h) => h,
        None => {
            sqlx::query_as(
                "INSERT INTO signin_factor_holders (id, tenant_id, device_id, account)
                 VALUES ($1, $2, $3, $4) RETURNING *",
            )
            .bind(Uuid::now_v7())
            .bind(tenant_id)
            .bind(device_id)
            .bind(account)
            .fetch_one(&mut *conn)
            .await?
        }
    };
    sqlx::query(
        "INSERT INTO signin_factor_bindings (tenant_id, holder_id, device_id, account)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(tenant_id)
    .bind(holder.id)
    .bind(device_id)
    .bind(account)
    .execute(&mut *conn)
    .await?;
    Ok(holder)
}

/// The holder of a device user, made on first use.
pub async fn person_holder(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
) -> sqlx::Result<Holder> {
    sqlx::query(
        "INSERT INTO signin_factor_holders (id, tenant_id, end_user_id) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, end_user_id) WHERE end_user_id IS NOT NULL DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(end_user_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as("SELECT * FROM signin_factor_holders WHERE tenant_id = $1 AND end_user_id = $2")
        .bind(tenant_id)
        .bind(end_user_id)
        .fetch_one(&mut *conn)
        .await
}

/// How many confirmed factors a device user has.
pub async fn active_of_user(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM signin_factors f JOIN signin_factor_holders h ON h.id = f.holder_id
          WHERE h.tenant_id = $1 AND h.end_user_id = $2 AND f.status = 'active'",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_one(conn)
    .await
}

pub async fn holder_of_user(
    pool: &PgPool,
    tenant_id: Uuid,
    end_user_id: Uuid,
) -> sqlx::Result<Option<Holder>> {
    sqlx::query_as("SELECT * FROM signin_factor_holders WHERE tenant_id = $1 AND end_user_id = $2")
        .bind(tenant_id)
        .bind(end_user_id)
        .fetch_optional(pool)
        .await
}

pub struct NewFactor<'a> {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub holder_id: Uuid,
    pub kind: &'a str,
    pub label: &'a str,
    pub secret_sealed: Option<&'a str>,
    pub credential_id: Option<&'a str>,
    pub public_key: Option<&'a str>,
    pub registered_device_id: Uuid,
    pub expires_at: DateTime<Utc>,
    /// HOTP: the counter to check the first code from (a token's shipped counter).
    pub hotp_counter: i64,
    pub token_id: Option<Uuid>,
}

pub async fn insert_pending(conn: &mut PgConnection, f: &NewFactor<'_>) -> sqlx::Result<Factor> {
    sqlx::query_as(
        "INSERT INTO signin_factors (id, tenant_id, holder_id, kind, label, secret_sealed,
                credential_id, public_key, registered_device_id, expires_at, hotp_counter,
                token_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING *",
    )
    .bind(f.id)
    .bind(f.tenant_id)
    .bind(f.holder_id)
    .bind(f.kind)
    .bind(f.label)
    .bind(f.secret_sealed)
    .bind(f.credential_id)
    .bind(f.public_key)
    .bind(f.registered_device_id)
    .bind(f.expires_at)
    .bind(f.hotp_counter)
    .bind(f.token_id)
    .fetch_one(conn)
    .await
}

pub async fn get(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<Option<Factor>> {
    sqlx::query_as("SELECT * FROM signin_factors WHERE id = $1")
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// A pending factor becomes active (with the HOTP counter after the confirming code).
pub async fn activate(conn: &mut PgConnection, id: Uuid, counter: i64) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE signin_factors SET status = 'active', confirmed_at = now(), expires_at = NULL,
                hotp_counter = $2
         WHERE id = $1 AND status = 'pending' AND expires_at > now()",
    )
    .bind(id)
    .bind(counter)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

pub async fn active_count(conn: &mut PgConnection, holder_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM signin_factors WHERE holder_id = $1 AND status = 'active'",
    )
    .bind(holder_id)
    .fetch_one(conn)
    .await
}

/// New recovery codes for a holder; earlier unused ones stop working.
pub async fn replace_recovery(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    holder_id: Uuid,
    hashes: &[String],
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE signin_recovery_codes SET revoked_at = now()
         WHERE holder_id = $1 AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(holder_id)
    .execute(&mut *conn)
    .await?;
    for h in hashes {
        sqlx::query(
            "INSERT INTO signin_recovery_codes (id, tenant_id, holder_id, hash) VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(tenant_id)
        .bind(holder_id)
        .bind(h)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Remove one factor (pending or active). Returns it as it was, or `None` if already gone.
pub async fn remove(
    conn: &mut PgConnection,
    id: Uuid,
    by: &str,
    reason: &str,
) -> sqlx::Result<Option<Factor>> {
    sqlx::query_as(
        "UPDATE signin_factors SET status = 'removed', removed_at = now(), removed_by = $2,
                removed_reason = $3
         WHERE id = $1 AND status <> 'removed' RETURNING *",
    )
    .bind(id)
    .bind(by)
    .bind(reason)
    .fetch_optional(conn)
    .await
}

/// An admin's reset: remove `factor_id`, or every factor and recovery code of the holder, and
/// start the holder's time to add a new one. Returns the factors removed.
pub async fn reset(
    conn: &mut PgConnection,
    holder_id: Uuid,
    factor_id: Option<Uuid>,
    by: &str,
    reason: &str,
) -> sqlx::Result<Vec<Factor>> {
    let removed: Vec<Factor> = sqlx::query_as(
        "UPDATE signin_factors SET status = 'removed', removed_at = now(), removed_by = $3,
                removed_reason = $4
         WHERE holder_id = $1 AND status <> 'removed' AND ($2::uuid IS NULL OR id = $2)
         RETURNING *",
    )
    .bind(holder_id)
    .bind(factor_id)
    .bind(by)
    .bind(reason)
    .fetch_all(&mut *conn)
    .await?;
    let left = active_count(&mut *conn, holder_id).await?;
    if factor_id.is_none() || left == 0 {
        sqlx::query(
            "UPDATE signin_recovery_codes SET revoked_at = now()
             WHERE holder_id = $1 AND used_at IS NULL AND revoked_at IS NULL",
        )
        .bind(holder_id)
        .execute(&mut *conn)
        .await?;
        sqlx::query("UPDATE signin_factor_holders SET grace_from = now() WHERE id = $1")
            .bind(holder_id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(removed)
}

/// Registrations nobody confirmed in time.
pub async fn drop_stale(pool: &PgPool) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM signin_factors WHERE status = 'pending' AND expires_at < now() - interval '1 day'",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

pub async fn bindings_of_device(pool: &PgPool, device_id: Uuid) -> sqlx::Result<Vec<Binding>> {
    sqlx::query_as(
        "SELECT holder_id, device_id, account, created_at FROM signin_factor_bindings
         WHERE device_id = $1 ORDER BY created_at",
    )
    .bind(device_id)
    .fetch_all(pool)
    .await
}

pub async fn bindings_of_holder(
    conn: &mut PgConnection,
    holder_id: Uuid,
) -> sqlx::Result<Vec<Binding>> {
    sqlx::query_as(
        "SELECT holder_id, device_id, account, created_at FROM signin_factor_bindings
         WHERE holder_id = $1 ORDER BY created_at",
    )
    .bind(holder_id)
    .fetch_all(conn)
    .await
}

pub async fn holders(pool: &PgPool, ids: &[Uuid]) -> sqlx::Result<Vec<Holder>> {
    sqlx::query_as("SELECT * FROM signin_factor_holders WHERE id = ANY($1)")
        .bind(ids)
        .fetch_all(pool)
        .await
}

/// Factors of holders (`active` only unless `all`).
pub async fn factors_of(
    pool: &PgPool,
    holder_ids: &[Uuid],
    all: bool,
) -> sqlx::Result<Vec<Factor>> {
    sqlx::query_as(
        "SELECT * FROM signin_factors WHERE holder_id = ANY($1) AND ($2 OR status = 'active')
         ORDER BY created_at",
    )
    .bind(holder_ids)
    .bind(all)
    .fetch_all(pool)
    .await
}

/// Unused, unrevoked recovery codes of holders.
pub async fn recovery_of(pool: &PgPool, holder_ids: &[Uuid]) -> sqlx::Result<Vec<RecoveryCode>> {
    sqlx::query_as(
        "SELECT id, holder_id, hash, created_at, used_at, used_device_id FROM signin_recovery_codes
         WHERE holder_id = ANY($1) AND used_at IS NULL AND revoked_at IS NULL ORDER BY created_at",
    )
    .bind(holder_ids)
    .fetch_all(pool)
    .await
}

/// A device reported an HOTP counter: keep the highest. Only factors of holders bound to it.
pub async fn raise_counter(
    conn: &mut PgConnection,
    device_id: Uuid,
    id: Uuid,
    counter: i64,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE signin_factors f SET hotp_counter = GREATEST(f.hotp_counter, $3)
         WHERE f.id = $2 AND f.kind IN ('hotp', 'security_key') AND EXISTS (
             SELECT 1 FROM signin_factor_bindings b WHERE b.holder_id = f.holder_id AND b.device_id = $1)",
    )
    .bind(device_id)
    .bind(id)
    .bind(counter)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

pub async fn mark_used(
    conn: &mut PgConnection,
    device_id: Uuid,
    id: Uuid,
    at: DateTime<Utc>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE signin_factors f SET last_used_at = GREATEST(coalesce(f.last_used_at, $3), $3)
         WHERE f.id = $2 AND EXISTS (
             SELECT 1 FROM signin_factor_bindings b WHERE b.holder_id = f.holder_id AND b.device_id = $1)",
    )
    .bind(device_id)
    .bind(id)
    .bind(at)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// A recovery code was spent on `device_id`. Returns its holder the first time.
pub async fn recovery_used(
    conn: &mut PgConnection,
    device_id: Uuid,
    id: Uuid,
    at: DateTime<Utc>,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "UPDATE signin_recovery_codes r SET used_at = $3, used_device_id = $1
         WHERE r.id = $2 AND r.used_at IS NULL AND EXISTS (
             SELECT 1 FROM signin_factor_bindings b WHERE b.holder_id = r.holder_id AND b.device_id = $1)
         RETURNING holder_id",
    )
    .bind(device_id)
    .bind(id)
    .bind(at)
    .fetch_optional(conn)
    .await
}

/// A hardware token.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Token {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub serial: String,
    pub kind: String,
    pub model: String,
    #[serde(skip)]
    pub secret_sealed: Option<String>,
    #[serde(skip)]
    pub counter: i64,
    pub end_user_id: Option<Uuid>,
    pub assigned_at: Option<DateTime<Utc>>,
    pub assigned_by: Option<String>,
    pub imported_at: DateTime<Utc>,
    pub imported_by: String,
    pub retired_at: Option<DateTime<Utc>>,
    pub retired_by: Option<String>,
    pub retired_reason: Option<String>,
}

/// A token with what the console shows about it.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct TokenRow {
    #[sqlx(flatten)]
    #[serde(flatten)]
    pub token: Token,
    /// The active (or pending) factor made from it.
    pub factor_id: Option<Uuid>,
    pub factor_status: Option<String>,
    pub username: Option<String>,
    pub display_name: Option<String>,
}

/// `retired`, `in_use` (an active factor), `assigned` or `available`.
pub fn token_state(t: &TokenRow) -> &'static str {
    if t.token.retired_at.is_some() {
        "retired"
    } else if t.factor_status.as_deref() == Some("active") {
        "in_use"
    } else if t.token.end_user_id.is_some() {
        "assigned"
    } else {
        "available"
    }
}

pub fn token_aad(id: Uuid) -> String {
    format!("signin_token:{id}")
}

const TOKEN_ROWS: &str = "SELECT t.*, f.id AS factor_id, f.status AS factor_status,
        u.username, u.display_name
    FROM signin_tokens t
    LEFT JOIN LATERAL (SELECT id, status FROM signin_factors
        WHERE token_id = t.id AND (status = 'active' OR (status = 'pending' AND expires_at > now()))
        ORDER BY status = 'active' DESC, created_at DESC LIMIT 1) f ON true
    LEFT JOIN end_users u ON u.id = t.end_user_id";

/// Tokens of a tenant, newest first; `q` matches the serial, model or the user's name.
pub async fn tokens(
    pool: &PgPool,
    tenant_id: Uuid,
    q: Option<&str>,
    include_retired: bool,
    limit: i64,
) -> sqlx::Result<Vec<TokenRow>> {
    sqlx::query_as(&format!(
        "{TOKEN_ROWS}
         WHERE t.tenant_id = $1 AND ($2 OR t.retired_at IS NULL)
           AND ($3::text IS NULL OR t.serial ILIKE '%' || $3 || '%' OR t.model ILIKE '%' || $3 || '%'
                OR u.username ILIKE '%' || $3 || '%' OR u.display_name ILIKE '%' || $3 || '%')
         ORDER BY t.imported_at DESC, t.serial LIMIT $4"
    ))
    .bind(tenant_id)
    .bind(include_retired)
    .bind(q)
    .bind(limit)
    .fetch_all(pool)
    .await
}

pub async fn token_row(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<TokenRow>> {
    sqlx::query_as(&format!(
        "{TOKEN_ROWS} WHERE t.tenant_id = $1 AND t.id = $2 FOR UPDATE OF t"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Tokens assigned to a device user (not retired).
pub async fn tokens_of_user(
    pool: &PgPool,
    tenant_id: Uuid,
    end_user_id: Uuid,
) -> sqlx::Result<Vec<TokenRow>> {
    sqlx::query_as(&format!(
        "{TOKEN_ROWS} WHERE t.tenant_id = $1 AND t.end_user_id = $2 AND t.retired_at IS NULL
         ORDER BY t.serial"
    ))
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_all(pool)
    .await
}

/// Serials of the given ones that already exist (not retired).
pub async fn existing_serials(
    pool: &PgPool,
    tenant_id: Uuid,
    serials: &[String],
) -> sqlx::Result<Vec<String>> {
    let lower: Vec<String> = serials.iter().map(|s| s.to_lowercase()).collect();
    sqlx::query_scalar(
        "SELECT serial FROM signin_tokens
         WHERE tenant_id = $1 AND retired_at IS NULL AND lower(serial) = ANY($2)",
    )
    .bind(tenant_id)
    .bind(&lower)
    .fetch_all(pool)
    .await
}

pub struct NewToken<'a> {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub serial: &'a str,
    pub kind: &'a str,
    pub model: &'a str,
    pub secret_sealed: &'a str,
    pub counter: i64,
    pub imported_by: &'a str,
}

/// Insert a token; `false` when a token with that serial exists already.
pub async fn insert_token(conn: &mut PgConnection, t: &NewToken<'_>) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "INSERT INTO signin_tokens (id, tenant_id, serial, kind, model, secret_sealed, counter,
                imported_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (tenant_id, lower(serial)) WHERE retired_at IS NULL DO NOTHING",
    )
    .bind(t.id)
    .bind(t.tenant_id)
    .bind(t.serial)
    .bind(t.kind)
    .bind(t.model)
    .bind(t.secret_sealed)
    .bind(t.counter)
    .bind(t.imported_by)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

pub async fn assign_token(
    conn: &mut PgConnection,
    id: Uuid,
    end_user_id: Option<Uuid>,
    by: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE signin_tokens SET end_user_id = $2, assigned_at = CASE WHEN $2::uuid IS NULL
                THEN NULL ELSE now() END, assigned_by = CASE WHEN $2::uuid IS NULL THEN NULL
                ELSE $3 END
         WHERE id = $1 AND retired_at IS NULL",
    )
    .bind(id)
    .bind(end_user_id)
    .bind(by)
    .execute(conn)
    .await?;
    Ok(())
}

/// Retire a token and erase its seed.
pub async fn retire_token(
    conn: &mut PgConnection,
    id: Uuid,
    by: &str,
    reason: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE signin_tokens SET retired_at = now(), retired_by = $2, retired_reason = $3,
                secret_sealed = NULL, end_user_id = NULL
         WHERE id = $1 AND retired_at IS NULL",
    )
    .bind(id)
    .bind(by)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(())
}

/// The token `serial` assigned to `end_user_id`, if it is free to start a factor from (not
/// retired, no active factor). Its counter is the highest any earlier factor of it reached, so a
/// reused HOTP token never accepts an old code again.
pub async fn token_for_start(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
    serial: &str,
) -> sqlx::Result<Option<Token>> {
    let t: Option<Token> = sqlx::query_as(
        "SELECT * FROM signin_tokens
         WHERE tenant_id = $1 AND end_user_id = $2 AND lower(serial) = lower($3)
           AND retired_at IS NULL AND secret_sealed IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM signin_factors f WHERE f.token_id = signin_tokens.id
                           AND f.status = 'active')
         FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(serial.trim())
    .fetch_optional(&mut *conn)
    .await?;
    let Some(mut t) = t else { return Ok(None) };
    let used: Option<i64> =
        sqlx::query_scalar("SELECT max(hotp_counter) FROM signin_factors WHERE token_id = $1")
            .bind(t.id)
            .fetch_one(&mut *conn)
            .await?;
    t.counter = t.counter.max(used.unwrap_or(0));
    Ok(Some(t))
}
