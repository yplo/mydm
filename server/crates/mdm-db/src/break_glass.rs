// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The emergency ("break-glass") Owner account: its row in `admin_users`, its password and every
//! sign-in with it (docs/design/role-based-access-control-for-admins.md, "Build spec: break-glass
//! owner account"). Its sign-in locks the account's row, so a password replaced meanwhile always wins.

use crate::users::{User, UCOLS};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// The tenant's emergency account, if it has one.
pub async fn account(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<User>> {
    sqlx::query_as(&format!(
        "SELECT {UCOLS} FROM admin_users WHERE tenant_id = $1 AND break_glass AND deleted_at IS NULL"
    ))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

/// The same account, locked until the transaction ends.
pub async fn lock(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Option<User>> {
    sqlx::query_as(&format!(
        "SELECT {UCOLS} FROM admin_users
          WHERE tenant_id = $1 AND break_glass AND deleted_at IS NULL FOR UPDATE"
    ))
    .bind(tenant_id)
    .fetch_optional(conn)
    .await
}

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    username: &str,
    display: &str,
    password_hash: &str,
    actor: &str,
) -> sqlx::Result<User> {
    sqlx::query_as(&format!(
        "INSERT INTO admin_users (id, tenant_id, username, display, password_hash, role,
             require_phishing_resistant, created_by, break_glass, password_set_at)
         VALUES ($1, $2, $3, $4, $5, 'owner', false, $6, true, now()) RETURNING {UCOLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(username)
    .bind(display)
    .bind(password_hash)
    .bind(actor)
    .fetch_one(conn)
    .await
}

/// Forget sign-ins that were started (password given) but not finished.
pub async fn drop_challenges(conn: &mut PgConnection, user_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM login_challenges WHERE user_id = $1")
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Start a sign-in, unless the password was replaced since it was checked.
pub async fn start(conn: &mut PgConnection, u: &User, challenge_hash: &str) -> sqlx::Result<bool> {
    let current = lock(&mut *conn, u.tenant_id).await?;
    if !current.is_some_and(|c| c.id == u.id && c.password_hash == u.password_hash) {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO login_challenges (token_hash, tenant_id, user_id) VALUES ($1, $2, $3)",
    )
    .bind(challenge_hash)
    .bind(u.tenant_id)
    .bind(u.id)
    .execute(conn)
    .await?;
    Ok(true)
}

/// Use a started sign-in up, once. `false`: gone (used already, or the password was replaced).
pub async fn take_challenge(conn: &mut PgConnection, hashes: &[String]) -> sqlx::Result<bool> {
    Ok(
        sqlx::query("DELETE FROM login_challenges WHERE token_hash = ANY($1)")
            .bind(hashes)
            .execute(conn)
            .await?
            .rows_affected()
            == 1,
    )
}

/// One sign-in with the emergency account.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Use {
    pub id: Uuid,
    /// The account's name at the time.
    pub username: String,
    pub used_at: DateTime<Utc>,
    /// The client's address; unknown when the server couldn't tell.
    pub address: Option<String>,
    /// When the session ended, or will.
    pub until: DateTime<Utc>,
    pub confirmed_at: Option<DateTime<Utc>>,
    pub confirmed_by: Option<String>,
    pub reason: Option<String>,
}

/// Every sign-in no Owner has confirmed yet, and the newest confirmed ones.
pub async fn uses(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Use>> {
    sqlx::query_as(
        "SELECT b.id, b.username, b.used_at, b.address,
                LEAST(b.session_expires_at, s.revoked_at) AS until,
                b.confirmed_at, b.confirmed_by, b.reason
           FROM break_glass_uses b LEFT JOIN admin_sessions s ON s.id = b.session_id
          WHERE b.tenant_id = $1 AND (b.confirmed_at IS NULL OR b.id IN (
                SELECT id FROM break_glass_uses WHERE tenant_id = $1 ORDER BY used_at DESC LIMIT 20))
          ORDER BY b.used_at DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn record_use(
    conn: &mut PgConnection,
    u: &User,
    session_id: Uuid,
    session_expires_at: DateTime<Utc>,
    address: Option<&str>,
) -> sqlx::Result<Uuid> {
    sqlx::query_scalar(
        "INSERT INTO break_glass_uses
             (id, tenant_id, user_id, username, session_id, session_expires_at, address)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(u.tenant_id)
    .bind(u.id)
    .bind(&u.username)
    .bind(session_id)
    .bind(session_expires_at)
    .bind(address)
    .fetch_one(conn)
    .await
}

/// Confirm a use once. `None`: no such use; `false`: confirmed already.
pub async fn confirm(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    actor: &str,
    reason: &str,
) -> sqlx::Result<Option<bool>> {
    let open: Option<bool> = sqlx::query_scalar(
        "SELECT confirmed_at IS NULL FROM break_glass_uses
          WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    if open == Some(true) {
        sqlx::query(
            "UPDATE break_glass_uses SET confirmed_at = now(), confirmed_by = $3, reason = $4
              WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(actor)
        .bind(reason)
        .execute(conn)
        .await?;
    }
    Ok(open)
}
