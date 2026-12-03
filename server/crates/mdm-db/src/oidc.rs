// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! OIDC provider settings, login state and admin sessions (PLAN.md, "Role-based access control for
//! admins": "OIDC and LDAP groups map to admin roles").

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Provider {
    pub tenant_id: Uuid,
    pub issuer: String,
    pub client_id: String,
    #[serde(skip)]
    pub client_secret_enc: Option<String>,
    pub redirect_uri: String,
    pub groups_claim: String,
    pub role_mappings: Value,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    issuer: &str,
    client_id: &str,
    secret_enc: Option<&str>,
    redirect_uri: &str,
    groups_claim: &str,
    role_mappings: &Value,
    actor: &str,
) -> sqlx::Result<Provider> {
    sqlx::query_as(
        "INSERT INTO oidc_providers (tenant_id, issuer, client_id, client_secret_enc, redirect_uri, groups_claim, role_mappings, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (tenant_id) DO UPDATE SET issuer = $2, client_id = $3,
             client_secret_enc = COALESCE($4, oidc_providers.client_secret_enc), redirect_uri = $5, groups_claim = $6,
             role_mappings = $7, updated_by = $8, updated_at = now()
         RETURNING *",
    )
    .bind(tenant_id)
    .bind(issuer)
    .bind(client_id)
    .bind(secret_enc)
    .bind(redirect_uri)
    .bind(groups_claim)
    .bind(role_mappings)
    .bind(actor)
    .fetch_one(conn)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<Provider>> {
    sqlx::query_as("SELECT * FROM oidc_providers WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
}

pub async fn start_login(
    pool: &PgPool,
    tenant_id: Uuid,
    state: &str,
    nonce: &str,
    verifier: &str,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM oidc_logins WHERE created_at < now() - interval '10 minutes'")
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO oidc_logins (state, tenant_id, nonce, pkce_verifier) VALUES ($1, $2, $3, $4)",
    )
    .bind(state)
    .bind(tenant_id)
    .bind(nonce)
    .bind(verifier)
    .execute(pool)
    .await?;
    Ok(())
}

/// Start a step-up: like [`start_login`], tied to the session that asked for it.
pub async fn start_step_up(
    pool: &PgPool,
    tenant_id: Uuid,
    state: &str,
    nonce: &str,
    verifier: &str,
    session_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO oidc_logins (state, tenant_id, nonce, pkce_verifier, step_up_session)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(state)
    .bind(tenant_id)
    .bind(nonce)
    .bind(verifier)
    .bind(session_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Take (and delete) a login started in the last 10 minutes:
/// `(tenant, nonce, verifier, step-up session)`.
#[allow(clippy::type_complexity)]
pub async fn take_login(
    pool: &PgPool,
    state: &str,
) -> sqlx::Result<Option<(Uuid, String, String, Option<Uuid>)>> {
    sqlx::query_as(
        "DELETE FROM oidc_logins WHERE state = $1 AND created_at > now() - interval '10 minutes'
         RETURNING tenant_id, nonce, pkce_verifier, step_up_session",
    )
    .bind(state)
    .fetch_optional(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Session {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub subject: String,
    pub display: String,
    pub role: String,
    pub device_group_ids: Option<Vec<Uuid>>,
    pub expires_at: DateTime<Utc>,
}

#[allow(clippy::too_many_arguments)]
pub async fn create_session(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    token_hash: &str,
    subject: &str,
    display: &str,
    role: &str,
    device_group_ids: Option<&[Uuid]>,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<Session> {
    sqlx::query_as(
        "INSERT INTO admin_sessions (id, tenant_id, token_hash, subject, display, role, device_group_ids, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id, tenant_id, subject, display, role, device_group_ids, expires_at",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(token_hash)
    .bind(subject)
    .bind(display)
    .bind(role)
    .bind(device_group_ids)
    .bind(expires_at)
    .fetch_one(conn)
    .await
}

pub async fn live_session(pool: &PgPool, hashes: &[String]) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(
        "SELECT id, tenant_id, subject, display, role, device_group_ids, expires_at FROM admin_sessions
          WHERE token_hash = ANY($1) AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(hashes)
    .fetch_optional(pool)
    .await
}

/// Idle timeout (`auth.idle_minutes`, 0 = off): whether session `id` has seen a request within
/// `idle_minutes`; if so, record this one. `last_seen_at` is written at most once a minute, so a
/// busy console doesn't write on every request. Sessions idle too long are revoked.
pub async fn touch_session(pool: &PgPool, id: Uuid, idle_minutes: i64) -> sqlx::Result<bool> {
    let alive: bool = sqlx::query_scalar(
        "SELECT $2 <= 0 OR COALESCE(last_seen_at, created_at) > now() - make_interval(mins => $2::int)
           FROM admin_sessions WHERE id = $1",
    )
    .bind(id)
    .bind(idle_minutes)
    .fetch_optional(pool)
    .await?
    .unwrap_or(false);
    if alive {
        sqlx::query(
            "UPDATE admin_sessions SET last_seen_at = now()
              WHERE id = $1 AND (last_seen_at IS NULL OR last_seen_at < now() - interval '1 minute')",
        )
        .bind(id)
        .execute(pool)
        .await?;
    } else {
        sqlx::query(
            "UPDATE admin_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .execute(pool)
        .await?;
    }
    Ok(alive)
}

pub async fn end_session(pool: &PgPool, hashes: &[String]) -> sqlx::Result<()> {
    sqlx::query("UPDATE admin_sessions SET revoked_at = now() WHERE token_hash = ANY($1)")
        .bind(hashes)
        .execute(pool)
        .await?;
    Ok(())
}

/// The live session `id` (with its subject), for checking a step-up belongs to it.
pub async fn session_subject(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT subject FROM admin_sessions WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Mark a session as freshly re-authenticated at the identity provider.
pub async fn mark_stepped_up(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE admin_sessions SET stepped_up_at = now() WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Use a step-up made in the last `minutes` (once): true if there was one.
pub async fn take_step_up(pool: &PgPool, id: Uuid, minutes: i32) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE admin_sessions SET stepped_up_at = NULL
          WHERE id = $1 AND stepped_up_at > now() - make_interval(mins => $2)
            AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(id)
    .bind(minutes)
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}
