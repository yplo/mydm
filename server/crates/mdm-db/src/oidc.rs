// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Identity provider settings (`identity_providers`, one per tenant), OIDC login state and admin
//! sessions (PLAN.md, "Role-based access control for admins": "OIDC and LDAP groups map to admin
//! roles"; docs/design/identity-sso-and-sign-in-security.md, "Server, database and API").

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
    /// `oidc` (the only kind the console signs in with so far) or `saml`.
    pub kind: String,
    /// `sub`, or `entra_oid` (the person is the token's `tid` + `oid`).
    pub subject_mode: String,
    /// Claim with app roles, matched against the role mappings like groups.
    pub roles_claim: String,
    /// When set, groups are looked up in Microsoft Graph only for tokens of this tenant (`tid`).
    pub graph_tenant_id: Option<String>,
    /// Microsoft Graph, asked for the person's groups when the token left them out (overage).
    pub graph_base_url: String,
    /// How MyDM proves itself at the token endpoint: `client_secret`, or `private_key_jwt` with
    /// the active key of [`crate::oidc_client_keys`].
    pub client_auth: String,
}

/// What [`upsert`] stores besides the sealed secret (kept when `None`).
pub struct ProviderValues<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub groups_claim: &'a str,
    pub role_mappings: &'a Value,
    pub subject_mode: &'a str,
    pub roles_claim: &'a str,
    pub graph_tenant_id: Option<&'a str>,
    pub graph_base_url: &'a str,
    pub client_auth: &'a str,
}

pub async fn upsert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    v: &ProviderValues<'_>,
    secret_enc: Option<&str>,
    actor: &str,
) -> sqlx::Result<Provider> {
    sqlx::query_as(
        "INSERT INTO identity_providers (tenant_id, kind, issuer, client_id, client_secret_enc, redirect_uri,
                groups_claim, role_mappings, updated_by, subject_mode, roles_claim, graph_tenant_id, graph_base_url, client_auth)
         VALUES ($1, 'oidc', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (tenant_id) DO UPDATE SET kind = 'oidc', issuer = $2, client_id = $3,
             client_secret_enc = COALESCE($4, identity_providers.client_secret_enc), redirect_uri = $5,
             groups_claim = $6, role_mappings = $7, updated_by = $8, updated_at = now(),
             subject_mode = $9, roles_claim = $10, graph_tenant_id = $11, graph_base_url = $12,
             client_auth = $13
         RETURNING *",
    )
    .bind(tenant_id)
    .bind(v.issuer)
    .bind(v.client_id)
    .bind(secret_enc)
    .bind(v.redirect_uri)
    .bind(v.groups_claim)
    .bind(v.role_mappings)
    .bind(actor)
    .bind(v.subject_mode)
    .bind(v.roles_claim)
    .bind(v.graph_tenant_id)
    .bind(v.graph_base_url)
    .bind(v.client_auth)
    .fetch_one(conn)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<Provider>> {
    sqlx::query_as("SELECT * FROM identity_providers WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
}

/// Which kind of provider is set up and when an admin last changed it, locked until the transaction
/// ends. The daily refresh of SAML metadata doesn't count as a change.
pub async fn stamp(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Option<(String, DateTime<Utc>)>> {
    sqlx::query_as(
        "SELECT kind, updated_at FROM identity_providers WHERE tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant_id)
    .fetch_optional(conn)
    .await
}

pub async fn start_login(
    pool: &PgPool,
    tenant_id: Uuid,
    state: &str,
    nonce: &str,
    verifier: &str,
) -> sqlx::Result<()> {
    start_broker_login(pool, tenant_id, state, nonce, verifier, None).await
}

/// Start a login; with `signin_request`, one for the sign-in broker's page, continued at the
/// callback for that request instead of making a console session.
pub async fn start_broker_login(
    pool: &PgPool,
    tenant_id: Uuid,
    state: &str,
    nonce: &str,
    verifier: &str,
    signin_request: Option<Uuid>,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM oidc_logins WHERE created_at < now() - interval '10 minutes'")
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO oidc_logins (state, tenant_id, nonce, pkce_verifier, signin_request_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(state)
    .bind(tenant_id)
    .bind(nonce)
    .bind(verifier)
    .bind(signin_request)
    .execute(pool)
    .await?;
    Ok(())
}

/// Start an upstream sign-in for the SSO page's flow `flow_id`: the callback continues that flow.
pub async fn start_sso_login(
    pool: &PgPool,
    tenant_id: Uuid,
    state: &str,
    nonce: &str,
    verifier: &str,
    flow_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM oidc_logins WHERE created_at < now() - interval '10 minutes'")
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO oidc_logins (state, tenant_id, nonce, pkce_verifier, sso_flow_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(state)
    .bind(tenant_id)
    .bind(nonce)
    .bind(verifier)
    .bind(flow_id)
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

/// A login started in the last 10 minutes, taken (deleted) at the callback.
#[derive(Debug, FromRow)]
pub struct Login {
    pub tenant_id: Uuid,
    pub nonce: String,
    pub pkce_verifier: String,
    /// A step-up of this console session.
    pub step_up_session: Option<Uuid>,
    /// A sign-in on the broker page for this request.
    pub signin_request_id: Option<Uuid>,
    /// An upstream sign-in from the SSO sign-in page, for this flow
    /// (docs/design/identity-sso-and-sign-in-security.md, "Federation with the external providers").
    #[sqlx(default)]
    pub sso_flow_id: Option<Uuid>,
}

pub async fn take_login(pool: &PgPool, state: &str) -> sqlx::Result<Option<Login>> {
    sqlx::query_as(
        "DELETE FROM oidc_logins WHERE state = $1 AND protocol = 'oidc'
           AND created_at > now() - interval '10 minutes'
         RETURNING tenant_id, nonce, pkce_verifier, step_up_session, signin_request_id, sso_flow_id",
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
    /// The person's own session, when this one has another account's rights (`crate::impersonation`).
    #[sqlx(default)]
    pub own_session_id: Option<Uuid>,
    #[sqlx(default)]
    pub impersonated_user_id: Option<Uuid>,
    /// That account's username.
    #[sqlx(default)]
    pub impersonated: Option<String>,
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
        "SELECT s.id, s.tenant_id, s.subject, s.display, s.role, s.device_group_ids, s.expires_at,
                s.own_session_id, s.impersonated_user_id, u.username AS impersonated
           FROM admin_sessions s
           LEFT JOIN admin_sessions own ON own.id = s.own_session_id
           LEFT JOIN admin_users u ON u.id = s.impersonated_user_id
          WHERE s.token_hash = ANY($1) AND s.revoked_at IS NULL AND s.expires_at > now()
            AND (s.own_session_id IS NULL
                 OR (own.revoked_at IS NULL AND own.expires_at > now()
                     AND u.disabled_at IS NULL AND u.deleted_at IS NULL))",
    )
    .bind(hashes)
    .fetch_optional(pool)
    .await
}

/// Idle timeout (`auth.idle_minutes`, 0 = off): whether session `id` has seen activity within
/// `idle_minutes`; if so, record this request as activity from `idle_secs` ago (0 = now). The console
/// sends how long the person has not touched it (`X-MyDM-Idle`), so its own background refreshes don't
/// keep an unattended session alive. `last_seen_at` only moves forward and is written at most every 30
/// seconds, so a busy console doesn't write on every request. Sessions idle too long are revoked.
pub async fn touch_session(
    pool: &PgPool,
    id: Uuid,
    idle_minutes: i64,
    idle_secs: i64,
) -> sqlx::Result<bool> {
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
            "UPDATE admin_sessions SET last_seen_at = now() - make_interval(secs => $2::double precision)
              WHERE id = $1
                AND COALESCE(last_seen_at, created_at) < now() - make_interval(secs => $2::double precision) - interval '30 seconds'",
        )
        .bind(id)
        .bind(idle_secs.max(0) as f64)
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

/// When session `id` ends by itself, and when it was last used, for the console's sign-out notice.
pub async fn session_times(
    pool: &PgPool,
    id: Uuid,
) -> sqlx::Result<Option<(DateTime<Utc>, DateTime<Utc>)>> {
    sqlx::query_as(
        "SELECT expires_at, COALESCE(last_seen_at, created_at) FROM admin_sessions WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Sign out. Signing out while using another account's rights also ends the person's own session.
pub async fn end_session(pool: &PgPool, hashes: &[String]) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now()
          WHERE revoked_at IS NULL AND (token_hash = ANY($1)
             OR id IN (SELECT own_session_id FROM admin_sessions WHERE token_hash = ANY($1)))",
    )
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
