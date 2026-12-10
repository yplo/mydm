// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! MyDM as an OpenID Connect provider for web apps (docs/design/identity-sso-and-sign-in-security.md,
//! "MyDM as an identity provider (SSO for web apps)"): registered apps and their secrets, sign-ins
//! in progress, SSO sessions, authorization codes, refresh token families, access token IDs,
//! consents, one-time markers, browser passkeys and the token signing keys (`secret_keys` purpose
//! `sso_oidc`). Secrets, codes, cookies and tokens are stored only as hashes.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// A registered app.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct App {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: String,
    pub launch_url: Option<String>,
    pub template: Option<String>,
    pub protocol: String,
    pub client_id: String,
    pub client_type: String,
    pub auth_method: String,
    pub jwks_url: Option<String>,
    pub jwks: Option<Value>,
    pub redirect_uris: Vec<String>,
    pub post_logout_uris: Vec<String>,
    pub backchannel_logout_uri: Option<String>,
    pub scopes: Vec<String>,
    pub claims: Value,
    pub allowed_groups: Vec<Uuid>,
    pub allow_everyone: bool,
    pub paused: bool,
    pub id_token_alg: String,
    pub access_token_minutes: i32,
    pub id_token_minutes: i32,
    pub refresh_idle_minutes: i32,
    pub refresh_max_days: i32,
    pub require_second_factor: bool,
    pub accept_device_verified_mfa: bool,
    pub consent: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const APP_COLS: &str = "id, tenant_id, name, description, launch_url, template, protocol, client_id,
    client_type, auth_method, jwks_url, jwks, redirect_uris, post_logout_uris, backchannel_logout_uri,
    scopes, claims, allowed_groups, allow_everyone, paused, id_token_alg, access_token_minutes,
    id_token_minutes, refresh_idle_minutes, refresh_max_days, require_second_factor,
    accept_device_verified_mfa, consent, created_by, created_at, updated_at";

/// The editable fields of an app.
#[derive(Debug, Clone)]
pub struct AppFields {
    pub name: String,
    pub description: String,
    pub launch_url: Option<String>,
    pub template: Option<String>,
    pub client_type: String,
    pub auth_method: String,
    pub jwks_url: Option<String>,
    pub jwks: Option<Value>,
    pub redirect_uris: Vec<String>,
    pub post_logout_uris: Vec<String>,
    pub backchannel_logout_uri: Option<String>,
    pub scopes: Vec<String>,
    pub claims: Value,
    pub allowed_groups: Vec<Uuid>,
    pub allow_everyone: bool,
    pub paused: bool,
    pub id_token_alg: String,
    pub access_token_minutes: i32,
    pub id_token_minutes: i32,
    pub refresh_idle_minutes: i32,
    pub refresh_max_days: i32,
    pub require_second_factor: bool,
    pub accept_device_verified_mfa: bool,
    pub consent: String,
}

pub async fn apps(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<App>> {
    sqlx::query_as(&format!(
        "SELECT {APP_COLS} FROM sso_apps WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY lower(name)"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn app(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<App>> {
    sqlx::query_as(&format!(
        "SELECT {APP_COLS} FROM sso_apps WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn app_by_client_id(
    pool: &PgPool,
    tenant_id: Uuid,
    client_id: &str,
) -> sqlx::Result<Option<App>> {
    sqlx::query_as(&format!(
        "SELECT {APP_COLS} FROM sso_apps WHERE tenant_id = $1 AND client_id = $2 AND deleted_at IS NULL"
    ))
    .bind(tenant_id)
    .bind(client_id)
    .fetch_optional(pool)
    .await
}

pub async fn insert_app(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    client_id: &str,
    f: &AppFields,
    by: &str,
) -> sqlx::Result<App> {
    sqlx::query_as(&format!(
        "INSERT INTO sso_apps (id, tenant_id, client_id, created_by, name, description, launch_url,
            template, client_type, auth_method, jwks_url, jwks, redirect_uris, post_logout_uris,
            backchannel_logout_uri, scopes, claims, allowed_groups, allow_everyone, paused,
            id_token_alg, access_token_minutes, id_token_minutes, refresh_idle_minutes,
            refresh_max_days, require_second_factor, consent, accept_device_verified_mfa)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,
            $24,$25,$26,$27,$28)
         RETURNING {APP_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(client_id)
    .bind(by)
    .bind(&f.name)
    .bind(&f.description)
    .bind(&f.launch_url)
    .bind(&f.template)
    .bind(&f.client_type)
    .bind(&f.auth_method)
    .bind(&f.jwks_url)
    .bind(&f.jwks)
    .bind(&f.redirect_uris)
    .bind(&f.post_logout_uris)
    .bind(&f.backchannel_logout_uri)
    .bind(&f.scopes)
    .bind(&f.claims)
    .bind(&f.allowed_groups)
    .bind(f.allow_everyone)
    .bind(f.paused)
    .bind(&f.id_token_alg)
    .bind(f.access_token_minutes)
    .bind(f.id_token_minutes)
    .bind(f.refresh_idle_minutes)
    .bind(f.refresh_max_days)
    .bind(f.require_second_factor)
    .bind(&f.consent)
    .bind(f.accept_device_verified_mfa)
    .fetch_one(conn)
    .await
}

pub async fn update_app(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    f: &AppFields,
) -> sqlx::Result<Option<App>> {
    sqlx::query_as(&format!(
        "UPDATE sso_apps SET name = $3, description = $4, launch_url = $5, template = $6,
            client_type = $7, auth_method = $8, jwks_url = $9, jwks = $10, redirect_uris = $11,
            post_logout_uris = $12, backchannel_logout_uri = $13, scopes = $14, claims = $15,
            allowed_groups = $16, allow_everyone = $17, paused = $18, id_token_alg = $19,
            access_token_minutes = $20, id_token_minutes = $21, refresh_idle_minutes = $22,
            refresh_max_days = $23, require_second_factor = $24, consent = $25,
            accept_device_verified_mfa = $26, updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL
         RETURNING {APP_COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(&f.name)
    .bind(&f.description)
    .bind(&f.launch_url)
    .bind(&f.template)
    .bind(&f.client_type)
    .bind(&f.auth_method)
    .bind(&f.jwks_url)
    .bind(&f.jwks)
    .bind(&f.redirect_uris)
    .bind(&f.post_logout_uris)
    .bind(&f.backchannel_logout_uri)
    .bind(&f.scopes)
    .bind(&f.claims)
    .bind(&f.allowed_groups)
    .bind(f.allow_everyone)
    .bind(f.paused)
    .bind(&f.id_token_alg)
    .bind(f.access_token_minutes)
    .bind(f.id_token_minutes)
    .bind(f.refresh_idle_minutes)
    .bind(f.refresh_max_days)
    .bind(f.require_second_factor)
    .bind(&f.consent)
    .bind(f.accept_device_verified_mfa)
    .fetch_optional(conn)
    .await
}

/// Delete an app (kept for the audit trail) and end everything it was given.
pub async fn delete_app(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    let done = sqlx::query(
        "UPDATE sso_apps SET deleted_at = now(), client_id = client_id || '#deleted-' || id
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        == 1;
    if done {
        revoke_app_tokens(conn, id, "app_deleted").await?;
        sqlx::query("UPDATE sso_app_secrets SET revoked_at = now() WHERE app_id = $1 AND revoked_at IS NULL")
            .bind(id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(done)
}

/// Revoke every refresh and access token of an app.
pub async fn revoke_app_tokens(
    conn: &mut PgConnection,
    app_id: Uuid,
    reason: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE sso_refresh_tokens SET revoked_at = now(), revoked_reason = $2
         WHERE app_id = $1 AND revoked_at IS NULL",
    )
    .bind(app_id)
    .bind(reason)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE sso_access_tokens SET revoked_at = now() WHERE app_id = $1 AND revoked_at IS NULL",
    )
    .bind(app_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Secret {
    pub id: Uuid,
    #[serde(skip)]
    pub hash: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

pub async fn add_secret(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    app_id: Uuid,
    hash: &str,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO sso_app_secrets (id, tenant_id, app_id, hash) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(app_id)
    .bind(hash)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Secrets of an app, newest first (revoked ones too, for the console).
pub async fn secrets(pool: &PgPool, app_id: Uuid) -> sqlx::Result<Vec<Secret>> {
    sqlx::query_as(
        "SELECT id, hash, created_at, expires_at, revoked_at FROM sso_app_secrets
         WHERE app_id = $1 ORDER BY created_at DESC",
    )
    .bind(app_id)
    .fetch_all(pool)
    .await
}

pub async fn revoke_secret(conn: &mut PgConnection, app_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE sso_app_secrets SET revoked_at = now() WHERE app_id = $1 AND id = $2 AND revoked_at IS NULL",
    )
    .bind(app_id)
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// A sign-in in progress.
#[derive(Debug, Clone, FromRow)]
pub struct Flow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub browser_hash: String,
    pub app_id: Option<Uuid>,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub prompt: Option<String>,
    pub max_age: Option<i32>,
    pub acr_values: Option<String>,
    pub end_user_id: Option<Uuid>,
    pub stage: String,
    pub amr: Vec<String>,
    pub upstream: Option<String>,
    pub challenge: Option<String>,
    pub expires_at: DateTime<Utc>,
    /// The device session this sign-in came from (contract §41).
    pub device_session_id: Option<Uuid>,
    /// When the person signed in to the OS, until they prove something in the browser itself.
    pub device_auth_time: Option<DateTime<Utc>>,
}

pub struct NewFlow<'a> {
    pub tenant_id: Uuid,
    pub browser_hash: &'a str,
    pub app_id: Option<Uuid>,
    pub redirect_uri: &'a str,
    pub scope: &'a str,
    pub state: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub code_challenge: &'a str,
    pub prompt: Option<&'a str>,
    pub max_age: Option<i32>,
    pub acr_values: Option<&'a str>,
    pub expires_at: DateTime<Utc>,
}

pub async fn create_flow(pool: &PgPool, f: &NewFlow<'_>) -> sqlx::Result<Uuid> {
    sqlx::query("DELETE FROM sso_flows WHERE expires_at < now()")
        .execute(pool)
        .await?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sso_flows (id, tenant_id, browser_hash, app_id, redirect_uri, scope, state, nonce,
            code_challenge, prompt, max_age, acr_values, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(id)
    .bind(f.tenant_id)
    .bind(f.browser_hash)
    .bind(f.app_id)
    .bind(f.redirect_uri)
    .bind(f.scope)
    .bind(f.state)
    .bind(f.nonce)
    .bind(f.code_challenge)
    .bind(f.prompt)
    .bind(f.max_age)
    .bind(f.acr_values)
    .bind(f.expires_at)
    .execute(pool)
    .await?;
    Ok(id)
}

/// A live flow of this browser.
pub async fn flow(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
    browser_hash: &str,
) -> sqlx::Result<Option<Flow>> {
    sqlx::query_as(
        "SELECT * FROM sso_flows WHERE tenant_id = $1 AND id = $2 AND browser_hash = $3 AND expires_at > now()",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(browser_hash)
    .fetch_optional(pool)
    .await
}

/// A live flow by ID alone (the upstream provider's callback carries no cookie of ours on
/// another site's redirect; the flow's own browser check happens when the page is shown again).
pub async fn flow_by_id(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Flow>> {
    sqlx::query_as(
        "SELECT * FROM sso_flows WHERE tenant_id = $1 AND id = $2 AND expires_at > now()",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn set_flow(
    pool: &PgPool,
    id: Uuid,
    end_user_id: Option<Uuid>,
    stage: &str,
    amr: &[String],
    upstream: Option<&str>,
    challenge: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE sso_flows SET end_user_id = $2, stage = $3, amr = $4, upstream = $5, challenge = $6
         WHERE id = $1",
    )
    .bind(id)
    .bind(end_user_id)
    .bind(stage)
    .bind(amr)
    .bind(upstream)
    .bind(challenge)
    .execute(pool)
    .await?;
    Ok(())
}

/// The flow's person comes from a device session (contract §41).
pub async fn set_flow_device(
    conn: &mut PgConnection,
    id: Uuid,
    d: &crate::device_sso::DeviceSession,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE sso_flows SET end_user_id = $2, stage = 'authenticated', amr = $3, upstream = NULL,
            challenge = NULL, device_session_id = $4, device_auth_time = $5
         WHERE id = $1",
    )
    .bind(id)
    .bind(d.end_user_id)
    .bind(&d.amr)
    .bind(d.id)
    .bind(d.auth_time)
    .execute(conn)
    .await?;
    Ok(())
}

/// The person proved something in the browser: the sign-in's time is now.
pub async fn flow_interactive(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE sso_flows SET device_auth_time = NULL WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn delete_flow(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sso_flows WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// An SSO session.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Session {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub end_user_id: Uuid,
    pub amr: Vec<String>,
    pub auth_time: DateTime<Utc>,
    pub upstream: Option<String>,
    pub user_agent: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub ended_reason: Option<String>,
    /// The device session it came from; it ends with that one (contract §41).
    pub device_session_id: Option<Uuid>,
    /// When the person last proved something in the browser itself.
    pub interactive_at: Option<DateTime<Utc>>,
}

const SESSION_COLS: &str = "id, tenant_id, end_user_id, amr, auth_time, upstream, user_agent,
    created_at, last_seen_at, expires_at, ended_at, ended_reason, device_session_id, interactive_at";

#[allow(clippy::too_many_arguments)]
pub async fn create_session(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
    cookie_hash: &str,
    amr: &[String],
    auth_time: DateTime<Utc>,
    upstream: Option<&str>,
    user_agent: &str,
    expires_at: DateTime<Utc>,
    device_session_id: Option<Uuid>,
    interactive: bool,
) -> sqlx::Result<Session> {
    sqlx::query_as(&format!(
        "INSERT INTO sso_sessions (id, tenant_id, end_user_id, cookie_hash, amr, auth_time, upstream,
            user_agent, expires_at, device_session_id, interactive_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, CASE WHEN $11 THEN now() END) RETURNING {SESSION_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(cookie_hash)
    .bind(amr)
    .bind(auth_time)
    .bind(upstream)
    .bind(user_agent)
    .bind(expires_at)
    .bind(device_session_id)
    .bind(interactive)
    .fetch_one(conn)
    .await
}

/// The live session behind a cookie, touched (`last_seen_at`) unless idle for `idle_minutes`.
/// A session that came from a device (contract §41) counts only while the device's does.
pub async fn session_by_cookie(
    pool: &PgPool,
    tenant_id: Uuid,
    cookie_hash: &str,
    idle_minutes: i64,
) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(&format!(
        "UPDATE sso_sessions s SET last_seen_at = now()
         WHERE s.tenant_id = $1 AND s.cookie_hash = $2 AND s.ended_at IS NULL AND s.expires_at > now()
           AND s.last_seen_at > now() - make_interval(mins => $3::int)
           AND EXISTS (SELECT 1 FROM end_users u WHERE u.id = s.end_user_id AND u.disabled_at IS NULL)
           AND (s.device_session_id IS NULL OR EXISTS (
                SELECT 1 FROM device_sso_sessions d WHERE d.id = s.device_session_id
                   AND d.ended_at IS NULL AND d.last_seen_at > now() - make_interval(mins => $3::int)
                   AND device_sso_allowed(d.device_id, d.end_user_id, d.account)))
         RETURNING {SESSION_COLS}"
    ))
    .bind(tenant_id)
    .bind(cookie_hash)
    .bind(idle_minutes as i32)
    .fetch_optional(pool)
    .await
}

pub async fn session(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(&format!(
        "SELECT {SESSION_COLS} FROM sso_sessions WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// A session that may still get its apps tokens: not ended or expired, and the device session it
/// came from (if any) still counts.
pub async fn live_session(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
    idle_minutes: i64,
) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(&format!(
        "SELECT {SESSION_COLS} FROM sso_sessions s
         WHERE s.tenant_id = $1 AND s.id = $2 AND s.ended_at IS NULL AND s.expires_at > now()
           AND (s.device_session_id IS NULL OR EXISTS (
                SELECT 1 FROM device_sso_sessions d WHERE d.id = s.device_session_id
                   AND d.ended_at IS NULL AND d.last_seen_at > now() - make_interval(mins => $3::int)
                   AND device_sso_allowed(d.device_id, d.end_user_id, d.account)))"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(idle_minutes as i32)
    .fetch_optional(pool)
    .await
}

/// Raise a session's factors after a step-up, or set its time after another sign-in.
/// `interactive`: the person did it in the browser.
pub async fn step_up_session(
    conn: &mut PgConnection,
    id: Uuid,
    amr: &[String],
    auth_time: DateTime<Utc>,
    interactive: bool,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE sso_sessions SET amr = $2, auth_time = $3,
            interactive_at = CASE WHEN $4 THEN now() ELSE interactive_at END
         WHERE id = $1",
    )
    .bind(id)
    .bind(amr)
    .bind(auth_time)
    .bind(interactive)
    .execute(conn)
    .await?;
    Ok(())
}

/// End sessions (one, or every one of a person) and revoke their tokens. Returns the ended
/// sessions with the apps each gave tokens to, for back-channel logout.
pub async fn end_sessions(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    session_id: Option<Uuid>,
    end_user_id: Option<Uuid>,
    reason: &str,
) -> sqlx::Result<Vec<(Uuid, Uuid, Vec<Uuid>)>> {
    let ended: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "UPDATE sso_sessions SET ended_at = now(), ended_reason = $4
         WHERE tenant_id = $1 AND ended_at IS NULL
           AND ($2::uuid IS NULL OR id = $2) AND ($3::uuid IS NULL OR end_user_id = $3)
           AND ($2::uuid IS NOT NULL OR $3::uuid IS NOT NULL)
         RETURNING id, end_user_id",
    )
    .bind(tenant_id)
    .bind(session_id)
    .bind(end_user_id)
    .bind(reason)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::new();
    for (sid, uid) in ended {
        sqlx::query(
            "UPDATE sso_refresh_tokens SET revoked_at = now(), revoked_reason = $2
             WHERE session_id = $1 AND revoked_at IS NULL",
        )
        .bind(sid)
        .bind(reason)
        .execute(&mut *conn)
        .await?;
        sqlx::query("UPDATE sso_access_tokens SET revoked_at = now() WHERE session_id = $1 AND revoked_at IS NULL")
            .bind(sid)
            .execute(&mut *conn)
            .await?;
        let apps: Vec<Uuid> =
            sqlx::query_scalar("SELECT app_id FROM sso_session_apps WHERE session_id = $1")
                .bind(sid)
                .fetch_all(&mut *conn)
                .await?;
        out.push((sid, uid, apps));
    }
    Ok(out)
}

/// Revoke every token of a person (sign out everywhere, disabled), sessions included.
pub async fn revoke_person(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
    reason: &str,
) -> sqlx::Result<Vec<(Uuid, Uuid, Vec<Uuid>)>> {
    crate::device_sso::end_of_person(conn, tenant_id, end_user_id, reason).await?;
    let ended = end_sessions(conn, tenant_id, None, Some(end_user_id), reason).await?;
    sqlx::query(
        "UPDATE sso_refresh_tokens SET revoked_at = now(), revoked_reason = $3
         WHERE tenant_id = $1 AND end_user_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(reason)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE sso_access_tokens SET revoked_at = now() WHERE tenant_id = $1 AND end_user_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .execute(&mut *conn)
    .await?;
    Ok(ended)
}

/// End every session of the tenant and revoke every token (SSO switched off, emergency key
/// rotation).
pub async fn end_all(conn: &mut PgConnection, tenant_id: Uuid, reason: &str) -> sqlx::Result<u64> {
    sqlx::query(
        "UPDATE device_sso_sessions SET ended_at = now(), ended_reason = $2
         WHERE tenant_id = $1 AND ended_at IS NULL",
    )
    .bind(tenant_id)
    .bind(reason)
    .execute(&mut *conn)
    .await?;
    let n = sqlx::query(
        "UPDATE sso_sessions SET ended_at = now(), ended_reason = $2 WHERE tenant_id = $1 AND ended_at IS NULL",
    )
    .bind(tenant_id)
    .bind(reason)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query(
        "UPDATE sso_refresh_tokens SET revoked_at = now(), revoked_reason = $2 WHERE tenant_id = $1 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(reason)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE sso_access_tokens SET revoked_at = now() WHERE tenant_id = $1 AND revoked_at IS NULL")
        .bind(tenant_id)
        .execute(&mut *conn)
        .await?;
    Ok(n)
}

/// Live sessions, of one person or all.
pub async fn sessions(
    pool: &PgPool,
    tenant_id: Uuid,
    end_user_id: Option<Uuid>,
) -> sqlx::Result<Vec<Session>> {
    sqlx::query_as(&format!(
        "SELECT {SESSION_COLS} FROM sso_sessions
         WHERE tenant_id = $1 AND ended_at IS NULL AND expires_at > now()
           AND ($2::uuid IS NULL OR end_user_id = $2)
         ORDER BY last_seen_at DESC LIMIT 500"
    ))
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_all(pool)
    .await
}

pub async fn add_session_app(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    session_id: Uuid,
    app_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO sso_session_apps (session_id, app_id, tenant_id) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(session_id)
    .bind(app_id)
    .bind(tenant_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// An authorization code.
#[derive(Debug, Clone, FromRow)]
pub struct Code {
    pub tenant_id: Uuid,
    pub app_id: Uuid,
    pub session_id: Uuid,
    pub end_user_id: Uuid,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub auth_time: DateTime<Utc>,
    pub amr: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub family_id: Option<Uuid>,
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_code(
    conn: &mut PgConnection,
    code_hash: &str,
    tenant_id: Uuid,
    app_id: Uuid,
    session: &Session,
    redirect_uri: &str,
    scope: &str,
    nonce: Option<&str>,
    code_challenge: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sso_codes WHERE expires_at < now() - interval '1 day'")
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO sso_codes (code_hash, tenant_id, app_id, session_id, end_user_id, redirect_uri,
            scope, nonce, code_challenge, auth_time, amr, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(code_hash)
    .bind(tenant_id)
    .bind(app_id)
    .bind(session.id)
    .bind(session.end_user_id)
    .bind(redirect_uri)
    .bind(scope)
    .bind(nonce)
    .bind(code_challenge)
    .bind(session.auth_time)
    .bind(&session.amr)
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Take a code: marks it used and returns it with `used_at` as it was before (so a second use is
/// seen as `Some(used_at)`).
pub async fn take_code(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    code_hash: &str,
) -> sqlx::Result<Option<Code>> {
    let row: Option<Code> = sqlx::query_as(
        "SELECT tenant_id, app_id, session_id, end_user_id, redirect_uri, scope, nonce, code_challenge,
                auth_time, amr, expires_at, used_at, family_id
           FROM sso_codes WHERE tenant_id = $1 AND code_hash = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(code_hash)
    .fetch_optional(&mut *conn)
    .await?;
    if row.as_ref().is_some_and(|c| c.used_at.is_none()) {
        sqlx::query("UPDATE sso_codes SET used_at = now() WHERE code_hash = $1")
            .bind(code_hash)
            .execute(&mut *conn)
            .await?;
    }
    Ok(row)
}

pub async fn set_code_family(
    conn: &mut PgConnection,
    code_hash: &str,
    family_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE sso_codes SET family_id = $2 WHERE code_hash = $1")
        .bind(code_hash)
        .bind(family_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Revoke a refresh token family and its access tokens (a code or refresh token used twice).
pub async fn revoke_family(
    conn: &mut PgConnection,
    family_id: Uuid,
    reason: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE sso_refresh_tokens SET revoked_at = now(), revoked_reason = $2
         WHERE family_id = $1 AND revoked_at IS NULL",
    )
    .bind(family_id)
    .bind(reason)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE sso_access_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL")
        .bind(family_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// A refresh token.
#[derive(Debug, Clone, FromRow)]
pub struct Refresh {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub family_id: Uuid,
    pub app_id: Uuid,
    pub session_id: Option<Uuid>,
    pub end_user_id: Uuid,
    pub scope: String,
    pub auth_time: DateTime<Utc>,
    pub amr: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub family_expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

pub struct NewRefresh<'a> {
    pub tenant_id: Uuid,
    pub token_hash: &'a str,
    pub family_id: Uuid,
    pub app_id: Uuid,
    pub session_id: Option<Uuid>,
    pub end_user_id: Uuid,
    pub scope: &'a str,
    pub auth_time: DateTime<Utc>,
    pub amr: &'a [String],
    pub expires_at: DateTime<Utc>,
    pub family_expires_at: DateTime<Utc>,
}

pub async fn insert_refresh(conn: &mut PgConnection, r: &NewRefresh<'_>) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO sso_refresh_tokens (id, tenant_id, token_hash, family_id, app_id, session_id,
            end_user_id, scope, auth_time, amr, expires_at, family_expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(Uuid::now_v7())
    .bind(r.tenant_id)
    .bind(r.token_hash)
    .bind(r.family_id)
    .bind(r.app_id)
    .bind(r.session_id)
    .bind(r.end_user_id)
    .bind(r.scope)
    .bind(r.auth_time)
    .bind(r.amr)
    .bind(r.expires_at)
    .bind(r.family_expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// A refresh token by hash, locked, marked used if it wasn't (the previous `used_at` is returned).
pub async fn take_refresh(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    token_hash: &str,
) -> sqlx::Result<Option<Refresh>> {
    let row: Option<Refresh> = sqlx::query_as(
        "SELECT id, tenant_id, family_id, app_id, session_id, end_user_id, scope, auth_time, amr,
                expires_at, family_expires_at, used_at, revoked_at
           FROM sso_refresh_tokens WHERE tenant_id = $1 AND token_hash = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(token_hash)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(r) = row.as_ref().filter(|r| r.used_at.is_none()) {
        sqlx::query("UPDATE sso_refresh_tokens SET used_at = now() WHERE id = $1")
            .bind(r.id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(row)
}

/// Revoke one refresh token (RFC 7009 revocation by the app).
pub async fn revoke_refresh(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    app_id: Uuid,
    token_hash: &str,
) -> sqlx::Result<bool> {
    let fam: Option<Uuid> = sqlx::query_scalar(
        "SELECT family_id FROM sso_refresh_tokens WHERE tenant_id = $1 AND app_id = $2 AND token_hash = $3",
    )
    .bind(tenant_id)
    .bind(app_id)
    .bind(token_hash)
    .fetch_optional(&mut *conn)
    .await?;
    match fam {
        Some(f) => {
            revoke_family(conn, f, "revoked_by_app").await?;
            Ok(true)
        }
        None => Ok(false),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_access(
    conn: &mut PgConnection,
    jti: Uuid,
    tenant_id: Uuid,
    app_id: Uuid,
    session_id: Option<Uuid>,
    family_id: Option<Uuid>,
    end_user_id: Uuid,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sso_access_tokens WHERE expires_at < now() - interval '1 hour'")
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO sso_access_tokens (jti, tenant_id, app_id, session_id, family_id, end_user_id, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(jti)
    .bind(tenant_id)
    .bind(app_id)
    .bind(session_id)
    .bind(family_id)
    .bind(end_user_id)
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether an access token is still good (not revoked, not expired, person not disabled).
pub async fn access_live(pool: &PgPool, tenant_id: Uuid, jti: Uuid) -> sqlx::Result<bool> {
    Ok(sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM sso_access_tokens a JOIN end_users u ON u.id = a.end_user_id
         WHERE a.tenant_id = $1 AND a.jti = $2 AND a.revoked_at IS NULL AND a.expires_at > now()
           AND u.disabled_at IS NULL",
    )
    .bind(tenant_id)
    .bind(jti)
    .fetch_optional(pool)
    .await?
    .is_some())
}

/// What a person gave an app.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Consent {
    pub app_id: Uuid,
    pub scopes: Vec<String>,
    pub granted_at: DateTime<Utc>,
}

pub async fn consent(
    pool: &PgPool,
    end_user_id: Uuid,
    app_id: Uuid,
) -> sqlx::Result<Option<Consent>> {
    sqlx::query_as(
        "SELECT app_id, scopes, granted_at FROM sso_consents
         WHERE end_user_id = $1 AND app_id = $2 AND revoked_at IS NULL",
    )
    .bind(end_user_id)
    .bind(app_id)
    .fetch_optional(pool)
    .await
}

pub async fn grant_consent(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
    app_id: Uuid,
    scopes: &[String],
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO sso_consents (tenant_id, end_user_id, app_id, scopes) VALUES ($1, $2, $3, $4)
         ON CONFLICT (end_user_id, app_id) DO UPDATE SET scopes = $4, granted_at = now(), revoked_at = NULL",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(app_id)
    .bind(scopes)
    .execute(conn)
    .await?;
    Ok(())
}

/// Revoke a consent and the tokens the app got from it.
pub async fn revoke_consent(
    conn: &mut PgConnection,
    end_user_id: Uuid,
    app_id: Uuid,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE sso_consents SET revoked_at = now() WHERE end_user_id = $1 AND app_id = $2 AND revoked_at IS NULL",
    )
    .bind(end_user_id)
    .bind(app_id)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query(
        "UPDATE sso_refresh_tokens SET revoked_at = now(), revoked_reason = 'consent_revoked'
         WHERE end_user_id = $1 AND app_id = $2 AND revoked_at IS NULL",
    )
    .bind(end_user_id)
    .bind(app_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE sso_access_tokens SET revoked_at = now() WHERE end_user_id = $1 AND app_id = $2 AND revoked_at IS NULL",
    )
    .bind(end_user_id)
    .bind(app_id)
    .execute(&mut *conn)
    .await?;
    Ok(n == 1)
}

pub async fn consents_of(pool: &PgPool, end_user_id: Uuid) -> sqlx::Result<Vec<Consent>> {
    sqlx::query_as(
        "SELECT app_id, scopes, granted_at FROM sso_consents WHERE end_user_id = $1 AND revoked_at IS NULL",
    )
    .bind(end_user_id)
    .fetch_all(pool)
    .await
}

/// Mark `key` used until `expires_at`; false when it was used already.
pub async fn use_once(
    pool: &PgPool,
    tenant_id: Uuid,
    key: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<bool> {
    sqlx::query("DELETE FROM sso_used_once WHERE expires_at < now()")
        .execute(pool)
        .await?;
    Ok(sqlx::query(
        "INSERT INTO sso_used_once (tenant_id, key, expires_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(key)
    .bind(expires_at)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// A browser passkey.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Passkey {
    pub id: Uuid,
    pub end_user_id: Uuid,
    pub credential_id: String,
    #[serde(skip)]
    pub public_key: Vec<u8>,
    pub sign_count: i64,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

pub async fn passkeys(pool: &PgPool, end_user_id: Uuid) -> sqlx::Result<Vec<Passkey>> {
    sqlx::query_as(
        "SELECT id, end_user_id, credential_id, public_key, sign_count, label, created_at, last_used_at
           FROM sso_passkeys WHERE end_user_id = $1 AND removed_at IS NULL ORDER BY created_at",
    )
    .bind(end_user_id)
    .fetch_all(pool)
    .await
}

pub async fn add_passkey(
    pool: &PgPool,
    tenant_id: Uuid,
    end_user_id: Uuid,
    credential_id: &str,
    public_key: &[u8],
    sign_count: i64,
    label: &str,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO sso_passkeys (id, tenant_id, end_user_id, credential_id, public_key, sign_count, label)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(credential_id)
    .bind(public_key)
    .bind(sign_count)
    .bind(label)
    .execute(pool)
    .await?;
    Ok(id)
}

pub async fn passkey_used(pool: &PgPool, id: Uuid, sign_count: i64) -> sqlx::Result<()> {
    sqlx::query("UPDATE sso_passkeys SET sign_count = $2, last_used_at = now() WHERE id = $1")
        .bind(id)
        .bind(sign_count)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn remove_passkey(pool: &PgPool, end_user_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE sso_passkeys SET removed_at = now() WHERE end_user_id = $1 AND id = $2 AND removed_at IS NULL",
    )
    .bind(end_user_id)
    .bind(id)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// A token signing key (`secret_keys` purpose `sso_oidc`).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SigningKey {
    pub id: Uuid,
    pub kid: String,
    pub algorithm: String,
    pub status: String,
    #[serde(skip)]
    pub wrapped_key: Option<Vec<u8>>,
    pub public_jwk: Option<Value>,
    pub created_at: DateTime<Utc>,
    pub sign_from: Option<DateTime<Utc>>,
    pub signing_since: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
}

pub async fn signing_keys(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<SigningKey>> {
    sqlx::query_as(
        "SELECT id, kid, algorithm, status, wrapped_key, public_jwk, created_at, sign_from,
                signing_since, retired_at
           FROM secret_keys WHERE tenant_id = $1 AND purpose = 'sso_oidc' ORDER BY created_at",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_signing_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
    algorithm: &str,
    status: &str,
    wrapped: &[u8],
    wrapped_by: &str,
    public_jwk: &Value,
    sign_from: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO secret_keys (id, tenant_id, kid, purpose, algorithm, wrapped_key, wrapped_by_kid,
            status, public_jwk, sign_from, signing_since)
         VALUES ($1, $2, $3, 'sso_oidc', $4, $5, $6, $7, $8, $9,
                 CASE WHEN $7 = 'active' THEN now() END)",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(kid)
    .bind(algorithm)
    .bind(wrapped)
    .bind(wrapped_by)
    .bind(status)
    .bind(public_jwk)
    .bind(sign_from)
    .execute(conn)
    .await?;
    Ok(())
}

/// Make `kid` the active key of its algorithm; the previous active one becomes `retiring`
/// (still published while tokens it signed may live).
pub async fn activate_signing_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
) -> sqlx::Result<bool> {
    let alg: Option<String> = sqlx::query_scalar(
        "SELECT algorithm FROM secret_keys WHERE tenant_id = $1 AND purpose = 'sso_oidc' AND kid = $2 AND status = 'next'",
    )
    .bind(tenant_id)
    .bind(kid)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(alg) = alg else { return Ok(false) };
    sqlx::query(
        "UPDATE secret_keys SET status = 'retiring', retired_at = now()
         WHERE tenant_id = $1 AND purpose = 'sso_oidc' AND algorithm = $2 AND status = 'active'",
    )
    .bind(tenant_id)
    .bind(&alg)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE secret_keys SET status = 'active', signing_since = now()
         WHERE tenant_id = $1 AND purpose = 'sso_oidc' AND kid = $2",
    )
    .bind(tenant_id)
    .bind(kid)
    .execute(&mut *conn)
    .await?;
    Ok(true)
}

/// Stop publishing a key (`retiring` or `next` -> `retired`).
pub async fn retire_signing_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kid: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE secret_keys SET status = 'retired', retired_at = coalesce(retired_at, now())
         WHERE tenant_id = $1 AND purpose = 'sso_oidc' AND kid = $2 AND status IN ('retiring', 'next')",
    )
    .bind(tenant_id)
    .bind(kid)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// Emergency: retire every key of the algorithm at once, active one included.
pub async fn retire_all_of(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    algorithm: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE secret_keys SET status = 'retired', retired_at = coalesce(retired_at, now())
         WHERE tenant_id = $1 AND purpose = 'sso_oidc' AND algorithm = $2 AND status <> 'retired'",
    )
    .bind(tenant_id)
    .bind(algorithm)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Re-wrap a key under the current KEK.
pub async fn rewrap_signing_key(
    pool: &PgPool,
    id: Uuid,
    wrapped: &[u8],
    wrapped_by: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE secret_keys SET wrapped_key = $2, wrapped_by_kid = $3 WHERE id = $1")
        .bind(id)
        .bind(wrapped)
        .bind(wrapped_by)
        .execute(pool)
        .await?;
    Ok(())
}

/// The person an app sees: device user fields, subject and device groups.
#[derive(Debug, Clone, FromRow)]
pub struct Person {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub department: Option<String>,
    pub employee_id: Option<String>,
    pub sso_subject: Uuid,
    pub disabled: bool,
    pub updated_at: DateTime<Utc>,
}

pub async fn person(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Person>> {
    sqlx::query_as(
        "SELECT id, username, display_name, email, department, employee_id, sso_subject,
                disabled_at IS NOT NULL AS disabled, updated_at
           FROM end_users WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// A device user by upstream subject (the sign-in broker's `idp_subject`).
pub async fn person_by_idp_subject(
    pool: &PgPool,
    tenant_id: Uuid,
    subject: &str,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar("SELECT id FROM end_users WHERE tenant_id = $1 AND idp_subject = $2")
        .bind(tenant_id)
        .bind(subject)
        .fetch_optional(pool)
        .await
}

/// The device groups of the devices assigned to a person: `(id, name)`.
pub async fn person_groups(
    pool: &PgPool,
    tenant_id: Uuid,
    end_user_id: Uuid,
) -> sqlx::Result<Vec<(Uuid, String)>> {
    sqlx::query_as(
        "SELECT DISTINCT g.id, g.name FROM devices d JOIN device_groups g ON g.id = d.device_group_id
         WHERE d.tenant_id = $1 AND d.primary_user_id = $2 AND d.status <> 'retired' AND g.deleted_at IS NULL
         ORDER BY g.name",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_all(pool)
    .await
}

/// Purge what has run out (flows, codes, one-time markers, old access token IDs).
pub async fn purge(pool: &PgPool) -> sqlx::Result<()> {
    for q in [
        "DELETE FROM sso_flows WHERE expires_at < now()",
        "DELETE FROM sso_codes WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM sso_used_once WHERE expires_at < now()",
        "DELETE FROM sso_access_tokens WHERE expires_at < now() - interval '1 hour'",
    ] {
        sqlx::query(q).execute(pool).await?;
    }
    Ok(())
}

/// An HOTP factor of `holder_id` was used on the sign-in page: move its counter from `from` to
/// `to` (compare and set, so two pages can't both use one code). The page has no device, so
/// this doesn't go through the device-bound `signin_factors::raise_counter`.
pub async fn hotp_used(
    conn: &mut PgConnection,
    holder_id: Uuid,
    id: Uuid,
    from: i64,
    to: i64,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE signin_factors SET hotp_counter = $4, last_used_at = now()
         WHERE id = $2 AND holder_id = $1 AND kind = 'hotp' AND status = 'active' AND hotp_counter = $3",
    )
    .bind(holder_id)
    .bind(id)
    .bind(from)
    .bind(to)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// A TOTP factor was used on the sign-in page.
pub async fn factor_used(conn: &mut PgConnection, holder_id: Uuid, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE signin_factors SET last_used_at = now() WHERE id = $2 AND holder_id = $1")
        .bind(holder_id)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// A recovery code of `holder_id` was spent on the sign-in page. False when it was spent already.
pub async fn recovery_spent(
    conn: &mut PgConnection,
    holder_id: Uuid,
    id: Uuid,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE signin_recovery_codes SET used_at = now()
         WHERE id = $2 AND holder_id = $1 AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(holder_id)
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}
