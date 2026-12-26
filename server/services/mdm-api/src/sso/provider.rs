// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The OpenID Connect provider endpoints (docs/design/identity-sso-and-sign-in-security.md,
//! "MyDM as an identity provider (SSO for web apps)"): discovery, JWKS, the authorization code
//! flow with PKCE (S256 only; no implicit or hybrid flow, no password grant, no dynamic
//! registration), token (codes once and for 60 seconds, refresh tokens rotated on every use with
//! reuse detection), userinfo, revocation (RFC 7009), RP-initiated logout and back-channel logout.
//!
//! Client authentication at the token endpoint is exactly the app's registered method:
//! `client_secret_basic`, `client_secret_post`, `private_key_jwt` (the app's JWKS, inline or by
//! address; assertion IDs used once) or `none` for public clients.

use super::{config, db, esc, html, keys, Config};
use crate::AppState;
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form, Json,
};
use base64::Engine;
use chrono::{Duration, Utc};
use mdm_db::audit;
use mdm_http::{ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Scopes MyDM knows; others an app registered are passed through as names only.
pub const STANDARD_SCOPES: &[&str] = &["openid", "profile", "email", "groups", "offline_access"];

const CODE_SECS: i64 = 60;
const FLOW_MINUTES: i64 = 15;

async fn cfg(st: &AppState) -> ApiResult<Config> {
    config(st).await?.ok_or(ApiError::NotFound)
}

// --- discovery and keys ---------------------------------------------------------------------

pub async fn discovery(State(st): State<AppState>) -> ApiResult<Response> {
    let c = cfg(&st).await?;
    let i = &c.issuer;
    let body = json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "userinfo_endpoint": format!("{i}/userinfo"),
        "jwks_uri": format!("{i}/jwks"),
        "end_session_endpoint": format!("{i}/logout"),
        "revocation_endpoint": format!("{i}/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": keys::ALGS,
        "userinfo_signing_alg_values_supported": ["none"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256", "RS256", "PS256", "EdDSA"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": STANDARD_SCOPES,
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "azp", "sid",
            "name", "preferred_username", "email", "email_verified", "groups", "roles", "department", "employee_id"],
        "acr_values_supported": [super::ACR_PASSWORD, super::ACR_MFA],
        "prompt_values_supported": ["none", "login", "consent", "select_account"],
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "require_request_uri_registration": false,
        "authorization_response_iss_parameter_supported": true,
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
        "frontchannel_logout_supported": false,
    });
    keys::ensure(&st, st.tenant_id).await?;
    Ok(cached_json(body, 300))
}

fn cached_json(v: Value, secs: u32) -> Response {
    let mut r = Json(v).into_response();
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_str(&format!("public, max-age={secs}")).expect("header"),
    );
    r.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    r
}

pub async fn jwks(State(st): State<AppState>) -> ApiResult<Response> {
    cfg(&st).await?;
    keys::ensure(&st, st.tenant_id).await?;
    Ok(cached_json(keys::jwks(&st, st.tenant_id).await?, 300))
}

// --- authorization endpoint -----------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct AuthzParams {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<String>,
    pub acr_values: Option<String>,
    pub request: Option<String>,
    pub request_uri: Option<String>,
    pub response_mode: Option<String>,
}

pub async fn authorize_get(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<AuthzParams>,
) -> Response {
    authorize(&st, &headers, p).await
}

pub async fn authorize_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(p): Form<AuthzParams>,
) -> Response {
    authorize(&st, &headers, p).await
}

/// Send an error back to the app (RFC 6749 4.1.2.1, RFC 9207 `iss`).
pub fn error_redirect(
    issuer: &str,
    redirect_uri: &str,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> Response {
    let mut url = match url::Url::parse(redirect_uri) {
        Ok(u) => u,
        Err(_) => {
            return html(
                StatusCode::BAD_REQUEST,
                "Sign-in refused",
                "<p>Bad address.</p>",
            )
        }
    };
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("error", error);
        q.append_pair("error_description", description);
        if let Some(s) = state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", issuer);
    }
    Redirect::to(url.as_str()).into_response()
}

fn page_error(title: &str, text: &str) -> Response {
    html(
        StatusCode::BAD_REQUEST,
        title,
        &format!("<p class=error>{}</p>", esc(text)),
    )
}

/// The requested scopes the app may have, `openid` first.
pub fn granted_scopes(app: &db::App, requested: &str) -> Vec<String> {
    let mut out = vec!["openid".to_string()];
    for s in requested.split_whitespace() {
        if s != "openid" && app.scopes.iter().any(|a| a == s) && !out.iter().any(|o| o == s) {
            out.push(s.to_string());
        }
    }
    out
}

fn needs_step_up(cfg: &Config, app: &db::App, acr_values: Option<&str>) -> bool {
    cfg.second_factor == "required"
        || app.require_second_factor
        || acr_values.is_some_and(|a| a.split_whitespace().any(|v| v == super::ACR_MFA))
}

async fn authorize(st: &AppState, headers: &HeaderMap, p: AuthzParams) -> Response {
    match authorize_inner(st, headers, p).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "SSO authorization failed");
            e.into_response()
        }
    }
}

async fn authorize_inner(
    st: &AppState,
    headers: &HeaderMap,
    p: AuthzParams,
) -> ApiResult<Response> {
    let c = cfg(st).await?;
    let Some(client_id) = p
        .client_id
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= 200)
    else {
        return Ok(page_error(
            "Sign-in refused",
            "The app didn't say who it is (client_id).",
        ));
    };
    let app = match db::app_by_client_id(&st.pool, st.tenant_id, client_id).await? {
        Some(a) if a.protocol == "oidc" => a,
        _ => {
            return Ok(page_error(
                "Sign-in refused",
                "This app is not registered with MyDM.",
            ))
        }
    };
    // Never redirect to an address the app didn't register (exact match).
    let Some(redirect_uri) = p
        .redirect_uri
        .as_deref()
        .filter(|r| app.redirect_uris.iter().any(|u| u == r))
    else {
        return Ok(page_error(
            "Sign-in refused",
            "The app asked to return to an address it didn't register with MyDM.",
        ));
    };
    let state = p.state.as_deref();
    let err = |e: &str, d: &str| Ok(error_redirect(&c.issuer, redirect_uri, state, e, d));
    if p.request.is_some() {
        return err("request_not_supported", "request objects are not supported");
    }
    if p.request_uri.is_some() {
        return err("request_uri_not_supported", "request_uri is not supported");
    }
    if p.response_mode.as_deref().is_some_and(|m| m != "query") {
        return err("invalid_request", "only response_mode=query is supported");
    }
    if p.response_type.as_deref() != Some("code") {
        return err(
            "unsupported_response_type",
            "only the code flow is supported",
        );
    }
    let scope_req = p.scope.clone().unwrap_or_default();
    if !scope_req.split_whitespace().any(|s| s == "openid") {
        return err("invalid_scope", "the openid scope is required");
    }
    let Some(challenge) = p
        .code_challenge
        .as_deref()
        .filter(|c| (43..=128).contains(&c.len()))
    else {
        return err(
            "invalid_request",
            "PKCE is required (code_challenge with S256)",
        );
    };
    if p.code_challenge_method.as_deref() != Some("S256") {
        return err("invalid_request", "code_challenge_method must be S256");
    }
    if [p.nonce.as_deref(), state]
        .iter()
        .flatten()
        .any(|v| v.len() > 512)
    {
        return err("invalid_request", "state or nonce too long");
    }
    let max_age = match p.max_age.as_deref() {
        None | Some("") => None,
        Some(v) => match v.parse::<i32>() {
            Ok(n) if n >= 0 => Some(n),
            _ => return err("invalid_request", "bad max_age"),
        },
    };
    if app.paused {
        return err("access_denied", "this app is paused in MyDM");
    }
    let prompt: Vec<&str> = p
        .prompt
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    if prompt.contains(&"none") && prompt.len() > 1 {
        return err("invalid_request", "prompt=none can't be combined");
    }
    let scopes = granted_scopes(&app, &scope_req);
    let scope = scopes.join(" ");
    let session = super::current_session(st, &c, headers).await?;
    let step_up = needs_step_up(&c, &app, p.acr_values.as_deref());

    // Can the live session answer without asking the person anything?
    if let Some((s, _)) = &session {
        let too_old = max_age.is_some_and(|m| (Utc::now() - s.auth_time).num_seconds() > m as i64);
        let force = prompt.contains(&"login") || prompt.contains(&"select_account") || too_old;
        let lacks_factor =
            step_up && !super::has_second_factor(&super::effective_amr(Some(&app), &s.amr));
        if !force && !lacks_factor {
            if !super::may_use(st, &app, s.end_user_id).await? {
                let mut tx = st.pool.begin().await?;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    &format!("end_user:{}", s.end_user_id),
                    "sso.access_denied",
                    &format!("sso_app:{}", app.id),
                    json!({"app": app.name}),
                )
                .await?;
                tx.commit().await?;
                return err(
                    "access_denied",
                    "you may not use this app; ask your administrator",
                );
            }
            let consented = consent_covers(st, &app, s.end_user_id, &scopes).await?;
            if consented && !prompt.contains(&"consent") {
                return issue_code(
                    st,
                    &c,
                    &app,
                    s,
                    redirect_uri,
                    &scope,
                    p.nonce.as_deref(),
                    state,
                    challenge,
                )
                .await;
            }
            if prompt.contains(&"none") {
                return err("consent_required", "the person must agree first");
            }
        } else if prompt.contains(&"none") {
            return err(
                if lacks_factor {
                    "interaction_required"
                } else {
                    "login_required"
                },
                "the person must sign in",
            );
        }
    } else if prompt.contains(&"none") {
        return err("login_required", "the person must sign in");
    }

    // Ask: a sign-in flow bound to this browser.
    let (browser, set) = match super::cookie(headers, &c.cookie_name(super::FLOW_COOKIE)) {
        Some(b) if b.len() >= 32 => (b, false),
        _ => (super::random_token(32), true),
    };
    let flow = db::create_flow(
        &st.pool,
        &db::NewFlow {
            tenant_id: st.tenant_id,
            browser_hash: &super::hash(&browser),
            app_id: Some(app.id),
            redirect_uri,
            scope: &scope,
            state,
            nonce: p.nonce.as_deref(),
            code_challenge: challenge,
            prompt: p.prompt.as_deref(),
            max_age,
            acr_values: p.acr_values.as_deref(),
            expires_at: Utc::now() + Duration::minutes(FLOW_MINUTES),
        },
    )
    .await?;
    // A live session that only needs a step-up or consent keeps its person.
    if let Some((s, _)) = &session {
        let too_old = max_age.is_some_and(|m| (Utc::now() - s.auth_time).num_seconds() > m as i64);
        if !(prompt.contains(&"login") || prompt.contains(&"select_account") || too_old) {
            db::set_flow(
                &st.pool,
                flow,
                Some(s.end_user_id),
                "session",
                &s.amr,
                s.upstream.as_deref(),
                None,
            )
            .await?;
        }
    }
    let mut r = Redirect::to(&format!("/sso/signin?flow={flow}")).into_response();
    if set {
        r.headers_mut().append(
            header::SET_COOKIE,
            c.set_cookie(super::FLOW_COOKIE, &browser, FLOW_MINUTES * 60 * 4),
        );
    }
    Ok(r)
}

/// Whether the person already agreed to these scopes (or the app doesn't ask).
pub async fn consent_covers(
    st: &AppState,
    app: &db::App,
    end_user_id: Uuid,
    scopes: &[String],
) -> ApiResult<bool> {
    if app.consent != "ask" {
        return Ok(true);
    }
    Ok(db::consent(&st.pool, end_user_id, app.id)
        .await?
        .is_some_and(|c| scopes.iter().all(|s| c.scopes.contains(s))))
}

/// Make an authorization code for a session and send the browser back to the app.
#[allow(clippy::too_many_arguments)]
pub async fn issue_code(
    st: &AppState,
    c: &Config,
    app: &db::App,
    session: &db::Session,
    redirect_uri: &str,
    scope: &str,
    nonce: Option<&str>,
    state: Option<&str>,
    challenge: &str,
) -> ApiResult<Response> {
    let code = super::random_token(32);
    let mut tx = st.pool.begin().await?;
    db::insert_code(
        &mut tx,
        &super::hash(&code),
        st.tenant_id,
        app.id,
        session,
        redirect_uri,
        scope,
        nonce,
        challenge,
        Utc::now() + Duration::seconds(CODE_SECS),
    )
    .await?;
    db::add_session_app(&mut tx, st.tenant_id, session.id, app.id).await?;
    tx.commit().await?;
    let mut url = url::Url::parse(redirect_uri).map_err(|_| super::bad("bad redirect address"))?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("code", &code);
        if let Some(s) = state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", &c.issuer);
    }
    Ok(Redirect::to(url.as_str()).into_response())
}

// --- token endpoint -------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct TokenForm {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    // revocation
    pub token: Option<String>,
    pub token_type_hint: Option<String>,
}

/// An OAuth error answer (RFC 6749 5.2).
fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut r = (
        status,
        Json(json!({"error": error, "error_description": description})),
    )
        .into_response();
    no_store(&mut r);
    if status == StatusCode::UNAUTHORIZED {
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"mydm-sso\""),
        );
    }
    r
}

fn no_store(r: &mut Response) {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b = v
        .strip_prefix("Basic ")
        .or_else(|| v.strip_prefix("basic "))?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b.trim())
        .ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (id, secret) = s.split_once(':')?;
    let dec = |x: &str| {
        url::form_urlencoded::parse(format!("v={x}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
    };
    Some((dec(id)?, dec(secret)?))
}

enum ClientAuth {
    Ok(Box<db::App>),
    Refused(&'static str),
}

/// Authenticate the app at the token (or revocation) endpoint with its registered method.
async fn client_auth(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    f: &TokenForm,
    endpoint: &str,
) -> ApiResult<ClientAuth> {
    let basic = basic_credentials(headers);
    let assertion = f.client_assertion.as_deref();
    let client_id = match (&basic, assertion) {
        (Some((id, _)), _) => Some(id.clone()),
        (None, Some(a)) => jwt_unverified_sub(a).or_else(|| f.client_id.clone()),
        _ => f.client_id.clone(),
    };
    let Some(client_id) = client_id.filter(|s| !s.is_empty() && s.len() <= 200) else {
        return Ok(ClientAuth::Refused("no client authentication"));
    };
    if f.client_id.as_deref().is_some_and(|id| id != client_id) {
        return Ok(ClientAuth::Refused(
            "client_id doesn't match the credentials",
        ));
    }
    let Some(app) = db::app_by_client_id(&st.pool, st.tenant_id, &client_id).await? else {
        mdm_db::passwords::dummy_verify("x");
        return Ok(ClientAuth::Refused("unknown client"));
    };
    let ok = match app.auth_method.as_str() {
        "client_secret_basic" => match &basic {
            Some((_, secret)) => secret_ok(st, app.id, secret).await?,
            None => false,
        },
        "client_secret_post" => match (&basic, f.client_secret.as_deref()) {
            (None, Some(secret)) => secret_ok(st, app.id, secret).await?,
            _ => false,
        },
        "private_key_jwt" => match (
            basic.is_none(),
            f.client_assertion_type.as_deref(),
            assertion,
        ) {
            (true, Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"), Some(a)) => {
                assertion_ok(st, c, &app, a, endpoint).await?
            }
            _ => false,
        },
        "none" => basic.is_none() && f.client_secret.is_none() && assertion.is_none(),
        _ => false,
    };
    if !ok {
        return Ok(ClientAuth::Refused("client authentication failed"));
    }
    Ok(ClientAuth::Ok(Box::new(app)))
}

async fn secret_ok(st: &AppState, app_id: Uuid, secret: &str) -> ApiResult<bool> {
    let now = Utc::now();
    Ok(db::secrets(&st.pool, app_id).await?.iter().any(|s| {
        s.revoked_at.is_none()
            && s.expires_at.is_none_or(|e| e > now)
            && mdm_core::secrets::verify_secret(secret, &s.hash)
    }))
}

fn jwt_unverified_sub(jwt: &str) -> Option<String> {
    let payload = jwt.split('.').nth(1)?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let v: Value = serde_json::from_slice(&raw).ok()?;
    v.get("sub").and_then(Value::as_str).map(str::to_string)
}

/// `private_key_jwt` (RFC 7523): signed by a key of the app's JWKS, `iss` = `sub` = client ID,
/// `aud` the token endpoint or the issuer, short-lived, `jti` used once.
async fn assertion_ok(
    st: &AppState,
    c: &Config,
    app: &db::App,
    jwt: &str,
    endpoint: &str,
) -> ApiResult<bool> {
    use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
    let Ok(header) = decode_header(jwt) else {
        return Ok(false);
    };
    if !matches!(
        header.alg,
        Algorithm::RS256 | Algorithm::ES256 | Algorithm::PS256 | Algorithm::EdDSA
    ) {
        return Ok(false);
    }
    let set: JwkSet = match (&app.jwks, &app.jwks_url) {
        (Some(j), _) => match serde_json::from_value(j.clone()) {
            Ok(s) => s,
            Err(_) => return Ok(false),
        },
        (None, Some(u)) => match crate::oidc::http().get(u).send().await {
            Ok(r) => match r.error_for_status() {
                Ok(r) => match r.json().await {
                    Ok(s) => s,
                    Err(_) => return Ok(false),
                },
                Err(_) => return Ok(false),
            },
            Err(e) => {
                tracing::warn!(error = %e, app = %app.client_id, "fetching the app's JWKS failed");
                return Ok(false);
            }
        },
        _ => return Ok(false),
    };
    let candidates: Vec<_> = set
        .keys
        .iter()
        .filter(|k| header.kid.is_none() || k.common.key_id == header.kid)
        .collect();
    let mut v = Validation::new(header.alg);
    v.set_audience(&[endpoint, c.issuer.as_str()]);
    v.set_issuer(&[app.client_id.as_str()]);
    v.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
    v.leeway = 30;
    for k in candidates {
        let Ok(key) = DecodingKey::from_jwk(k) else {
            continue;
        };
        let Ok(data) = decode::<Value>(jwt, &key, &v) else {
            continue;
        };
        let claims = data.claims;
        if claims.get("sub").and_then(Value::as_str) != Some(app.client_id.as_str()) {
            return Ok(false);
        }
        let exp = claims.get("exp").and_then(Value::as_i64).unwrap_or(0);
        if exp > Utc::now().timestamp() + 600 {
            return Ok(false);
        }
        let Some(jti) = claims
            .get("jti")
            .and_then(Value::as_str)
            .filter(|j| j.len() <= 200)
        else {
            return Ok(false);
        };
        let until = chrono::DateTime::from_timestamp(exp + 60, 0).unwrap_or_else(Utc::now);
        return Ok(db::use_once(
            &st.pool,
            st.tenant_id,
            &format!("jwt:{}:{jti}", app.client_id),
            until,
        )
        .await?);
    }
    Ok(false)
}

pub async fn token(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<TokenForm>,
) -> Response {
    match token_inner(&st, &headers, f).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "SSO token request failed");
            oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "try again",
            )
        }
    }
}

async fn token_inner(st: &AppState, headers: &HeaderMap, f: TokenForm) -> ApiResult<Response> {
    let c = cfg(st).await?;
    let endpoint = format!("{}/token", c.issuer);
    let app = match client_auth(st, &c, headers, &f, &endpoint).await? {
        ClientAuth::Ok(a) => *a,
        ClientAuth::Refused(why) => {
            return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", why))
        }
    };
    if app.paused {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "this app is paused in MyDM",
        ));
    }
    match f.grant_type.as_deref() {
        Some("authorization_code") => code_grant(st, &c, &app, &f).await,
        Some("refresh_token") => refresh_grant(st, &c, &app, &f).await,
        _ => Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "authorization_code or refresh_token",
        )),
    }
}

fn invalid_grant(why: &str) -> ApiResult<Response> {
    Ok(oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", why))
}

async fn code_grant(
    st: &AppState,
    c: &Config,
    app: &db::App,
    f: &TokenForm,
) -> ApiResult<Response> {
    let Some(code) = f.code.as_deref() else {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "no code",
        ));
    };
    let code_hash = super::hash(code);
    let mut tx = st.pool.begin().await?;
    let Some(row) = db::take_code(&mut tx, st.tenant_id, &code_hash).await? else {
        return invalid_grant("unknown code");
    };
    if row.used_at.is_some() {
        // A code used twice: revoke what the first use got (RFC 6749 4.1.2).
        if let Some(fam) = row.family_id {
            db::revoke_family(&mut tx, fam, "code_reused").await?;
        }
        audit::append(
            &mut tx,
            st.tenant_id,
            &format!("sso_app:{}", app.client_id),
            "sso.code_reused",
            &format!("end_user:{}", row.end_user_id),
            json!({"app_id": app.id}),
        )
        .await?;
        tx.commit().await?;
        return invalid_grant("code already used");
    }
    if row.app_id != app.id {
        tx.commit().await?;
        return invalid_grant("code was issued to another app");
    }
    if row.expires_at < Utc::now() {
        tx.commit().await?;
        return invalid_grant("code expired");
    }
    if f.redirect_uri.as_deref() != Some(row.redirect_uri.as_str()) {
        tx.commit().await?;
        return invalid_grant("redirect_uri doesn't match the authorization request");
    }
    let Some(verifier) = f
        .code_verifier
        .as_deref()
        .filter(|v| (43..=128).contains(&v.len()))
    else {
        tx.commit().await?;
        return invalid_grant("code_verifier required");
    };
    let expect = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    if !mdm_core::secrets::constant_time_eq(expect.as_bytes(), row.code_challenge.as_bytes()) {
        tx.commit().await?;
        return invalid_grant("code_verifier doesn't match");
    }
    let Some(session) =
        db::live_session(&st.pool, st.tenant_id, row.session_id, c.idle_minutes).await?
    else {
        tx.commit().await?;
        return invalid_grant("the sign-in ended");
    };
    let family = Uuid::now_v7();
    db::set_code_family(&mut tx, &code_hash, family).await?;
    let issued = issue_tokens(
        st,
        c,
        &mut tx,
        app,
        Issue {
            end_user_id: row.end_user_id,
            session_id: Some(row.session_id),
            family,
            scope: &row.scope,
            nonce: row.nonce.as_deref(),
            auth_time: row.auth_time,
            amr: &row.amr,
            family_expires: None,
            // Tokens from a managed device's session end with it, whatever the app asked for.
            keep_session: session.device_session_id.is_some(),
        },
    )
    .await?;
    let Some(body) = issued else {
        tx.commit().await?;
        return invalid_grant("the person is disabled");
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &format!("sso_app:{}", app.client_id),
        "sso.token_issued",
        &format!("end_user:{}", row.end_user_id),
        json!({"app_id": app.id, "app": app.name, "scope": row.scope, "grant": "authorization_code"}),
    )
    .await?;
    tx.commit().await?;
    let mut r = Json(body).into_response();
    no_store(&mut r);
    Ok(r)
}

async fn refresh_grant(
    st: &AppState,
    c: &Config,
    app: &db::App,
    f: &TokenForm,
) -> ApiResult<Response> {
    let Some(rt) = f.refresh_token.as_deref() else {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "no refresh_token",
        ));
    };
    let mut tx = st.pool.begin().await?;
    let Some(row) = db::take_refresh(&mut tx, st.tenant_id, &super::hash(rt)).await? else {
        return invalid_grant("unknown refresh token");
    };
    if row.app_id != app.id {
        tx.commit().await?;
        return invalid_grant("refresh token was issued to another app");
    }
    if row.revoked_at.is_some() {
        tx.commit().await?;
        return invalid_grant("refresh token revoked");
    }
    if row.used_at.is_some() {
        // Reuse of a rotated token: someone else may hold it. End the whole family.
        db::revoke_family(&mut tx, row.family_id, "refresh_reused").await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &format!("sso_app:{}", app.client_id),
            "sso.refresh_reused",
            &format!("end_user:{}", row.end_user_id),
            json!({"app_id": app.id, "family_id": row.family_id}),
        )
        .await?;
        tx.commit().await?;
        return invalid_grant("refresh token already used");
    }
    let now = Utc::now();
    if row.expires_at < now || row.family_expires_at < now {
        tx.commit().await?;
        return invalid_grant("refresh token expired");
    }
    if let Some(sid) = row.session_id {
        let s = db::live_session(&st.pool, st.tenant_id, sid, c.idle_minutes).await?;
        if s.is_none() {
            tx.commit().await?;
            return invalid_grant("the sign-in ended");
        }
    }
    if !super::may_use(st, app, row.end_user_id).await? {
        db::revoke_family(&mut tx, row.family_id, "not_allowed").await?;
        tx.commit().await?;
        return invalid_grant("the person may not use this app any more");
    }
    // A narrower scope may be asked for, never a wider one.
    let scope = match f.scope.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            let had: Vec<&str> = row.scope.split_whitespace().collect();
            if s.split_whitespace().any(|x| !had.contains(&x)) {
                tx.commit().await?;
                return Ok(oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    "a refresh can't widen the scope",
                ));
            }
            s.split_whitespace().collect::<Vec<_>>().join(" ")
        }
        _ => row.scope.clone(),
    };
    let issued = issue_tokens(
        st,
        c,
        &mut tx,
        app,
        Issue {
            end_user_id: row.end_user_id,
            session_id: row.session_id,
            family: row.family_id,
            scope: &scope,
            nonce: None,
            auth_time: row.auth_time,
            amr: &row.amr,
            family_expires: Some(row.family_expires_at),
            keep_session: true,
        },
    )
    .await?;
    let Some(body) = issued else {
        db::revoke_family(&mut tx, row.family_id, "person_disabled").await?;
        tx.commit().await?;
        return invalid_grant("the person is disabled");
    };
    tx.commit().await?;
    let mut r = Json(body).into_response();
    no_store(&mut r);
    Ok(r)
}

struct Issue<'a> {
    end_user_id: Uuid,
    session_id: Option<Uuid>,
    family: Uuid,
    scope: &'a str,
    nonce: Option<&'a str>,
    auth_time: chrono::DateTime<Utc>,
    amr: &'a [String],
    family_expires: Option<chrono::DateTime<Utc>>,
    /// The refresh token stays tied to the session even with `offline_access`.
    keep_session: bool,
}

/// Access token, ID token and a new refresh token. `None` when the person is disabled or gone.
async fn issue_tokens(
    st: &AppState,
    c: &Config,
    tx: &mut sqlx::PgConnection,
    app: &db::App,
    i: Issue<'_>,
) -> ApiResult<Option<Value>> {
    let Some(person) = db::person(&st.pool, st.tenant_id, i.end_user_id).await? else {
        return Ok(None);
    };
    if person.disabled {
        return Ok(None);
    }
    let scopes: Vec<String> = i.scope.split_whitespace().map(str::to_string).collect();
    let amr = super::effective_amr(Some(app), i.amr);
    let claims = person_claims(st, app, &person, &scopes).await?;
    let key = keys::active(st, st.tenant_id, &app.id_token_alg).await?;
    let now = Utc::now();
    let jti = Uuid::new_v4();
    let at_exp = super::exp(app.access_token_minutes);
    let sub = person.sso_subject.to_string();
    let mut access = json!({
        "iss": c.issuer, "sub": sub, "aud": app.client_id, "client_id": app.client_id,
        "scope": i.scope, "jti": jti.to_string(), "iat": now.timestamp(),
        "exp": at_exp.timestamp(), "auth_time": i.auth_time.timestamp(),
        "acr": super::acr_of(&amr), "amr": amr,
    });
    if let Some(sid) = i.session_id {
        access["sid"] = json!(sid.to_string());
    }
    let access_token = key.sign("at+jwt", &access)?;
    db::insert_access(
        tx,
        jti,
        st.tenant_id,
        app.id,
        i.session_id,
        Some(i.family),
        i.end_user_id,
        at_exp,
    )
    .await?;
    let mut id = json!({
        "iss": c.issuer, "sub": sub, "aud": app.client_id, "azp": app.client_id,
        "iat": now.timestamp(), "exp": super::exp(app.id_token_minutes).timestamp(),
        "auth_time": i.auth_time.timestamp(), "acr": super::acr_of(&amr), "amr": amr,
    });
    if let Some(n) = i.nonce {
        id["nonce"] = json!(n);
    }
    if let Some(sid) = i.session_id {
        id["sid"] = json!(sid.to_string());
    }
    if let (Value::Object(m), Value::Object(extra)) = (&mut id, Value::Object(claims)) {
        for (k, v) in extra {
            m.entry(k).or_insert(v);
        }
    }
    let id_token = key.sign("JWT", &id)?;
    let refresh = super::random_token(32);
    let family_expires = i
        .family_expires
        .unwrap_or_else(|| now + Duration::days(app.refresh_max_days.max(1).into()));
    let expires =
        (now + Duration::minutes(app.refresh_idle_minutes.max(5).into())).min(family_expires);
    // `offline_access` lets the app refresh after the SSO session ended; otherwise its refresh
    // tokens end with the session (as they always do for a managed device's session).
    let offline = scopes.iter().any(|s| s == "offline_access");
    db::insert_refresh(
        tx,
        &db::NewRefresh {
            tenant_id: st.tenant_id,
            token_hash: &super::hash(&refresh),
            family_id: i.family,
            app_id: app.id,
            session_id: if offline && !i.keep_session {
                None
            } else {
                i.session_id
            },
            end_user_id: i.end_user_id,
            scope: i.scope,
            auth_time: i.auth_time,
            amr: i.amr,
            expires_at: expires,
            family_expires_at: family_expires,
        },
    )
    .await?;
    Ok(Some(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": (at_exp - now).num_seconds(),
        "id_token": id_token,
        "refresh_token": refresh,
        "scope": i.scope,
    })))
}

/// The claims an app gets for a person and scopes (ID token and userinfo), from the device user
/// record and the app's claim settings:
/// `{"groups_as": "names"|"ids", "roles": {"<group id>": ["Admin"]}, "extra": ["department"],
///   "email_verified": true}`.
pub async fn person_claims(
    st: &AppState,
    app: &db::App,
    p: &db::Person,
    scopes: &[String],
) -> ApiResult<Map<String, Value>> {
    let mut m = Map::new();
    let has = |s: &str| scopes.iter().any(|x| x == s);
    let cl = &app.claims;
    if has("profile") {
        m.insert(
            "name".into(),
            json!(if p.display_name.is_empty() {
                &p.username
            } else {
                &p.display_name
            }),
        );
        m.insert("preferred_username".into(), json!(p.username));
        m.insert("updated_at".into(), json!(p.updated_at.timestamp()));
        for f in cl
            .get("extra")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            match f.as_str() {
                Some("department") => {
                    if let Some(d) = &p.department {
                        m.insert("department".into(), json!(d));
                    }
                }
                Some("employee_id") => {
                    if let Some(e) = &p.employee_id {
                        m.insert("employee_id".into(), json!(e));
                    }
                }
                _ => {}
            }
        }
    }
    if has("email") {
        if let Some(e) = &p.email {
            m.insert("email".into(), json!(e));
            m.insert(
                "email_verified".into(),
                json!(cl
                    .get("email_verified")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)),
            );
        }
    }
    if has("groups") {
        let groups = db::person_groups(&st.pool, st.tenant_id, p.id).await?;
        // An app sees only the groups it was given (everyone's groups if it is open to all).
        let visible: Vec<&(Uuid, String)> = groups
            .iter()
            .filter(|(id, _)| app.allow_everyone || app.allowed_groups.contains(id))
            .collect();
        let as_ids = cl.get("groups_as").and_then(Value::as_str) == Some("ids");
        let list: Vec<String> = visible
            .iter()
            .map(|(id, name)| if as_ids { id.to_string() } else { name.clone() })
            .collect();
        m.insert("groups".into(), json!(list));
        let mut roles: Vec<String> = Vec::new();
        if let Some(map) = cl.get("roles").and_then(Value::as_object) {
            for (gid, names) in map {
                if visible.iter().any(|(id, _)| id.to_string() == *gid) {
                    for n in names
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                    {
                        if !roles.iter().any(|r| r == n) {
                            roles.push(n.to_string());
                        }
                    }
                }
            }
        }
        m.insert("roles".into(), json!(roles));
    }
    Ok(m)
}

// --- userinfo and revocation ----------------------------------------------------------------

fn bearer_error(code: &str) -> Response {
    let mut r = StatusCode::UNAUTHORIZED.into_response();
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_str(&format!("Bearer error=\"{code}\"")).expect("header"),
    );
    no_store(&mut r);
    r
}

pub async fn userinfo(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    match userinfo_inner(&st, &headers, &body).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn userinfo_inner(st: &AppState, headers: &HeaderMap, body: &[u8]) -> ApiResult<Response> {
    let c = cfg(st).await?;
    let from_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(|s| s.trim().to_string());
    let from_body = url::form_urlencoded::parse(body)
        .find(|(k, _)| k == "access_token")
        .map(|(_, v)| v.into_owned());
    let Some(token) = from_header.or(from_body) else {
        return Ok(bearer_error("invalid_request"));
    };
    let Some(claims) = keys::verify_own(st, st.tenant_id, &token, true).await else {
        return Ok(bearer_error("invalid_token"));
    };
    if claims.get("iss").and_then(Value::as_str) != Some(c.issuer.as_str()) {
        return Ok(bearer_error("invalid_token"));
    }
    let Some(jti) = claims
        .get("jti")
        .and_then(Value::as_str)
        .and_then(|j| Uuid::parse_str(j).ok())
    else {
        return Ok(bearer_error("invalid_token"));
    };
    if !db::access_live(&st.pool, st.tenant_id, jti).await? {
        return Ok(bearer_error("invalid_token"));
    }
    let client = claims
        .get("client_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(app) = db::app_by_client_id(&st.pool, st.tenant_id, client).await? else {
        return Ok(bearer_error("invalid_token"));
    };
    let sub = claims.get("sub").and_then(Value::as_str).unwrap_or("");
    let person: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM end_users WHERE tenant_id = $1 AND sso_subject::text = $2 AND disabled_at IS NULL",
    )
    .bind(st.tenant_id)
    .bind(sub)
    .fetch_optional(&st.pool)
    .await?;
    let Some(pid) = person else {
        return Ok(bearer_error("invalid_token"));
    };
    let Some(p) = db::person(&st.pool, st.tenant_id, pid).await? else {
        return Ok(bearer_error("invalid_token"));
    };
    let scopes: Vec<String> = claims
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if !scopes.iter().any(|s| s == "openid") {
        return Ok(bearer_error("insufficient_scope"));
    }
    let mut m = person_claims(st, &app, &p, &scopes).await?;
    m.insert("sub".into(), json!(sub));
    let mut r = Json(Value::Object(m)).into_response();
    no_store(&mut r);
    r.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    Ok(r)
}

pub async fn revoke(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<TokenForm>,
) -> Response {
    match revoke_inner(&st, &headers, f).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "SSO revocation failed");
            oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "try again",
            )
        }
    }
}

async fn revoke_inner(st: &AppState, headers: &HeaderMap, f: TokenForm) -> ApiResult<Response> {
    let c = cfg(st).await?;
    let endpoint = format!("{}/revoke", c.issuer);
    let app = match client_auth(st, &c, headers, &f, &endpoint).await? {
        ClientAuth::Ok(a) => *a,
        ClientAuth::Refused(why) => {
            return Ok(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", why))
        }
    };
    let Some(token) = f.token.as_deref() else {
        return Ok(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "no token",
        ));
    };
    let mut tx = st.pool.begin().await?;
    // RFC 7009: answer 200 whether or not the token was known.
    if !db::revoke_refresh(&mut tx, st.tenant_id, app.id, &super::hash(token)).await? {
        if let Some(claims) = keys::verify_own(st, st.tenant_id, token, false).await {
            if claims.get("client_id").and_then(Value::as_str) == Some(app.client_id.as_str()) {
                if let Some(jti) = claims
                    .get("jti")
                    .and_then(Value::as_str)
                    .and_then(|j| Uuid::parse_str(j).ok())
                {
                    sqlx::query("UPDATE sso_access_tokens SET revoked_at = now() WHERE jti = $1 AND app_id = $2")
                        .bind(jti)
                        .bind(app.id)
                        .execute(&mut *tx)
                        .await?;
                }
            }
        }
    }
    tx.commit().await?;
    let mut r = StatusCode::OK.into_response();
    no_store(&mut r);
    Ok(r)
}

// --- logout ---------------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct LogoutParams {
    pub id_token_hint: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    pub client_id: Option<String>,
    /// The confirmation form's token.
    pub form: Option<String>,
}

/// RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0): with a valid `id_token_hint` for
/// this browser's session the sign-out happens at once; otherwise the person confirms it. Returns
/// to `post_logout_redirect_uri` only when the app registered it.
pub async fn logout(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<LogoutParams>,
) -> Response {
    logout_any(&st, &headers, p, false).await
}

pub async fn logout_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(p): Form<LogoutParams>,
) -> Response {
    logout_any(&st, &headers, p, true).await
}

async fn logout_any(st: &AppState, headers: &HeaderMap, p: LogoutParams, posted: bool) -> Response {
    match logout_inner(st, headers, p, posted).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn logout_inner(
    st: &AppState,
    headers: &HeaderMap,
    p: LogoutParams,
    posted: bool,
) -> ApiResult<Response> {
    let c = cfg(st).await?;
    let hint = match p.id_token_hint.as_deref() {
        Some(h) => match keys::verify_own(st, st.tenant_id, h, false).await {
            Some(v) if v.get("iss").and_then(Value::as_str) == Some(c.issuer.as_str()) => Some(v),
            _ => {
                return Ok(page_error(
                    "Sign out",
                    "The app sent a sign-in token MyDM didn't issue.",
                ))
            }
        },
        None => None,
    };
    let client = hint
        .as_ref()
        .and_then(|h| h.get("aud").and_then(Value::as_str).map(str::to_string))
        .or_else(|| p.client_id.clone());
    if let (Some(h), Some(cid)) = (&hint, &p.client_id) {
        if h.get("aud").and_then(Value::as_str) != Some(cid.as_str()) {
            return Ok(page_error("Sign out", "client_id doesn't match the token."));
        }
    }
    let app = match &client {
        Some(cid) => db::app_by_client_id(&st.pool, st.tenant_id, cid).await?,
        None => None,
    };
    let back = match (&p.post_logout_redirect_uri, &app) {
        (Some(u), Some(a)) if a.post_logout_uris.iter().any(|x| x == u) => Some(u.clone()),
        (Some(_), _) => {
            return Ok(page_error(
                "Sign out",
                "The app asked to return to an address it didn't register with MyDM.",
            ))
        }
        _ => None,
    };
    let session = super::current_session(st, &c, headers).await?;
    let hint_matches = match (&hint, &session) {
        (Some(h), Some((s, _))) => {
            h.get("sid").and_then(Value::as_str) == Some(s.id.to_string().as_str())
        }
        _ => false,
    };
    let confirmed = posted
        && match (&session, p.form.as_deref()) {
            (Some((_, cookie)), Some(f)) => super::form_token(cookie) == f,
            _ => false,
        };
    if let Some((s, cookie)) = &session {
        if !hint_matches && !confirmed {
            let hidden = |n: &str, v: &Option<String>| {
                v.as_ref()
                    .map(|v| format!("<input type=hidden name={n} value=\"{}\">", esc(v)))
                    .unwrap_or_default()
            };
            let body = format!(
                "<p>Sign out of MyDM single sign-on in this browser{}?</p>\
                 <form method=post action=\"/sso/logout\">{}{}{}{}\
                 <input type=hidden name=form value=\"{}\">\
                 <button>Sign out</button></form>",
                app.as_ref()
                    .map(|a| format!(" (asked by {})", esc(&a.name)))
                    .unwrap_or_default(),
                hidden("id_token_hint", &p.id_token_hint),
                hidden("post_logout_redirect_uri", &p.post_logout_redirect_uri),
                hidden("state", &p.state),
                hidden("client_id", &p.client_id),
                super::form_token(cookie),
            );
            let _ = s;
            return Ok(html(StatusCode::OK, "Sign out", &body));
        }
        end_and_notify(
            st,
            Some(s.id),
            None,
            "signed_out",
            &format!("end_user:{}", s.end_user_id),
        )
        .await?;
    }
    let mut r = match back {
        Some(u) => {
            let mut url = url::Url::parse(&u).map_err(|_| super::bad("bad address"))?;
            if let Some(s) = &p.state {
                url.query_pairs_mut().append_pair("state", s);
            }
            Redirect::to(url.as_str()).into_response()
        }
        None => html(
            StatusCode::OK,
            "Signed out",
            "<p>You are signed out of MyDM single sign-on in this browser.</p>",
        ),
    };
    r.headers_mut()
        .append(header::SET_COOKIE, c.clear_cookie(super::SESSION_COOKIE));
    signed_out(&c, &mut r);
    Ok(r)
}

/// Remember in this browser that the person signed out, so the sign-in page doesn't use the
/// device's sign-in again by itself (contract §41).
pub fn signed_out(c: &Config, r: &mut Response) {
    if c.device_origin.is_some() {
        r.headers_mut().append(
            header::SET_COOKIE,
            c.set_cookie(super::SIGNED_OUT_COOKIE, "1", super::SIGNED_OUT_SECS),
        );
    }
}

/// End sessions (one, or all of a person), audit it, and tell the apps by back-channel logout.
pub async fn end_and_notify(
    st: &AppState,
    session_id: Option<Uuid>,
    end_user_id: Option<Uuid>,
    reason: &str,
    actor: &str,
) -> ApiResult<usize> {
    let mut tx = st.pool.begin().await?;
    let ended = match (session_id, end_user_id) {
        (None, Some(u)) => db::revoke_person(&mut tx, st.tenant_id, u, reason).await?,
        _ => db::end_sessions(&mut tx, st.tenant_id, session_id, end_user_id, reason).await?,
    };
    for (sid, uid, apps) in &ended {
        audit::append(
            &mut tx,
            st.tenant_id,
            actor,
            "sso.signout",
            &format!("end_user:{uid}"),
            json!({"session_id": sid, "reason": reason, "apps": apps}),
        )
        .await?;
    }
    if ended.is_empty() {
        if let Some(u) = end_user_id {
            audit::append(
                &mut tx,
                st.tenant_id,
                actor,
                "sso.signout",
                &format!("end_user:{u}"),
                json!({"reason": reason, "sessions": 0}),
            )
            .await?;
        }
    }
    tx.commit().await?;
    let n = ended.len();
    let mut told = vec![];
    for (sid, uid, apps) in ended {
        if let Some(p) = db::person(&st.pool, st.tenant_id, uid).await? {
            told.push((sid, p.sso_subject, apps));
        }
    }
    notify_apps(st, told);
    Ok(n)
}

/// Tell the apps of ended sessions (session, the person's subject, apps), in the background.
pub(crate) fn notify_apps(st: &AppState, ended: Vec<(Uuid, Uuid, Vec<Uuid>)>) {
    let st = st.clone();
    tokio::spawn(async move {
        for (sid, sub, apps) in ended {
            for app_id in apps {
                if let Err(e) = backchannel(&st, sid, sub, app_id).await {
                    tracing::warn!(error = %e, %app_id, "back-channel logout failed");
                }
            }
        }
    });
}

/// OpenID Connect Back-Channel Logout 1.0: a signed logout token posted to the app. The person may
/// be deleted by now, so the caller names them by their subject.
pub(super) async fn backchannel(
    st: &AppState,
    sid: Uuid,
    sub: Uuid,
    app_id: Uuid,
) -> ApiResult<()> {
    let Some(app) = db::app(&st.pool, st.tenant_id, app_id).await? else {
        return Ok(());
    };
    let Some(uri) = app.backchannel_logout_uri.as_deref() else {
        return Ok(());
    };
    let c = cfg(st).await?;
    let key = keys::active(st, st.tenant_id, &app.id_token_alg).await?;
    let now = Utc::now().timestamp();
    let token = key.sign(
        "logout+jwt",
        &json!({
            "iss": c.issuer, "aud": app.client_id, "iat": now, "exp": now + 120,
            "jti": Uuid::new_v4().to_string(), "sub": sub.to_string(),
            "sid": sid.to_string(),
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        }),
    )?;
    let r = crate::oidc::http()
        .post(uri)
        .form(&[("logout_token", token)])
        .send()
        .await
        .map_err(|e| ApiError::Unavailable(e.to_string()))?;
    if !r.status().is_success() {
        tracing::warn!(status = %r.status(), app = %app.client_id, "app refused the back-channel logout");
    }
    Ok(())
}
