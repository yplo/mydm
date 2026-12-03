// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! OIDC sign-in for the console (PLAN.md, "Role-based access control for admins": roles bound to
//! identity-provider groups). Authorization code flow with PKCE, state and nonce; the ID token is
//! checked against the provider's JWKS (RS256 or ES256), audience and issuer. The admin's groups map
//! to a built-in role and optional device-group scope; the first matching mapping wins and a user
//! with no mapping gets no access.
//!
//! The session is a random bearer secret (`mdmses_…`, stored hashed, 12 hours). It reaches the
//! console in the URL fragment of the final redirect, which browsers never send to a server, so it
//! can't land in access logs.

use crate::rbac::{actor, Role};
use crate::AppState;
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Json,
};
use base64::Engine;
use chrono::{Duration, Utc};
use mdm_core::secrets;
use mdm_db::{audit, oidc};
use mdm_http::{bearer, check_len, ApiError, ApiResult};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Default of `auth.session_hours`; the effective value comes from the global settings.
pub const SESSION_HOURS: i64 = 12;

fn random_b64(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .expect("http client")
}

#[derive(Debug, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

async fn discover(issuer: &str) -> ApiResult<Discovery> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let d: Discovery = http()
        .get(&url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| ApiError::Unavailable(format!("identity provider unreachable: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::Unavailable(format!("bad discovery document: {e}")))?;
    if d.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err(ApiError::Unavailable(
            "discovery issuer does not match the configured issuer".into(),
        ));
    }
    Ok(d)
}

// ---- configuration (Owner) ----

#[derive(Deserialize)]
pub struct ProviderIn {
    issuer: String,
    client_id: String,
    #[serde(default)]
    client_secret: Option<String>,
    /// The console's callback: `https://<server>/api/v1/auth/oidc/callback`.
    redirect_uri: String,
    #[serde(default)]
    groups_claim: Option<String>,
    /// `[{"group": "...", "role": "helpdesk", "device_group_ids": [...]}]`
    role_mappings: Vec<Value>,
}

pub async fn get_provider(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let p = oidc::get(&st.pool, st.tenant_id).await?;
    Ok(Json(json!({"provider": p})))
}

pub async fn put_provider(
    State(st): State<AppState>,
    Json(b): Json<ProviderIn>,
) -> ApiResult<Json<oidc::Provider>> {
    for (k, v) in [
        ("issuer", &b.issuer),
        ("client_id", &b.client_id),
        ("redirect_uri", &b.redirect_uri),
    ] {
        if v.trim().is_empty() {
            return Err(ApiError::BadRequest(format!("`{k}` is required")));
        }
        check_len(k, Some(v), 500)?;
    }
    if !b.issuer.starts_with("https://")
        && !b.issuer.starts_with("http://127.0.0.1")
        && !b.issuer.starts_with("http://localhost")
    {
        return Err(ApiError::BadRequest(
            "`issuer` must be https (http only for localhost)".into(),
        ));
    }
    for m in &b.role_mappings {
        let role = m.get("role").and_then(Value::as_str).unwrap_or_default();
        if m.get("group").and_then(Value::as_str).is_none() || Role::parse(role).is_none() {
            return Err(ApiError::BadRequest(
                "each role mapping needs `group` and a valid `role`".into(),
            ));
        }
    }
    let sealed = match &b.client_secret {
        Some(s) => {
            let kek = &st
                .signer
                .as_ref()
                .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?
                .kek;
            Some(kek.seal(
                &format!("oidc_client_secret:{}", st.tenant_id),
                s.as_bytes(),
            ))
        }
        None => None,
    };
    let mut tx = st.pool.begin().await?;
    let p = oidc::upsert(
        &mut tx,
        st.tenant_id,
        &b.issuer,
        &b.client_id,
        sealed.as_deref(),
        &b.redirect_uri,
        b.groups_claim.as_deref().unwrap_or("groups"),
        &json!(b.role_mappings),
        &actor(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "oidc.configure",
        "oidc",
        json!({"issuer": b.issuer, "client_id": b.client_id, "mappings": b.role_mappings}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(p))
}

// ---- sign-in (public) ----

pub async fn login(State(st): State<AppState>) -> ApiResult<Response> {
    Ok(Redirect::to(authorize_url(&st, None).await?.as_str()).into_response())
}

/// How long a step-up at the identity provider stays usable (once).
/// Default of `auth.step_up_minutes`; the effective value comes from the global settings.
pub const STEP_UP_MINUTES: i32 = 5;

/// The identity provider's sign-in page for a new login, or (with `step_up`) for re-authenticating
/// the session `step_up`: `prompt=login` and `max_age=0` make the provider ask again, and the
/// callback checks `auth_time`.
pub async fn authorize_url(st: &AppState, step_up: Option<Uuid>) -> ApiResult<reqwest::Url> {
    let p = oidc::get(&st.pool, st.tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let d = discover(&p.issuer).await?;
    let (state, nonce, verifier) = (random_b64(24), random_b64(24), random_b64(48));
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    match step_up {
        Some(sid) => {
            oidc::start_step_up(&st.pool, st.tenant_id, &state, &nonce, &verifier, sid).await?
        }
        None => oidc::start_login(&st.pool, st.tenant_id, &state, &nonce, &verifier).await?,
    }
    let mut url = reqwest::Url::parse(&d.authorization_endpoint)
        .map_err(|e| ApiError::Unavailable(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &p.client_id)
        .append_pair("redirect_uri", &p.redirect_uri)
        .append_pair("scope", "openid profile email")
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    if step_up.is_some() {
        url.query_pairs_mut()
            .append_pair("prompt", "login")
            .append_pair("max_age", "0");
    }
    Ok(url)
}

#[derive(Deserialize)]
pub struct Callback {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn fail(msg: &str) -> Response {
    // Back to the console's sign-in page with a reason it can show.
    Redirect::to(&format!("/#/signin?error={}", urlencode(msg))).into_response()
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub async fn callback(State(st): State<AppState>, Query(q): Query<Callback>) -> Response {
    match finish(&st, q).await {
        Ok(Finished::StepUp) => axum::response::Html(
            "<!doctype html><meta charset=utf-8><title>MyDM</title><p>Confirmed. Close this window and \
             go back to the console.</p><script>window.close()</script>",
        )
        .into_response(),
        Ok(Finished::Session(token)) => Redirect::to(&format!("/#/auth/{token}")).into_response(),
        Err(ApiError::Forbidden { message, .. }) => fail(message),
        Err(e) => {
            tracing::warn!(error = %e, "OIDC sign-in failed");
            fail("sign-in failed")
        }
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

enum Finished {
    Session(String),
    StepUp,
}

async fn finish(st: &AppState, q: Callback) -> ApiResult<Finished> {
    if q.error.is_some() {
        return Err(ApiError::Forbidden {
            code: "oidc",
            message: "the identity provider refused the sign-in",
        });
    }
    let (code, state) = (
        q.code.ok_or(ApiError::BadRequest("no code".into()))?,
        q.state.ok_or(ApiError::BadRequest("no state".into()))?,
    );
    let (tenant_id, nonce, verifier, step_up) =
        oidc::take_login(&st.pool, &state)
            .await?
            .ok_or(ApiError::Forbidden {
                code: "oidc",
                message: "this sign-in link expired; try again",
            })?;
    let p = oidc::get(&st.pool, tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let d = discover(&p.issuer).await?;
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code),
        ("redirect_uri", p.redirect_uri.clone()),
        ("client_id", p.client_id.clone()),
        ("code_verifier", verifier),
    ];
    if let Some(sealed) = &p.client_secret_enc {
        let kek = &st
            .signer
            .as_ref()
            .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?
            .kek;
        let secret = kek
            .open(&format!("oidc_client_secret:{tenant_id}"), sealed)
            .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
        form.push((
            "client_secret",
            String::from_utf8_lossy(&secret).into_owned(),
        ));
    }
    let tok: TokenResponse = http()
        .post(&d.token_endpoint)
        .form(&form)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| ApiError::Unavailable(format!("token exchange failed: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::Unavailable(format!("bad token response: {e}")))?;
    let claims = verify_id_token(&tok.id_token, &d, &p.client_id).await?;
    if claims.get("nonce").and_then(Value::as_str) != Some(nonce.as_str()) {
        return Err(ApiError::Forbidden {
            code: "oidc",
            message: "sign-in response did not match this request",
        });
    }
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let limits = crate::settings::values(st).await?;
    if let Some(sid) = step_up {
        // Re-authentication of a live session: same person, and the provider really asked again.
        let fresh = claims
            .get("auth_time")
            .and_then(Value::as_i64)
            .is_some_and(|t| Utc::now().timestamp() - t <= limits.int("auth.step_up_minutes") * 60);
        let same = oidc::session_subject(&st.pool, sid).await?.as_deref() == Some(subject.as_str());
        let mut tx = st.pool.begin().await?;
        if same && fresh && !subject.is_empty() {
            oidc::mark_stepped_up(&mut tx, sid).await?;
        }
        audit::append(
            &mut tx,
            tenant_id,
            &format!("oidc:{subject}"),
            if same && fresh {
                "admin.step_up"
            } else {
                "admin.step_up_failed"
            },
            &format!("session:{sid}"),
            json!({"method": "oidc", "same_subject": same, "fresh_auth_time": fresh}),
        )
        .await?;
        tx.commit().await?;
        if !(same && fresh) {
            return Err(ApiError::Forbidden {
                code: "oidc",
                message:
                    "the identity provider did not confirm a fresh sign-in by the same account",
            });
        }
        return Ok(Finished::StepUp);
    }
    let display = ["email", "preferred_username", "name"]
        .iter()
        .find_map(|k| claims.get(*k).and_then(Value::as_str))
        .unwrap_or(&subject)
        .to_string();
    let groups: Vec<String> = claims
        .get(&p.groups_claim)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|g| g.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let mapping = p.role_mappings.as_array().into_iter().flatten().find(|m| {
        m.get("group")
            .and_then(Value::as_str)
            .is_some_and(|g| groups.iter().any(|x| x == g))
    });
    let Some(m) = mapping else {
        let mut tx = st.pool.begin().await?;
        audit::append(
            &mut tx,
            tenant_id,
            &format!("user:{display}"),
            "admin.sign_in_denied",
            "oidc",
            json!({"subject": subject, "groups": groups}),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::Forbidden {
            code: "oidc",
            message: "your account has no MyDM role; ask an administrator",
        });
    };
    let role = Role::parse(m.get("role").and_then(Value::as_str).unwrap_or_default()).ok_or(
        ApiError::Forbidden {
            code: "oidc",
            message: "bad role mapping",
        },
    )?;
    let scope: Option<Vec<Uuid>> = m
        .get("device_group_ids")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                .collect()
        });
    let token = secrets::generate_secret("mdmses");
    let mut tx = st.pool.begin().await?;
    let s = oidc::create_session(
        &mut tx,
        tenant_id,
        &secrets::hash_secret(&token),
        &subject,
        &display,
        role.as_str(),
        scope.as_deref(),
        Utc::now() + Duration::hours(limits.int("auth.session_hours")),
    )
    .await?;
    audit::append(
        &mut tx,
        tenant_id,
        &format!("user:{display}"),
        "admin.sign_in",
        &format!("session:{}", s.id),
        json!({"subject": subject, "role": role, "groups": groups}),
    )
    .await?;
    tx.commit().await?;
    Ok(Finished::Session(token))
}

/// Verify an ID token's signature (provider JWKS), issuer, audience and expiry; return its claims.
async fn verify_id_token(id_token: &str, d: &Discovery, client_id: &str) -> ApiResult<Value> {
    use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
    let header = decode_header(id_token).map_err(|_| ApiError::Forbidden {
        code: "oidc",
        message: "malformed ID token",
    })?;
    if !matches!(
        header.alg,
        Algorithm::RS256 | Algorithm::ES256 | Algorithm::PS256 | Algorithm::ES384
    ) {
        return Err(ApiError::Forbidden {
            code: "oidc",
            message: "unsupported ID token algorithm",
        });
    }
    let jwks: JwkSet = http()
        .get(&d.jwks_uri)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| ApiError::Unavailable(format!("JWKS unreachable: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::Unavailable(format!("bad JWKS: {e}")))?;
    let jwk = match &header.kid {
        Some(kid) => jwks.find(kid),
        None => jwks.keys.first(),
    }
    .ok_or(ApiError::Forbidden {
        code: "oidc",
        message: "ID token signed by an unknown key",
    })?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| ApiError::Forbidden {
        code: "oidc",
        message: "unusable signing key",
    })?;
    let mut v = Validation::new(header.alg);
    v.set_audience(&[client_id]);
    v.set_issuer(&[d.issuer.as_str()]);
    v.leeway = 60;
    let data = decode::<Value>(id_token, &key, &v).map_err(|_| ApiError::Forbidden {
        code: "oidc",
        message: "the ID token did not verify",
    })?;
    Ok(data.claims)
}

pub async fn logout(State(st): State<AppState>, headers: HeaderMap) -> ApiResult<StatusCode> {
    if let Some(t) = bearer(&headers) {
        if t.starts_with("mdmses_") {
            oidc::end_session(&st.pool, &secrets::hash_secret_all(t)).await?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Whether OIDC sign-in is configured (public: the sign-in page shows the button).
pub async fn status(State(st): State<AppState>) -> ApiResult<Response> {
    let on = oidc::get(&st.pool, st.tenant_id).await?.is_some();
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"oidc": on})),
    )
        .into_response())
}
