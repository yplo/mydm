// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! OIDC sign-in for the console (PLAN.md, "Role-based access control for admins": roles bound to
//! identity-provider groups). Authorization code flow with PKCE, state and nonce; the ID token is
//! checked against the provider's JWKS (RS256 or ES256), audience and issuer. The admin's groups map
//! to a built-in role and optional device-group scope; the first matching mapping wins and a user
//! with no mapping gets no access.
//!
//! Microsoft Entra ID (docs/design/identity-sso-and-sign-in-security.md, "Admin console"): with
//! `subject_mode = entra_oid` (the default for issuers on `login.microsoftonline.com`) a person is
//! keyed by the token's `tid` + `oid`, which are the same in every app registration, instead of
//! `sub`, which differs per app. App roles (`roles_claim`, default `roles`) are matched against the
//! role mappings like groups. When Entra leaves the groups out of the token (group overage:
//! `_claim_names.groups` or `hasgroups`), they are read from Microsoft Graph
//! (`/v1.0/users/{oid}/transitiveMemberOf`) with a client-credentials token from the provider's
//! token endpoint and the client secret or certificate (`oidc_client_key.rs`); with neither the
//! sign-in is refused with a message naming the fixes. The audit entry says where the groups came from.
//!
//! The session is a random bearer secret (`mdmses_…`, stored hashed, 12 hours). It reaches the
//! console in the URL fragment of the final redirect, which browsers never send to a server, so it
//! can't land in access logs.

use crate::oidc_client_key;
use crate::rbac::actor;
use crate::role_approval::{gate, mixed_up, Answer, Op, Outcome, RoleHeld, Run};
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
use mdm_db::{audit, oidc, oidc_client_keys};
use mdm_http::{bearer, check_len, ApiError, ApiResult};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Default of `auth.session_hours`; the effective value comes from the global settings.
pub const SESSION_HOURS: i64 = 12;

pub(crate) fn random_b64(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub(crate) fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .expect("http client")
}

#[derive(Debug, Deserialize)]
pub(crate) struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    pub(crate) token_endpoint: String,
    jwks_uri: String,
    /// What client assertions may be signed with; many providers leave it out.
    #[serde(default)]
    pub(crate) token_endpoint_auth_signing_alg_values_supported: Vec<String>,
}

pub(crate) async fn discover(issuer: &str) -> ApiResult<Discovery> {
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
    /// `[{"group": "...", "role": "helpdesk", "device_group_ids": [...]}]`; `group` matches a
    /// value of the groups claim or of the roles claim.
    role_mappings: Vec<Value>,
    /// `oidc` only here; SAML providers are saved through `PUT /api/v1/saml`.
    #[serde(default)]
    kind: Option<String>,
    /// `sub` or `entra_oid`. Not given: kept as it is; for a new provider or a new issuer,
    /// `entra_oid` when the issuer is on `login.microsoftonline.com`, else `sub`.
    #[serde(default)]
    subject_mode: Option<String>,
    /// Claim with app roles (default `roles`). Not given: kept.
    #[serde(default)]
    roles_claim: Option<String>,
    /// Only look up overage groups for tokens of this tenant; `""` clears it. Not given: kept.
    #[serde(default)]
    graph_tenant_id: Option<String>,
    /// Microsoft Graph's address (default `https://graph.microsoft.com`). Not given: kept.
    #[serde(default)]
    graph_base_url: Option<String>,
    /// How MyDM proves itself at the token endpoint: `client_secret`, or `private_key_jwt` with
    /// the active key of `/api/v1/oidc/client-keys`, which the provider must accept before this is
    /// saved. Not given: kept; `client_secret` for a new provider.
    #[serde(default)]
    client_auth: Option<String>,
}

/// Microsoft Entra ID's sign-in host: its issuers default to `subject_mode = entra_oid`.
const ENTRA_HOST: &str = "login.microsoftonline.com";
pub const DEFAULT_GRAPH_URL: &str = "https://graph.microsoft.com";

pub(crate) fn is_entra(issuer: &str) -> bool {
    reqwest::Url::parse(issuer)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case(ENTRA_HOST)))
        .unwrap_or(false)
}

/// `https://…`, or `http://` only on the loopback (tests, lab).
pub(crate) fn https_or_loopback(url: &str) -> bool {
    url.starts_with("https://")
        || url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost")
}

#[derive(Serialize)]
pub struct OidcConfig {
    /// Null until a provider is saved.
    provider: Option<oidc::Provider>,
}

pub async fn get_provider(State(st): State<AppState>) -> ApiResult<Json<OidcConfig>> {
    let p = oidc::get(&st.pool, st.tenant_id).await?;
    Ok(Json(OidcConfig { provider: p }))
}

/// The provider as it is saved, without its client secret.
#[derive(Clone, Serialize, Deserialize)]
pub struct OidcPlan {
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    pub(crate) redirect_uri: String,
    pub(crate) groups_claim: String,
    pub(crate) role_mappings: Vec<Value>,
    pub(crate) subject_mode: String,
    pub(crate) roles_claim: String,
    pub(crate) graph_tenant_id: Option<String>,
    pub(crate) graph_base_url: String,
    pub(crate) client_auth: String,
    /// The client key the provider accepted when this was asked for: the only one it may be saved
    /// with. `None` when how MyDM signs in there stays as it is.
    pub(crate) client_key: Option<String>,
    /// A new client secret comes with it; otherwise the stored one is kept.
    pub(crate) new_client_secret: bool,
}

/// Save the OIDC provider (replacing a SAML one).
pub async fn put_provider(
    State(st): State<AppState>,
    Json(b): Json<ProviderIn>,
) -> ApiResult<RoleHeld<oidc::Provider>> {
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
    if !https_or_loopback(&b.issuer) {
        return Err(ApiError::BadRequest(
            "`issuer` must be https (http only for localhost)".into(),
        ));
    }
    for m in &b.role_mappings {
        if m.get("group").and_then(Value::as_str).is_none() {
            return Err(ApiError::BadRequest(
                "each role mapping needs `group` and a valid `role`".into(),
            ));
        }
    }
    if b.kind.as_deref().is_some_and(|k| k != "oidc") {
        return Err(ApiError::BadRequest(
            "only `kind` = `oidc` here; save a SAML provider with PUT /api/v1/saml".into(),
        ));
    }
    let old = oidc::get(&st.pool, st.tenant_id).await?;
    let same_issuer = old.as_ref().is_some_and(|o| o.issuer == b.issuer);
    let subject_mode = match (&b.subject_mode, &old) {
        (Some(m), _) => m.clone(),
        (None, Some(o)) if same_issuer => o.subject_mode.clone(),
        (None, _) if is_entra(&b.issuer) => "entra_oid".into(),
        (None, _) => "sub".into(),
    };
    if !matches!(subject_mode.as_str(), "sub" | "entra_oid") {
        return Err(ApiError::BadRequest(
            "`subject_mode` must be `sub` or `entra_oid`".into(),
        ));
    }
    let roles_claim = b
        .roles_claim
        .clone()
        .or_else(|| old.as_ref().map(|o| o.roles_claim.clone()))
        .filter(|c| !c.trim().is_empty())
        .unwrap_or_else(|| "roles".into());
    let graph_tenant_id = match &b.graph_tenant_id {
        Some(t) if t.trim().is_empty() => None,
        Some(t) => Some(t.trim().to_string()),
        None => old.as_ref().and_then(|o| o.graph_tenant_id.clone()),
    };
    let graph_base_url = b
        .graph_base_url
        .clone()
        .or_else(|| old.as_ref().map(|o| o.graph_base_url.clone()))
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_GRAPH_URL.into())
        .trim_end_matches('/')
        .to_string();
    for (k, v) in [
        ("roles_claim", Some(&roles_claim)),
        ("graph_tenant_id", graph_tenant_id.as_ref()),
        ("graph_base_url", Some(&graph_base_url)),
    ] {
        check_len(k, v.map(String::as_str), 500)?;
    }
    if !https_or_loopback(&graph_base_url) {
        return Err(ApiError::BadRequest(
            "`graph_base_url` must be https (http only for localhost)".into(),
        ));
    }
    // SAML in between forgets the method: its certificate may be long gone from the provider.
    let old = old.filter(|o| o.kind == "oidc");
    let client_auth = b
        .client_auth
        .clone()
        .or_else(|| old.as_ref().map(|o| o.client_auth.clone()))
        .unwrap_or_else(|| oidc_client_key::CLIENT_SECRET.into());
    let mut client_key = None;
    match client_auth.as_str() {
        oidc_client_key::CLIENT_SECRET => {}
        oidc_client_key::PRIVATE_KEY_JWT => {
            // Only a change of whom we talk to, or how, is tested: role mappings can still be
            // saved while the provider can't be reached.
            let same = old.as_ref().is_some_and(|o| {
                o.client_auth == client_auth
                    && o.issuer == b.issuer
                    && o.client_id == b.client_id
                    && o.subject_mode == subject_mode
            });
            if !same {
                let p = oidc::Provider {
                    tenant_id: st.tenant_id,
                    issuer: b.issuer.clone(),
                    client_id: b.client_id.clone(),
                    client_secret_enc: None,
                    redirect_uri: b.redirect_uri.clone(),
                    groups_claim: String::new(),
                    role_mappings: Value::Null,
                    updated_by: String::new(),
                    updated_at: Utc::now(),
                    kind: "oidc".into(),
                    subject_mode: subject_mode.clone(),
                    roles_claim: roles_claim.clone(),
                    graph_tenant_id: graph_tenant_id.clone(),
                    graph_base_url: graph_base_url.clone(),
                    client_auth: client_auth.clone(),
                };
                client_key = Some(oidc_client_key::check_before_save(&st, &p).await?);
            }
        }
        _ => {
            return Err(ApiError::BadRequest(
                "`client_auth` must be `client_secret` or `private_key_jwt`".into(),
            ))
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
    let plan = OidcPlan {
        issuer: b.issuer,
        client_id: b.client_id,
        redirect_uri: b.redirect_uri,
        groups_claim: b.groups_claim.unwrap_or_else(|| "groups".into()),
        role_mappings: b.role_mappings,
        subject_mode,
        roles_claim,
        graph_tenant_id,
        graph_base_url,
        client_auth,
        client_key,
        new_client_secret: sealed.is_some(),
    };
    let held = sealed.map(|s| json!({ "client_secret_enc": s }));
    match gate(&st, Op::ConfigureOidc(Box::new(plan)), held).await? {
        Outcome::Done(Answer::Oidc(p)) => Ok(RoleHeld::Done(StatusCode::OK, p)),
        Outcome::Waiting(r) => Ok(RoleHeld::waiting(r)),
        Outcome::Done(_) => mixed_up(),
    }
}

pub(crate) async fn do_put_provider(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    b: &OidcPlan,
    sealed: Option<&str>,
    run: &Run,
) -> ApiResult<oidc::Provider> {
    for m in &b.role_mappings {
        let role = m.get("role").and_then(Value::as_str).unwrap_or_default();
        crate::roles::assign(&mut *conn, st.tenant_id, role).await?;
    }
    let mappings = json!(b.role_mappings);
    let p = oidc::upsert(
        &mut *conn,
        st.tenant_id,
        &oidc::ProviderValues {
            issuer: &b.issuer,
            client_id: &b.client_id,
            redirect_uri: &b.redirect_uri,
            groups_claim: &b.groups_claim,
            role_mappings: &mappings,
            subject_mode: &b.subject_mode,
            roles_claim: &b.roles_claim,
            graph_tenant_id: b.graph_tenant_id.as_deref(),
            graph_base_url: &b.graph_base_url,
            client_auth: &b.client_auth,
        },
        sealed,
        &actor(),
    )
    .await?;
    // The provider's row is locked now: a key retired or replaced since the test, also while a
    // request waited for its approval, is seen here.
    if b.client_auth == oidc_client_key::PRIVATE_KEY_JWT {
        let Some(active) = oidc_client_keys::active_kid(&mut *conn, st.tenant_id).await? else {
            return Err(ApiError::Conflict(
                "no client certificate is active; nothing was saved".into(),
            ));
        };
        if let Some(tested) = b.client_key.as_ref().filter(|k| **k != active) {
            return Err(ApiError::Conflict(format!(
                "the identity provider accepted `{tested}`, but `{active}` is the active client \
                 key now; nothing was saved"
            )));
        }
    }
    audit::append(
        &mut *conn,
        st.tenant_id,
        &actor(),
        "oidc.configure",
        "oidc",
        run.detail(
            json!({"issuer": b.issuer, "client_id": b.client_id, "mappings": b.role_mappings,
            "subject_mode": b.subject_mode, "roles_claim": b.roles_claim,
            "graph_tenant_id": b.graph_tenant_id, "graph_base_url": b.graph_base_url,
            "client_auth": b.client_auth}),
        ),
    )
    .await?;
    Ok(p)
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
    if p.kind == "saml" {
        return crate::saml::authorize_url(st, st.tenant_id, step_up, None).await;
    }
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

pub(crate) fn fail(msg: &str) -> Response {
    // Back to the console's sign-in page with a reason it can show.
    Redirect::to(&format!("/#/signin?error={}", urlencode(msg))).into_response()
}

pub(crate) fn urlencode(s: &str) -> String {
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

pub async fn callback(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(q): Query<Callback>,
) -> Response {
    let mut broker = None;
    let mut sso_flow = None;
    let done = finish(&st, q, &mut broker, &mut sso_flow).await;
    // A sign-in for MyDM's own single sign-on goes back to its sign-in page.
    if let Some(flow) = sso_flow {
        let who = match done {
            Ok(Finished::Broker(who)) => Ok(who),
            Ok(_) => Err("sign-in failed"),
            Err(ApiError::Forbidden { message, .. }) => Err(message),
            Err(e) => {
                tracing::warn!(error = %e, "OIDC sign-in for single sign-on failed");
                Err("sign-in failed")
            }
        };
        return crate::sso::page::upstream_done(&st, &headers, flow, who).await;
    }
    respond(&st, broker, done, "OIDC").await
}

/// The answer to the browser once the identity provider's reply was handled (OIDC and SAML).
pub(crate) async fn respond(
    st: &AppState,
    broker: Option<Uuid>,
    done: ApiResult<Finished>,
    protocol: &str,
) -> Response {
    // A sign-in from the sign-in broker's page goes back to that page, whatever happened.
    if let Some(rid) = broker {
        return match done {
            Ok(Finished::Broker(who)) => crate::signin_page::authenticated(st, rid, who).await,
            Ok(_) => crate::signin_page::failed(st, rid, "sign-in failed").await,
            Err(ApiError::Forbidden { message, .. }) => {
                crate::signin_page::failed(st, rid, message).await
            }
            Err(e) => {
                tracing::warn!(error = %e, "{protocol} sign-in for the sign-in broker failed");
                crate::signin_page::failed(st, rid, "sign-in failed").await
            }
        };
    }
    match done {
        Ok(Finished::StepUp) => axum::response::Html(
            "<!doctype html><meta charset=utf-8><title>MyDM</title><p>Confirmed. Close this window and \
             go back to the console.</p><script>window.close()</script>",
        )
        .into_response(),
        Ok(Finished::Session(token)) => Redirect::to(&format!("/#/auth/{token}")).into_response(),
        Ok(Finished::Broker(_)) => fail("sign-in failed"),
        Err(ApiError::Forbidden { message, .. }) => fail(message),
        Err(e) => {
            tracing::warn!(error = %e, "{protocol} sign-in failed");
            fail("sign-in failed")
        }
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

pub(crate) enum Finished {
    Session(String),
    StepUp,
    /// Signed in on the sign-in broker's page: the person, for the request.
    Broker(Person),
}

/// A person the identity provider signed in, as MyDM names them (console sessions, the sign-in
/// broker's tickets). Protocol-neutral, so a SAML sign-in can produce the same.
#[derive(Debug, Clone)]
pub struct Person {
    /// `sub`, or `oid:<tid>:<oid>` for Entra ID.
    pub subject: String,
    /// Email, preferred username or name, for the audit log and pages.
    pub display: String,
    /// User principal name (`upn`, else `preferred_username`).
    pub upn: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
    /// `token` or `graph` (overage).
    pub groups_source: &'static str,
}

impl Person {
    /// Groups and app roles in one list, without repeats.
    pub fn groups_and_roles(&self) -> Vec<String> {
        let mut all = self.groups.clone();
        for r in &self.roles {
            if !all.contains(r) {
                all.push(r.clone());
            }
        }
        all
    }
}

/// Who the claims name, with groups (read from Graph on overage) and app roles.
async fn person(
    st: &AppState,
    p: &oidc::Provider,
    d: &Discovery,
    claims: &Value,
    subject: &str,
) -> ApiResult<Person> {
    let claim = |k: &str| {
        claims
            .get(k)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(String::from)
    };
    let display = ["email", "preferred_username", "name"]
        .iter()
        .find_map(|k| claim(k))
        .unwrap_or_else(|| subject.to_string());
    let (groups, groups_source) = if overage(claims, &p.groups_claim) {
        (graph_groups(st, p, d, claims).await?, "graph")
    } else {
        (strings(claims, &p.groups_claim), "token")
    };
    Ok(Person {
        subject: subject.to_string(),
        display,
        upn: claim("upn").or_else(|| claim("preferred_username")),
        email: claim("email"),
        groups,
        roles: strings(claims, &p.roles_claim),
        groups_source,
    })
}

/// Start a sign-in at the tenant's identity provider for the sign-in broker's request `rid`
/// (page `/s/<code>`): the callback continues that request instead of making a session.
pub async fn broker_authorize_url(
    st: &AppState,
    tenant_id: Uuid,
    rid: Uuid,
) -> ApiResult<reqwest::Url> {
    let p = oidc::get(&st.pool, tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if p.kind == "saml" {
        return crate::saml::authorize_url(st, tenant_id, None, Some(rid)).await;
    }
    let d = discover(&p.issuer).await?;
    let (state, nonce, verifier) = (random_b64(24), random_b64(24), random_b64(48));
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    oidc::start_broker_login(&st.pool, tenant_id, &state, &nonce, &verifier, Some(rid)).await?;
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
        .append_pair("code_challenge_method", "S256")
        // The person is at the page in front of a device: always ask who they are.
        .append_pair("prompt", "select_account");
    Ok(url)
}

/// Start a sign-in at the tenant's identity provider for a single sign-on flow of MyDM's own
/// provider (`/sso/signin`): the callback continues that flow. `fresh`: the app asked for a new
/// sign-in (`prompt=login`, `max_age`), so the provider must ask again.
pub async fn sso_authorize_url(
    st: &AppState,
    tenant_id: Uuid,
    flow_id: Uuid,
    fresh: bool,
) -> ApiResult<reqwest::Url> {
    let p = oidc::get(&st.pool, tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    // A SAML answer is a cross-site POST without the sign-in page's SameSite cookie, so the flow
    // couldn't be tied to its browser. The page doesn't offer such a provider.
    if p.kind != "oidc" {
        return Err(ApiError::NotFound);
    }
    let d = discover(&p.issuer).await?;
    let (state, nonce, verifier) = (random_b64(24), random_b64(24), random_b64(48));
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    oidc::start_sso_login(&st.pool, tenant_id, &state, &nonce, &verifier, flow_id).await?;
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
    if fresh {
        url.query_pairs_mut()
            .append_pair("prompt", "login")
            .append_pair("max_age", "0");
    }
    Ok(url)
}

async fn finish(
    st: &AppState,
    q: Callback,
    broker: &mut Option<Uuid>,
    sso_flow: &mut Option<Uuid>,
) -> ApiResult<Finished> {
    // Tie the callback to its request before anything else, so errors go back to the right page.
    let login = match &q.state {
        Some(state) => oidc::take_login(&st.pool, state).await?,
        None => None,
    };
    *broker = login.as_ref().and_then(|l| l.signin_request_id);
    *sso_flow = login.as_ref().and_then(|l| l.sso_flow_id);
    if q.error.is_some() {
        return Err(ApiError::Forbidden {
            code: "oidc",
            message: "the identity provider refused the sign-in",
        });
    }
    let code = q.code.ok_or(ApiError::BadRequest("no code".into()))?;
    let login = login.ok_or(ApiError::Forbidden {
        code: "oidc",
        message: "this sign-in link expired; try again",
    })?;
    let (tenant_id, nonce, verifier, step_up) = (
        login.tenant_id,
        login.nonce,
        login.pkce_verifier,
        login.step_up_session,
    );
    let p = oidc::get(&st.pool, tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let d = discover(&p.issuer).await?;
    let form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code),
        ("redirect_uri", p.redirect_uri.clone()),
        ("code_verifier", verifier),
    ];
    let tok = oidc_client_key::token_request(st, &p, &d, form, "token exchange").await?;
    let tok: TokenResponse = serde_json::from_value(tok)
        .map_err(|e| ApiError::Unavailable(format!("bad token response: {e}")))?;
    let claims = verify_id_token(&tok.id_token, &d, &p.client_id).await?;
    if claims.get("nonce").and_then(Value::as_str) != Some(nonce.as_str()) {
        return Err(ApiError::Forbidden {
            code: "oidc",
            message: "sign-in response did not match this request",
        });
    }
    let subject = subject_of(&p, &claims)?;
    if broker.is_some() || sso_flow.is_some() {
        return Ok(Finished::Broker(
            person(st, &p, &d, &claims, &subject).await?,
        ));
    }
    if let Some(sid) = step_up {
        // Re-authentication of a live session: the provider really asked again.
        let limits = crate::settings::values(st).await?;
        let fresh = claims
            .get("auth_time")
            .and_then(Value::as_i64)
            .is_some_and(|t| Utc::now().timestamp() - t <= limits.int("auth.step_up_minutes") * 60);
        return step_up_done(st, tenant_id, sid, &subject, "oidc", fresh).await;
    }
    let who = person(st, &p, &d, &claims, &subject).await?;
    new_session(st, tenant_id, who, "oidc").await
}

/// Finish the step-up of session `sid`: `fresh` says the provider asked for the sign-in again; it
/// must also be the session's own person (OIDC and SAML).
pub(crate) async fn step_up_done(
    st: &AppState,
    tenant_id: Uuid,
    sid: Uuid,
    subject: &str,
    method: &'static str,
    fresh: bool,
) -> ApiResult<Finished> {
    let same = oidc::session_subject(&st.pool, sid).await?.as_deref() == Some(subject);
    let mut tx = st.pool.begin().await?;
    if same && fresh && !subject.is_empty() {
        oidc::mark_stepped_up(&mut tx, sid).await?;
    }
    audit::append(
        &mut tx,
        tenant_id,
        &format!("{method}:{subject}"),
        if same && fresh {
            "admin.step_up"
        } else {
            "admin.step_up_failed"
        },
        &format!("session:{sid}"),
        json!({"method": method, "same_subject": same, "fresh_auth_time": fresh}),
    )
    .await?;
    tx.commit().await?;
    if !(same && fresh) {
        return Err(ApiError::Forbidden {
            code: "oidc",
            message: "the identity provider did not confirm a fresh sign-in by the same account",
        });
    }
    Ok(Finished::StepUp)
}

/// A console session for the person the identity provider signed in, with the role of the first
/// role mapping that names one of their groups or roles (OIDC and SAML).
pub(crate) async fn new_session(
    st: &AppState,
    tenant_id: Uuid,
    who: Person,
    method: &'static str,
) -> ApiResult<Finished> {
    let limits = crate::settings::values(st).await?;
    let p = oidc::get(&st.pool, tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let Person {
        subject,
        display,
        groups,
        roles,
        groups_source,
        ..
    } = who;
    let mapping = p.role_mappings.as_array().into_iter().flatten().find(|m| {
        m.get("group")
            .and_then(Value::as_str)
            .is_some_and(|g| groups.iter().chain(&roles).any(|x| x == g))
    });
    let Some(m) = mapping else {
        let mut tx = st.pool.begin().await?;
        audit::append(
            &mut tx,
            tenant_id,
            &format!("user:{display}"),
            "admin.sign_in_denied",
            method,
            json!({"subject": subject, "groups": groups, "roles": roles,
                "groups_source": groups_source, "method": method}),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::Forbidden {
            code: "oidc",
            message: "your account has no MyDM role; ask an administrator",
        });
    };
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
    let role = m.get("role").and_then(Value::as_str).unwrap_or_default();
    let role = crate::roles::assign(&mut tx, tenant_id, role)
        .await
        .map_err(|e| match e {
            ApiError::BadRequest(_) => ApiError::Forbidden {
                code: "oidc",
                message: "bad role mapping",
            },
            e => e,
        })?;
    let s = oidc::create_session(
        &mut tx,
        tenant_id,
        &secrets::hash_secret(&token),
        &subject,
        &display,
        role,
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
        json!({"subject": subject, "role": role, "groups": groups, "roles": roles,
            "groups_source": groups_source, "method": method}),
    )
    .await?;
    tx.commit().await?;
    Ok(Finished::Session(token))
}

/// The provider's client secret, opened from its KEK seal; `None` when none is set.
pub(crate) fn client_secret(st: &AppState, p: &oidc::Provider) -> ApiResult<Option<String>> {
    let Some(sealed) = &p.client_secret_enc else {
        return Ok(None);
    };
    let kek = &st
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?
        .kek;
    let secret = kek
        .open(&format!("oidc_client_secret:{}", p.tenant_id), sealed)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    Ok(Some(String::from_utf8_lossy(&secret).into_owned()))
}

/// The string values of claim `name` (an array of strings, or one string).
fn strings(claims: &Value, name: &str) -> Vec<String> {
    match claims.get(name) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|g| g.as_str().map(String::from))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// Whether the provider left the groups out of the token because there are too many (Entra's
/// group overage: `_claim_names` names the groups claim, or `hasgroups` is true).
fn overage(claims: &Value, groups_claim: &str) -> bool {
    if claims.get(groups_claim).is_some_and(Value::is_array) {
        return false;
    }
    let named = claims
        .get("_claim_names")
        .and_then(|c| c.get(groups_claim).or_else(|| c.get("groups")))
        .is_some();
    named || claims.get("hasgroups").and_then(Value::as_bool) == Some(true)
}

/// Who signed in: `sub`, or for `entra_oid` the token's tenant and object ID (`oid:<tid>:<oid>`).
fn subject_of(p: &oidc::Provider, claims: &Value) -> ApiResult<String> {
    let claim = |k: &str| {
        claims
            .get(k)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
    };
    if p.subject_mode == "entra_oid" {
        let (Some(tid), Some(oid)) = (claim("tid"), claim("oid")) else {
            return Err(ApiError::Forbidden {
                code: "oidc",
                message:
                    "the ID token has no tid and oid claims; add them in the app registration \
                          or set the provider's subject_mode to sub",
            });
        };
        return Ok(format!("oid:{tid}:{oid}"));
    }
    Ok(claim("sub").unwrap_or_default().to_string())
}

#[derive(Deserialize)]
struct AccessToken {
    access_token: String,
}

/// The most pages of group memberships read from Microsoft Graph (100 per page by default).
const GRAPH_MAX_PAGES: usize = 50;

/// Whether the provider's app registration can ask Microsoft Graph in its own name, with its client
/// secret or certificate.
pub(crate) fn can_ask_graph(p: &oidc::Provider) -> bool {
    oidc_client_key::can_authenticate(p)
}

/// An access token for Microsoft Graph in the app's own name (client credentials).
async fn graph_token(st: &AppState, p: &oidc::Provider, d: &Discovery) -> ApiResult<String> {
    let base = p.graph_base_url.trim_end_matches('/');
    let scope = format!("{base}/.default");
    let form = vec![
        ("grant_type", "client_credentials".to_string()),
        ("scope", scope),
    ];
    let tok = oidc_client_key::token_request(st, p, d, form, "Graph token request").await?;
    let tok: AccessToken = serde_json::from_value(tok)
        .map_err(|e| ApiError::Unavailable(format!("bad Graph token response: {e}")))?;
    Ok(tok.access_token)
}

/// [`graph_token`] outside a sign-in, for the daily check of people's groups
/// (`directory_groups.rs`).
pub(crate) async fn graph_access(st: &AppState, p: &oidc::Provider) -> ApiResult<String> {
    let d = discover(&p.issuer).await?;
    graph_token(st, p, &d).await
}

/// Why Microsoft Graph gave no answer about a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GraphError {
    /// Graph says the person doesn't exist (its own answer, not just any `404`).
    NotFound,
    /// The app lacks the permission; Graph's code.
    Denied(String),
    /// The access token isn't accepted (any more).
    Unauthorized,
    /// Too many requests, or Graph is busy: come back after this many seconds.
    Busy(Option<u64>),
    Failed(String),
}

impl std::fmt::Display for GraphError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GraphError::NotFound => f.write_str("the person doesn't exist"),
            GraphError::Denied(code) => write!(f, "permission denied ({code})"),
            GraphError::Unauthorized => f.write_str("the access token was refused"),
            GraphError::Busy(_) => f.write_str("too many requests"),
            GraphError::Failed(m) => f.write_str(m),
        }
    }
}

/// What a refusal of Graph means. `code` is `error.code` of its answer.
fn graph_refusal(status: u16, code: &str, retry_after: Option<u64>) -> GraphError {
    match status {
        401 => GraphError::Unauthorized,
        403 => GraphError::Denied(code.to_string()),
        404 if code == "Request_ResourceNotFound" => GraphError::NotFound,
        429 | 503 | 504 => GraphError::Busy(retry_after),
        _ => GraphError::Failed(format!("HTTP {status} {code}").trim_end().to_string()),
    }
}

async fn graph_get(client: &reqwest::Client, url: &str, token: &str) -> Result<Value, GraphError> {
    let failed = |e: reqwest::Error| GraphError::Failed(e.without_url().to_string());
    let r = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(failed)?;
    if r.status().is_success() {
        return r.json().await.map_err(failed);
    }
    let status = r.status().as_u16();
    let retry_after = r
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok());
    let body: Value = r.json().await.unwrap_or(Value::Null);
    let code: String = body["error"]["code"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(100)
        .collect();
    Err(graph_refusal(status, &code, retry_after))
}

/// Whether this can be the object ID of a person, so it can stand in Graph's address.
pub(crate) fn is_oid(oid: &str) -> bool {
    !oid.is_empty() && oid.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// The groups (object IDs, nested groups included) Graph lists for the person `oid`, and whether
/// that is all of them. The app needs `GroupMember.Read.All` as an application permission.
pub(crate) async fn graph_member_groups(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    oid: &str,
) -> Result<(Vec<String>, bool), GraphError> {
    let base = base.trim_end_matches('/');
    let mut url = format!("{base}/v1.0/users/{oid}/transitiveMemberOf?$select=id");
    let mut groups = Vec::new();
    for _ in 0..GRAPH_MAX_PAGES {
        let page = graph_get(client, &url, token).await?;
        let Some(items) = page["value"].as_array() else {
            return Err(GraphError::Failed("an answer without a list".into()));
        };
        for item in items {
            let kind = item.get("@odata.type").and_then(Value::as_str);
            if kind.is_none_or(|k| k == "#microsoft.graph.group") {
                if let Some(id) = item.get("id").and_then(Value::as_str) {
                    groups.push(id.to_string());
                }
            }
        }
        // Follow the next page only on the same Graph address.
        match page.get("@odata.nextLink").and_then(Value::as_str) {
            Some(next) if next.starts_with(&format!("{base}/")) => url = next.to_string(),
            Some(_) => return Ok((groups, false)),
            None => return Ok((groups, true)),
        }
    }
    Ok((groups, false))
}

/// Whether the person's account is enabled at the directory; `None` when Graph doesn't say. The
/// app needs `User.Read.All`.
pub(crate) async fn graph_account_enabled(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    oid: &str,
) -> Result<Option<bool>, GraphError> {
    let base = base.trim_end_matches('/');
    let url = format!("{base}/v1.0/users/{oid}?$select=id,accountEnabled");
    Ok(graph_get(client, &url, token).await?["accountEnabled"].as_bool())
}

/// The person's groups from Microsoft Graph, for a token with group overage. Without a client
/// secret or certificate the sign-in is refused with what to change.
async fn graph_groups(
    st: &AppState,
    p: &oidc::Provider,
    d: &Discovery,
    claims: &Value,
) -> ApiResult<Vec<String>> {
    let refuse = |message| ApiError::Forbidden {
        code: "oidc",
        message,
    };
    if !can_ask_graph(p) {
        return Err(refuse(
            "too many groups to fit in the sign-in token, and no client secret or certificate is \
             set to read them from Microsoft Graph: map app roles instead of groups, or give the \
             app a certificate or client secret and the GroupMember.Read.All application permission",
        ));
    }
    let oid = claims
        .get("oid")
        .and_then(Value::as_str)
        .filter(|o| is_oid(o))
        .ok_or_else(|| refuse("the ID token has too many groups and no oid claim"))?;
    if let Some(want) = &p.graph_tenant_id {
        if claims.get("tid").and_then(Value::as_str) != Some(want.as_str()) {
            return Err(refuse(
                "the ID token's tenant is not the one MyDM reads groups for",
            ));
        }
    }
    let token = graph_token(st, p, d).await?;
    let (groups, _) = graph_member_groups(&http(), &p.graph_base_url, &token, oid)
        .await
        .map_err(|e| ApiError::Unavailable(format!("Microsoft Graph refused: {e}")))?;
    Ok(groups)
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

/// Whether single sign-on is configured (public: the sign-in page shows the button). `oidc` is
/// true for either protocol (its login address sends the person to SAML when that is configured);
/// `kind` and `saml` say which.
pub async fn status(State(st): State<AppState>) -> ApiResult<Response> {
    let p = oidc::get(&st.pool, st.tenant_id).await?;
    let kind = p.as_ref().map(|p| p.kind.clone());
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"oidc": p.is_some(), "saml": kind.as_deref() == Some("saml"), "kind": kind})),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only Graph's own "not found" means that the person is gone: a proxy's or a wrong address's
    /// `404` must never take anybody's groups away.
    #[test]
    fn what_graph_refuses_with() {
        let gone = "Request_ResourceNotFound";
        assert_eq!(graph_refusal(404, gone, None), GraphError::NotFound);
        assert!(matches!(
            graph_refusal(404, "", None),
            GraphError::Failed(_)
        ));
        assert!(matches!(
            graph_refusal(404, "ResourceNotFound", None),
            GraphError::Failed(_)
        ));
        assert_eq!(graph_refusal(429, "", Some(7)), GraphError::Busy(Some(7)));
        assert_eq!(graph_refusal(401, "x", None), GraphError::Unauthorized);
        assert!(matches!(
            graph_refusal(403, "x", None),
            GraphError::Denied(_)
        ));
        assert!(matches!(
            graph_refusal(500, "x", None),
            GraphError::Failed(_)
        ));
    }

    #[test]
    fn object_ids_for_addresses() {
        assert!(is_oid("00000000-0000-0000-0000-0000000000aa"));
        for bad in ["", "../me", "a?b", "x@example.org"] {
            assert!(!is_oid(bad), "{bad}");
        }
    }
}
