// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How MyDM proves itself at the OpenID Connect provider's token endpoint
//! (docs/design/identity-sso-and-sign-in-security.md, "Client certificate at the identity
//! provider"): the client secret, or `private_key_jwt` (RFC 7523) with a key MyDM makes itself.
//! Both token requests go through [`token_request`]: the code exchange of a sign-in and the
//! client-credentials token for Microsoft Graph.
//!
//! The admin uploads the key's self-signed certificate at the provider. The private half never
//! leaves the server: it is wrapped under the KEK and there is no way to read it out. Rotation is
//! `next` (upload its certificate first), activate (tested against the provider while in use),
//! then retire; until it is retired the old key can be made active again.
//!
//! The assertion's header says which key signed it:
//! - `x5t#S256`, the base64url SHA-256 of the certificate: how Microsoft Entra ID finds the
//!   uploaded certificate. Entra asks for PS256 with it (the SHA-1 `x5t` with RS256 is its older
//!   form and isn't used).
//! - `kid`: how providers holding a JWK set find it. Left out for Entra ID, which knows
//!   certificates by thumbprint and would look for a key of ours that it never got.
//!
//! An assertion is a credential for its few minutes: never log it, and never return it.

use crate::answers::Items;
use crate::oidc::{discover, http, is_entra, Discovery};
use crate::rbac::actor;
use crate::AppState;
use axum::{
    extract::{Path, State},
    Json,
};
use base64::Engine;
use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use mdm_db::{audit, oidc, oidc_client_keys as db};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// `client_auth` with a certificate.
pub const PRIVATE_KEY_JWT: &str = "private_key_jwt";
/// `client_auth` with the client secret, the default.
pub const CLIENT_SECRET: &str = "client_secret";

/// How long a key's certificate lasts. The console warns before it ends.
const CERT_DAYS: i64 = 730;
/// How long an assertion is valid, and how far back its `nbf` lies for a provider whose clock is
/// a little behind.
const ASSERTION_SECS: i64 = 300;
const ASSERTION_BACK_SECS: i64 = 60;
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

fn key_aad(tenant: Uuid, kid: &str) -> String {
    format!("oidc_client:{tenant}:{kid}")
}

fn kek(st: &AppState) -> ApiResult<&mdm_signer::Kek> {
    Ok(&st
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?
        .kek)
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn is_entra_provider(p: &oidc::Provider) -> bool {
    p.subject_mode == "entra_oid" || is_entra(&p.issuer)
}

// ---- the token request ----

/// What the token endpoint answered: the body of a success, or its error.
struct Answer {
    status: u16,
    body: Value,
}

impl Answer {
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    fn text(&self, key: &str) -> Option<String> {
        let s: String = self.body.get(key)?.as_str()?.chars().take(300).collect();
        // A provider that echoes the request must not make us show or log a credential.
        (!s.is_empty() && !s.contains("eyJ")).then_some(s)
    }

    /// The provider didn't believe who we are: `invalid_client`, or `401` whatever the code
    /// (RFC 6749 §5.2 keeps it for failed client authentication).
    fn client_refused(&self) -> bool {
        self.status == 401 || self.text("error").as_deref() == Some("invalid_client")
    }

    fn describe(&self) -> String {
        [
            Some(format!("HTTP {}", self.status)),
            self.text("error"),
            self.text("error_description"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ")
    }
}

/// The algorithm to sign with: PS256, unless the provider lists what it takes and only RS256 is
/// among it (RFC 7523 leaves the choice to the provider).
fn algorithm(p: &oidc::Provider, d: &Discovery) -> Algorithm {
    let takes = &d.token_endpoint_auth_signing_alg_values_supported;
    let has = |a: &str| takes.iter().any(|t| t == a);
    if !is_entra_provider(p) && !has("PS256") && has("RS256") {
        Algorithm::RS256
    } else {
        Algorithm::PS256
    }
}

/// A signed assertion that MyDM is `client_id`, for this token endpoint only, used once.
fn assertion(
    p: &oidc::Provider,
    d: &Discovery,
    kid: &str,
    certificate: &[u8],
    key_pkcs1: &[u8],
) -> ApiResult<String> {
    let mut header = Header::new(algorithm(p, d));
    header.x5t_s256 = Some(b64(&Sha256::digest(certificate)));
    if !is_entra_provider(p) {
        header.kid = Some(kid.to_string());
    }
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": p.client_id,
        "sub": p.client_id,
        "aud": d.token_endpoint,
        "jti": Uuid::new_v4().to_string(),
        "iat": now,
        "nbf": now - ASSERTION_BACK_SECS,
        "exp": now + ASSERTION_SECS,
    });
    jsonwebtoken::encode(&header, &claims, &EncodingKey::from_rsa_der(key_pkcs1))
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("signing the client assertion: {e}")))
}

/// Post `form` to the token endpoint, signed with this key.
async fn post_signed(
    st: &AppState,
    p: &oidc::Provider,
    d: &Discovery,
    key: &db::ClientKey,
    mut form: Vec<(&'static str, String)>,
) -> ApiResult<Answer> {
    let (Some(wrapped), Some(cert)) = (&key.wrapped_key, &key.certificate) else {
        return Err(ApiError::Conflict(format!("`{}` is retired", key.kid)));
    };
    let private = kek(st)?
        .open(
            &key_aad(p.tenant_id, &key.kid),
            &String::from_utf8_lossy(wrapped),
        )
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    form.push(("client_assertion_type", ASSERTION_TYPE.into()));
    form.push((
        "client_assertion",
        assertion(p, d, &key.kid, cert, &private)?,
    ));
    post(d, &form).await
}

async fn post(d: &Discovery, form: &[(&'static str, String)]) -> ApiResult<Answer> {
    let r = http()
        .post(&d.token_endpoint)
        .form(form)
        .send()
        .await
        .map_err(|e| ApiError::Unavailable(format!("token endpoint unreachable: {e}")))?;
    let status = r.status().as_u16();
    // An error page that isn't JSON still counts by its status.
    let body = r.json().await.unwrap_or(Value::Null);
    Ok(Answer { status, body })
}

/// Whether MyDM can prove itself at the provider at all (a public client has nothing).
pub(crate) fn can_authenticate(p: &oidc::Provider) -> bool {
    p.client_auth == PRIVATE_KEY_JWT || p.client_secret_enc.is_some()
}

/// Ask the token endpoint for what `form` says, as the configured client. `what` names the
/// request in error messages.
pub(crate) async fn token_request(
    st: &AppState,
    p: &oidc::Provider,
    d: &Discovery,
    mut form: Vec<(&'static str, String)>,
    what: &str,
) -> ApiResult<Value> {
    form.push(("client_id", p.client_id.clone()));
    let certificate = p.client_auth == PRIVATE_KEY_JWT;
    let a = if certificate {
        let key = active(st, p.tenant_id).await?;
        post_signed(st, p, d, &key, form).await?
    } else {
        if let Some(secret) = crate::oidc::client_secret(st, p)? {
            form.push(("client_secret", secret));
        }
        post(d, &form).await?
    };
    if a.ok() {
        return Ok(a.body);
    }
    if certificate && a.client_refused() {
        tracing::warn!(answer = %a.describe(), "the identity provider refused the client certificate");
        return Err(ApiError::Forbidden {
            code: "oidc",
            message: "the identity provider refused MyDM's client certificate: an Owner checks \
                      under Settings, Single sign-on that it is uploaded there and hasn't ended",
        });
    }
    Err(ApiError::Unavailable(format!(
        "{what} failed: {}",
        a.describe()
    )))
}

async fn active(st: &AppState, tenant_id: Uuid) -> ApiResult<db::ClientKey> {
    db::list(&st.pool, tenant_id)
        .await?
        .into_iter()
        .find(|k| k.status == "active")
        .ok_or_else(|| ApiError::Conflict("no client certificate is active".into()))
}

// ---- testing a key ----

/// What the provider said to a key.
#[derive(Debug, Serialize)]
pub struct ClientKeyTest {
    kid: String,
    /// `accepted`; `refused` (the provider doesn't know the certificate or the client ID); or
    /// `unclear` (it answered something that says neither).
    result: &'static str,
    /// The provider's answer in a few words, when it isn't `accepted`.
    detail: Option<String>,
}

/// Sign in as a client with `key` at the provider `p` without a person: ask for a token of our
/// own, and if the provider doesn't give clients those, exchange a made-up code: a provider checks
/// who asks before it looks at the code (RFC 6749 §4.1.3), so `invalid_grant` means it knew us.
async fn try_key(
    st: &AppState,
    p: &oidc::Provider,
    key: &db::ClientKey,
) -> ApiResult<ClientKeyTest> {
    let d = discover(&p.issuer).await?;
    let mut form = vec![
        ("grant_type", "client_credentials".to_string()),
        ("client_id", p.client_id.clone()),
    ];
    if is_entra_provider(p) {
        // Entra ID gives such a token only with a scope, and with no permission granted too.
        let base = p.graph_base_url.trim_end_matches('/');
        form.push(("scope", format!("{base}/.default")));
    }
    let mut a = post_signed(st, p, &d, key, form).await?;
    let mut accepted = a.ok() || a.text("error").as_deref() == Some("invalid_scope");
    if !accepted && !a.client_refused() {
        let form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("client_id", p.client_id.clone()),
            ("code", format!("mydm-test-{}", Uuid::new_v4())),
            ("redirect_uri", p.redirect_uri.clone()),
            ("code_verifier", crate::oidc::random_b64(48)),
        ];
        a = post_signed(st, p, &d, key, form).await?;
        accepted = a.text("error").as_deref() == Some("invalid_grant");
    }
    Ok(ClientKeyTest {
        kid: key.kid.clone(),
        result: match (accepted, a.client_refused()) {
            (true, _) => "accepted",
            (_, true) => "refused",
            _ => "unclear",
        },
        detail: (!accepted).then(|| a.describe()),
    })
}

/// Refuse a change that would leave sign-in with a key the provider doesn't accept.
async fn must_accept(st: &AppState, p: &oidc::Provider, key: &db::ClientKey) -> ApiResult<()> {
    let t = try_key(st, p, key).await?;
    if t.result == "accepted" {
        return Ok(());
    }
    Err(ApiError::Conflict(format!(
        "the identity provider didn't accept the certificate of `{}` ({}); upload it there first. \
         Nothing was changed",
        t.kid,
        t.detail.unwrap_or_default()
    )))
}

/// Before `p` is saved with `private_key_jwt`: there is an active key and the provider takes it.
/// Its `kid`, since the save may come later, when another key is active.
pub(crate) async fn check_before_save(st: &AppState, p: &oidc::Provider) -> ApiResult<String> {
    let key = active(st, p.tenant_id).await.map_err(|e| match e {
        ApiError::Conflict(_) => ApiError::Conflict(
            "make a client key, upload its certificate at the identity provider and activate it \
             before switching to the certificate"
                .into(),
        ),
        e => e,
    })?;
    must_accept(st, p, &key).await?;
    Ok(key.kid)
}

// ---- the keys (token.manage) ----

/// One of MyDM's client keys, without the private half.
#[derive(Debug, Serialize)]
pub struct ClientKeyView {
    kid: String,
    /// `next`, `active`, `retiring` (can be made active again) or `retired`.
    status: String,
    certificate_sha256: Option<String>,
    certificate_pem: Option<String>,
    /// The public key as a JWK, for providers that take a JWK set instead of a certificate.
    public_jwk: Option<Value>,
    not_after: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    activated_at: Option<DateTime<Utc>>,
    retired_at: Option<DateTime<Utc>>,
}

fn key_view(k: &db::ClientKey) -> ClientKeyView {
    let cert = k.certificate.as_deref();
    let jwk = cert
        .and_then(|c| Some((c, mdm_pki::rsa_public_key(c).ok()?)))
        .map(|(c, (n, e))| {
            json!({"kty": "RSA", "use": "sig", "kid": k.kid, "n": b64(&n), "e": b64(&e),
                "x5t#S256": b64(&Sha256::digest(c))})
        });
    ClientKeyView {
        kid: k.kid.clone(),
        status: k.status.clone(),
        certificate_sha256: cert.map(mdm_pki::sha256_hex),
        certificate_pem: cert.map(mdm_pki::der_to_pem),
        public_jwk: jwk,
        not_after: k.not_after,
        created_at: k.created_at,
        activated_at: k.activated_at,
        retired_at: k.retired_at,
    }
}

async fn provider(st: &AppState) -> ApiResult<oidc::Provider> {
    oidc::get(&st.pool, st.tenant_id)
        .await?
        .filter(|p| p.kind == "oidc")
        .ok_or_else(not_configured)
}

fn not_configured() -> ApiError {
    ApiError::BadRequest("save the OpenID Connect provider first".into())
}

async fn find(st: &AppState, kid: &str) -> ApiResult<db::ClientKey> {
    db::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|k| k.kid == kid)
        .ok_or(ApiError::NotFound)
}

/// `GET /api/v1/oidc/client-keys`: MyDM's client keys at the identity provider, newest first.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Items<ClientKeyView>>> {
    let keys = db::list(&st.pool, st.tenant_id).await?;
    Ok(Json(Items {
        items: keys.iter().map(key_view).collect(),
    }))
}

/// `POST /api/v1/oidc/client-keys/next`: make a key. Upload its certificate at the identity
/// provider before activating it.
pub async fn next_key(State(st): State<AppState>) -> ApiResult<Json<ClientKeyView>> {
    let kek = kek(&st)?.clone();
    provider(&st).await?;
    let (cert, private) =
        tokio::task::spawn_blocking(|| mdm_pki::new_client_cert("MyDM sign-in client", CERT_DAYS))
            .await
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?;
    let mut tx = st.pool.begin().await?;
    // The lock comes first: two requests at once must not take the same number.
    db::lock_provider(&mut tx, st.tenant_id)
        .await?
        .ok_or_else(not_configured)?;
    let keys = db::list(&st.pool, st.tenant_id).await?;
    if keys.iter().any(|k| k.status == "next") {
        return Err(ApiError::Conflict("a next key exists already".into()));
    }
    let n = keys
        .iter()
        .filter_map(|k| k.kid.strip_prefix("oidc-client-")?.parse::<u32>().ok())
        .max()
        .unwrap_or(0)
        + 1;
    let kid = format!("oidc-client-{n}");
    let sealed = kek.seal(&key_aad(st.tenant_id, &kid), &private);
    let k = db::insert_next(
        &mut tx,
        st.tenant_id,
        &kid,
        &sealed,
        kek.current_kid(),
        &cert.der,
        cert.not_after,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "oidc.client_key.created",
        &format!("oidc_client_key:{kid}"),
        json!({"kid": kid, "certificate_sha256": cert.sha256, "not_after": cert.not_after}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(key_view(&k)))
}

/// `POST /api/v1/oidc/client-keys/{kid}/test`: whether the identity provider accepts this key.
/// Changes nothing.
pub async fn test_key(
    State(st): State<AppState>,
    Path(kid): Path<String>,
) -> ApiResult<Json<ClientKeyTest>> {
    let p = provider(&st).await?;
    let key = find(&st, &kid).await?;
    Ok(Json(try_key(&st, &p, &key).await?))
}

/// `POST /api/v1/oidc/client-keys/{kid}/activate`: sign with the next key, or go back to the
/// previous one. While the provider uses the certificate, it must accept this key first.
pub async fn activate_key(
    State(st): State<AppState>,
    Path(kid): Path<String>,
) -> ApiResult<Json<Items<ClientKeyView>>> {
    let p = provider(&st).await?;
    let key = find(&st, &kid).await?;
    let wrong = || ApiError::Conflict(format!("`{kid}` is the active key or retired"));
    if !matches!(key.status.as_str(), "next" | "retiring") {
        return Err(wrong());
    }
    let tested = p.client_auth == PRIVATE_KEY_JWT;
    if tested {
        must_accept(&st, &p, &key).await?;
    }
    let mut tx = st.pool.begin().await?;
    let (_, client_auth) = db::lock_provider(&mut tx, st.tenant_id)
        .await?
        .ok_or_else(not_configured)?;
    if client_auth == PRIVATE_KEY_JWT && !tested {
        return Err(ApiError::Conflict(
            "the provider's settings changed meanwhile; try again".into(),
        ));
    }
    if !db::activate(&mut tx, st.tenant_id, &kid).await? {
        return Err(wrong());
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "oidc.client_key.activated",
        &format!("oidc_client_key:{kid}"),
        json!({"kid": kid, "was": key.status, "in_use": tested}),
    )
    .await?;
    tx.commit().await?;
    list(State(st)).await
}

/// `POST /api/v1/oidc/client-keys/{kid}/retire`: delete a key's private half. The active key only
/// while the provider uses the client secret.
pub async fn retire_key(
    State(st): State<AppState>,
    Path(kid): Path<String>,
) -> ApiResult<Json<Items<ClientKeyView>>> {
    let mut tx = st.pool.begin().await?;
    let in_use = db::lock_provider(&mut tx, st.tenant_id)
        .await?
        .is_some_and(|(kind, auth)| kind == "oidc" && auth == PRIVATE_KEY_JWT);
    if !db::retire(&mut tx, st.tenant_id, &kid, !in_use).await? {
        return Err(ApiError::Conflict(format!(
            "`{kid}` is the key in use or retired already"
        )));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "oidc.client_key.retired",
        &format!("oidc_client_key:{kid}"),
        json!({"kid": kid}),
    )
    .await?;
    tx.commit().await?;
    list(State(st)).await
}

// ---- upkeep ----

/// The end of the client certificate sign-in depends on (part of `GET /api/v1/pki/health`).
#[derive(Debug, Serialize)]
pub struct ClientCertHealth {
    kid: String,
    not_after: DateTime<Utc>,
    /// Whole days until it ends; negative once it has ended.
    days_left: i64,
    /// `ok`, `ending_soon` (within `cert_warn_days`) or `ended`.
    state: &'static str,
    /// Admins are warned about it: it ends soon or has ended, and people then can't sign in.
    warn: bool,
}

/// The active client certificate while the provider uses it, else `None`.
pub(crate) async fn health(
    st: &AppState,
    now: DateTime<Utc>,
    warn_days: i64,
) -> ApiResult<Option<ClientCertHealth>> {
    let used = oidc::get(&st.pool, st.tenant_id)
        .await?
        .is_some_and(|p| p.kind == "oidc" && p.client_auth == PRIVATE_KEY_JWT);
    if !used {
        return Ok(None);
    }
    let key = db::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|k| k.status == "active");
    Ok(key.and_then(|k| {
        let not_after = k.not_after?;
        let (state, days) = crate::pki::ca_state(Some(not_after), now, warn_days);
        Some(ClientCertHealth {
            kid: k.kid,
            not_after,
            days_left: days.unwrap_or_default(),
            state,
            warn: matches!(state, "ending_soon" | "ended"),
        })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, body: Value) -> Answer {
        Answer { status, body }
    }

    #[test]
    fn a_refused_client_is_told_from_other_errors() {
        assert!(answer(400, json!({"error": "invalid_client"})).client_refused());
        assert!(answer(401, Value::Null).client_refused());
        assert!(!answer(400, json!({"error": "invalid_grant"})).client_refused());
        assert!(answer(200, json!({"access_token": "x"})).ok());
    }

    #[test]
    fn an_echoed_assertion_is_never_shown() {
        let a = answer(
            400,
            json!({"error": "invalid_client", "error_description": "bad jwt eyJhbGciOi.x.y"}),
        );
        assert_eq!(a.describe(), "HTTP 400, invalid_client");
    }
}
