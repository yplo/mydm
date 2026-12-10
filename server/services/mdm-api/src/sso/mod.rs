// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! MyDM as an OpenID Connect provider for the organisation's web apps
//! (docs/design/identity-sso-and-sign-in-security.md, "MyDM as an identity provider (SSO for web
//! apps)", build step 10). Device users sign in once at `/sso/` (MyDM password with an optional
//! second factor, or an upstream identity provider) and every app registered under **SSO apps**
//! signs them in with the authorization code flow and PKCE.
//!
//! - [`provider`]: discovery, JWKS, `/sso/authorize`, `/sso/token`, `/sso/userinfo`,
//!   `/sso/revoke`, RP-initiated and back-channel logout.
//! - [`page`]: the sign-in, consent and account pages (server-rendered, no third-party scripts).
//! - [`admin`]: `/api/v1/sso/*` for the console (apps, secrets, sessions, keys, templates).
//! - [`device`]: silent sign-on on managed devices (contract §41): the address that asks browsers
//!   for the device-user certificate, and the housekeeping of device sessions.
//! - [`keys`]: ES256 and RS256 signing keys with publish-before-use rotation.
//!
//! Every `/sso/` address answers only while the setting `sso.mode` is `mydm` (otherwise the quiet
//! bare 404); the issuer is the console's address (`MDM_CONSOLE_URL`) + `/sso`. Security path:
//! review needed.

pub mod admin;
pub mod device;
pub mod keys;
pub mod page;
pub mod provider;

use crate::AppState;
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use mdm_db::sso as db;
use mdm_http::{ApiError, ApiResult};
use rand::RngCore;
use uuid::Uuid;

/// Session cookie (the hash is stored).
pub const SESSION_COOKIE: &str = "mydm_sso";
/// Sign-in-in-progress cookie, binding a flow to the browser that started it.
pub const FLOW_COOKIE: &str = "mydm_sso_flow";
/// The person signed out here: the sign-in page asks before using the device's sign-in again.
pub const SIGNED_OUT_COOKIE: &str = "mydm_sso_out";
/// How long it asks.
pub const SIGNED_OUT_SECS: i64 = 12 * 3600;

/// `/sso/...` routes; the caller adds the rate limits.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/sso/.well-known/openid-configuration",
            get(provider::discovery),
        )
        .route("/sso/jwks", get(provider::jwks))
        .route(
            "/sso/authorize",
            get(provider::authorize_get).post(provider::authorize_post),
        )
        .route("/sso/token", post(provider::token))
        .route(
            "/sso/userinfo",
            get(provider::userinfo).post(provider::userinfo),
        )
        .route("/sso/revoke", post(provider::revoke))
        .route(
            "/sso/logout",
            get(provider::logout).post(provider::logout_post),
        )
        .route("/sso/signin", get(page::signin).post(page::signin_post))
        .route("/sso/account", get(page::account).post(page::account_post))
        .route("/sso/upstream", get(page::upstream))
        .route("/sso/passkey.js", get(page::passkey_js))
        .route("/sso/device.js", get(page::device_js))
        .route("/sso", get(page::home))
        .route("/sso/", get(page::home))
}

/// Settings that shape the provider, read per request.
#[derive(Debug, Clone)]
pub struct Config {
    pub issuer: String,
    pub user_signin: String,
    pub second_factor: String,
    pub idle_minutes: i64,
    pub max_hours: i64,
    pub upstream_new_people: bool,
    pub lockout_failures: i32,
    pub lockout_minutes: i32,
    pub password_min: usize,
    /// The certificate address (`MDM_SSO_DEVICE_URL`) while silent sign-on on managed devices is
    /// on (`sso.device_signin`).
    pub device_origin: Option<String>,
}

impl Config {
    pub fn secure(&self) -> bool {
        self.issuer.starts_with("https://")
    }

    /// Cookie name: `__Host-` on HTTPS (bound to this host, path `/`, Secure).
    pub fn cookie_name(&self, base: &str) -> String {
        if self.secure() {
            format!("__Host-{base}")
        } else {
            base.to_string()
        }
    }

    pub fn set_cookie(&self, base: &str, value: &str, max_age_secs: i64) -> HeaderValue {
        let secure = if self.secure() { "; Secure" } else { "" };
        HeaderValue::from_str(&format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}",
            self.cookie_name(base)
        ))
        .expect("cookie header")
    }

    pub fn clear_cookie(&self, base: &str) -> HeaderValue {
        self.set_cookie(base, "", 0)
    }
}

/// The configuration, or `None` while SSO is off (or no console address is known).
pub async fn config(st: &AppState) -> ApiResult<Option<Config>> {
    let v = crate::settings::values(st).await?;
    if v.str("sso.mode") != "mydm" {
        return Ok(None);
    }
    let Some(rp) = st.webauthn_rp.as_ref() else {
        return Ok(None);
    };
    Ok(Some(Config {
        issuer: format!("{}/sso", rp.origin.trim_end_matches('/')),
        user_signin: v.str("sso.user_signin"),
        second_factor: v.str("sso.second_factor"),
        idle_minutes: v.int("sso.session_idle_hours") * 60,
        max_hours: v.int("sso.session_max_hours"),
        upstream_new_people: v.bool("sso.upstream_new_people"),
        lockout_failures: v.int("user_signin.lockout_failures") as i32,
        lockout_minutes: v.int("user_signin.lockout_minutes") as i32,
        password_min: v.int("user_signin.password_min_length") as usize,
        device_origin: st
            .sso_device_origin
            .clone()
            .filter(|_| v.bool("sso.device_signin")),
    }))
}

/// Gate: every `/sso/` address answers only while SSO is on (`sso.mode` = `mydm`).
async fn gate(State(st): State<AppState>, req: Request, next: Next) -> Response {
    match config(&st).await {
        Ok(Some(_)) => next.run(req).await,
        Ok(None) => mdm_http::guard::unrecognised(),
        Err(e) => e.into_response(),
    }
}

/// The routes behind the gate.
pub fn gated(st: AppState) -> Router<AppState> {
    routes().route_layer(middleware::from_fn_with_state(st, gate))
}

pub fn random_token(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut b);
    crate::webauthn::b64(&b)
}

pub fn hash(s: &str) -> String {
    mdm_core::secrets::hash_secret(s)
}

/// A cookie's value from the request.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
        .filter(|v| !v.is_empty())
}

/// The live SSO session of this browser.
pub async fn current_session(
    st: &AppState,
    cfg: &Config,
    headers: &HeaderMap,
) -> ApiResult<Option<(db::Session, String)>> {
    let Some(c) = cookie(headers, &cfg.cookie_name(SESSION_COOKIE)) else {
        return Ok(None);
    };
    let s = db::session_by_cookie(&st.pool, st.tenant_id, &hash(&c), cfg.idle_minutes).await?;
    Ok(s.map(|s| (s, c)))
}

/// A form token tying account page forms to the session cookie (forms from elsewhere can't know
/// it).
pub fn form_token(session_cookie: &str) -> String {
    let h = mdm_core::secrets::sha256_hex(format!("sso-form:{session_cookie}").as_bytes());
    h[..32].to_string()
}

pub fn esc(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            c if c.is_control() && c != '\n' => String::new(),
            c => c.to_string(),
        })
        .collect()
}

/// A page of the SSO provider: no caching, no framing, only our own script.
pub fn html(status: StatusCode, title: &str, body: &str) -> Response {
    html_connecting(status, title, body, None)
}

/// [`html`] whose script may also call this origin (the certificate address).
pub fn html_connecting(
    status: StatusCode,
    title: &str,
    body: &str,
    origin: Option<&str>,
) -> Response {
    let doc = format!(
        "<!doctype html><html lang=en><meta charset=utf-8>\
         <meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>{t} - MyDM</title><style>\
         body{{font-family:system-ui,sans-serif;max-width:30rem;margin:2rem auto;padding:0 1rem;\
         color:#1b1f24;background:#fff}}h1{{font-size:1.4rem}}\
         .card{{border:1px solid #d0d7de;border-radius:8px;padding:1rem;margin:1rem 0}}\
         label{{display:block;margin:.7rem 0 .2rem;font-weight:600}}\
         input[type=text],input[type=password]{{width:100%;box-sizing:border-box;font:inherit;padding:.5rem;\
         border:1px solid #8c959f;border-radius:6px}}\
         button,a.button{{font:inherit;padding:.55rem 1.1rem;border-radius:6px;border:1px solid #1f6feb;\
         background:#1f6feb;color:#fff;text-decoration:none;display:inline-block;margin:.6rem .3rem 0 0;\
         cursor:pointer}}button.plain,a.plain{{background:#fff;color:#1f6feb}}\
         button.danger{{background:#fff;color:#cf222e;border-color:#cf222e}}\
         .error{{color:#cf222e;font-weight:600}}.muted{{color:#57606a;font-size:.9rem}}\
         table{{border-collapse:collapse;width:100%}}td{{padding:.3rem;border-top:1px solid #d0d7de;vertical-align:top}}\
         </style><h1>{t}</h1>{body}\
         <p class=muted>MyDM single sign-on, <a href=\"https://github.com/yplo/mydm\">github.com/yplo/mydm</a></p>",
        t = esc(title),
    );
    let mut r = (status, axum::response::Html(doc)).into_response();
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    let csp = format!(
        "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'{}; frame-ancestors 'none'; base-uri 'none'",
        origin.map(|o| format!(" {o}")).unwrap_or_default()
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp).expect("an origin is ASCII"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}

/// The device groups of a person, and whether an app lets them in.
pub async fn may_use(st: &AppState, app: &db::App, end_user_id: Uuid) -> ApiResult<bool> {
    if app.paused {
        return Ok(false);
    }
    if app.allow_everyone {
        return Ok(true);
    }
    let groups = db::person_groups(&st.pool, st.tenant_id, end_user_id).await?;
    Ok(groups.iter().any(|(id, _)| app.allowed_groups.contains(id)))
}

/// A session's `amr` as one app sees it. A second factor only the device checked (it was offline
/// at the OS sign-in) is kept as an internal marker; it counts as `mfa` for apps that accept it
/// and for MyDM's own account page, and for other apps it isn't there (contract §41).
pub fn effective_amr(app: Option<&db::App>, amr: &[String]) -> Vec<String> {
    use mdm_core::device_sso::AMR_DEVICE_MFA;
    let mut out: Vec<String> = amr
        .iter()
        .filter(|m| *m != AMR_DEVICE_MFA)
        .cloned()
        .collect();
    if out.len() != amr.len()
        && app.is_none_or(|a| a.accept_device_verified_mfa)
        && !out.iter().any(|m| m == "mfa")
    {
        out.push("mfa".into());
    }
    out
}

/// Whether the factors used include a second one (give it [`effective_amr`]).
pub fn has_second_factor(amr: &[String]) -> bool {
    amr.iter()
        .any(|m| m == "otp" || m == "hwk" || m == "mfa" || m == "rec")
}

pub const ACR_PASSWORD: &str = "urn:mydm:acr:password";
pub const ACR_MFA: &str = "urn:mydm:acr:mfa";

pub fn acr_of(amr: &[String]) -> &'static str {
    if has_second_factor(amr) {
        ACR_MFA
    } else {
        ACR_PASSWORD
    }
}

/// Background work: purge what ran out; end every SSO session when SSO was switched off.
pub fn spawn(st: AppState) {
    device::spawn_sweep(st.clone());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            if let Err(e) = round(&st).await {
                tracing::warn!(error = %e, "SSO housekeeping failed");
            }
        }
    });
}

async fn round(st: &AppState) -> ApiResult<()> {
    db::purge(&st.pool).await?;
    mdm_db::device_sso::purge(&st.pool).await?;
    let cfg = config(st).await?;
    if cfg.as_ref().is_some_and(|c| c.device_origin.is_none()) {
        device::switched_off(st).await?;
    }
    if cfg.is_none() {
        let mut tx = st.pool.begin().await?;
        let n = db::end_all(&mut tx, st.tenant_id, "sso_off").await?;
        if n > 0 {
            mdm_db::audit::append(
                &mut tx,
                st.tenant_id,
                "system",
                "sso.signout",
                "sso:all",
                serde_json::json!({"reason": "sso_off", "sessions": n}),
            )
            .await?;
        }
        tx.commit().await?;
        device::switched_off(st).await?;
    }
    Ok(())
}

/// The issuer-relative time a token runs out.
pub fn exp(minutes: i32) -> DateTime<Utc> {
    Utc::now() + chrono::Duration::minutes(minutes.max(1).into())
}

pub fn bad(msg: impl Into<String>) -> ApiError {
    ApiError::BadRequest(msg.into())
}
