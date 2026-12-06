// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The sign-in broker's web page `/s/<code>` (docs/design/identity-sso-and-sign-in-security.md,
//! "One web sign-in for every device flow (the sign-in broker)"; contract §34). A device asked
//! `mdm-device` for a sign-in request and shows its code; here the person signs in through the
//! tenant's identity provider, sees which device asks (name, system, code) and approves or denies.
//! The device then collects a one-time ticket from `mdm-device`; the identity provider's tokens
//! never leave this server.
//!
//! The browser that signed in gets a random cookie (`mydm_signin`, `HttpOnly`, `SameSite=Lax`,
//! path `/s/`); the request stores only its hash, and only that browser may decide. The page is
//! protocol-neutral: [`authenticated`] takes an [`oidc::Person`], which a SAML sign-in can produce
//! the same way later.

use crate::oidc::{self, Person};
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Router,
};
use mdm_core::secrets;
use mdm_core::signin::{display_code, normalize_code};
use mdm_db::{audit, signin};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

const COOKIE: &str = "mydm_signin";

/// `/s/{code}` (page), `/s/{code}/login` (to the identity provider), `/s/{code}/decision`
/// (approve or deny). Public; the caller rate-limits them (failures count towards a ban).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/s/{code}", get(page))
        .route("/s/{code}/login", get(login))
        .route("/s/{code}/decision", post(decision))
}

fn esc(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            c if c.is_control() => String::new(),
            c => c.to_string(),
        })
        .collect()
}

/// A page of the broker: no caching, no framing (the Approve button can't be clickjacked), no
/// scripts.
fn html(status: StatusCode, title: &str, body: &str) -> Response {
    let doc = format!(
        "<!doctype html><html lang=en><meta charset=utf-8>\
         <meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>{t} - MyDM</title><style>\
         body{{font-family:system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;\
         color:#1b1f24;background:#fff}}h1{{font-size:1.4rem}}\
         .card{{border:1px solid #d0d7de;border-radius:8px;padding:1rem;margin:1rem 0}}\
         dt{{color:#57606a;font-size:.85rem}}dd{{margin:0 0 .6rem;font-weight:600}}\
         .code{{font-family:ui-monospace,monospace;font-size:1.3rem;letter-spacing:.1em}}\
         button,a.button{{font:inherit;padding:.6rem 1.2rem;border-radius:6px;border:1px solid #1f6feb;\
         background:#1f6feb;color:#fff;text-decoration:none;display:inline-block;margin:.3rem .3rem 0 0;\
         cursor:pointer}}button.deny{{background:#fff;color:#cf222e;border-color:#cf222e}}\
         .muted{{color:#57606a;font-size:.9rem}}\
         </style><h1>{t}</h1>{body}\
         <p class=muted>MyDM, <a href=\"https://github.com/yplo/mydm\">github.com/yplo/mydm</a></p>",
        t = esc(title),
    );
    let mut r = (status, axum::response::Html(doc)).into_response();
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}

/// The page for a code that isn't (or no longer) open. Counted as a probe, so guessing codes
/// leads to a ban like other failed sign-ins.
fn not_found() -> Response {
    mdm_http::guard::as_probe(html(
        StatusCode::NOT_FOUND,
        "Code not valid",
        "<p>This code is not valid or has expired. Start again on the device to get a new code.</p>",
    ))
}

fn device_card(r: &signin::Request) -> String {
    let system = match (&r.os_version, r.platform.as_str()) {
        (Some(v), p) if !v.is_empty() => format!("{v} ({p})"),
        (_, p) => p.to_string(),
    };
    format!(
        "<div class=card><dl><dt>Device</dt><dd>{}</dd><dt>System</dt><dd>{}</dd>\
         <dt>Code on its screen</dt><dd class=code>{}</dd></dl></div>",
        esc(r.hostname.as_deref().unwrap_or("(no name)")),
        esc(&system),
        esc(&display_code(&r.code)),
    )
}

fn what(r: &signin::Request) -> &'static str {
    if r.purpose == "enroll" {
        "enroll this device for you"
    } else {
        "sign you in on this device"
    }
}

fn cookie_hashes(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().strip_prefix(&format!("{COOKIE}=")))
        .flat_map(secrets::hash_secret_all)
        .collect()
}

async fn open(st: &AppState, code: &str) -> Option<signin::Request> {
    if let Err(e) = signin::sweep(&st.pool).await {
        tracing::warn!(error = %e, "expiring sign-in requests failed");
    }
    let code = normalize_code(code)?;
    signin::open_by_code(&st.pool, &code).await.ok().flatten()
}

async fn page(
    State(st): State<AppState>,
    Path(code): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(r) = open(&st, &code).await else {
        return not_found();
    };
    let card = device_card(&r);
    match r.status.as_str() {
        "pending" => {
            let configured = mdm_db::oidc::get(&st.pool, r.tenant_id)
                .await
                .ok()
                .flatten()
                .is_some_and(|p| p.kind == "oidc");
            if !configured {
                return html(
                    StatusCode::OK,
                    "Sign-in not set up",
                    &format!(
                        "{card}<p>This organisation has not set up sign-in with an identity \
                         provider in MyDM yet. Ask your IT team.</p>"
                    ),
                );
            }
            html(
                StatusCode::OK,
                "A device asks you to sign in",
                &format!(
                    "<p>A device asks to {w}. Check that its name and the code match the device \
                     in front of you.</p>{card}<p><a class=button href=\"/s/{c}/login\">Continue \
                     with your organisation account</a></p><p class=muted>If you didn't start \
                     this, close this page.</p>",
                    w = what(&r),
                    c = esc(&r.code),
                ),
            )
        }
        "authenticated" => {
            let mine = r
                .browser_hash
                .as_ref()
                .is_some_and(|h| cookie_hashes(&headers).contains(h));
            if !mine {
                return html(
                    StatusCode::CONFLICT,
                    "Code in use",
                    "<p>Someone is already signing in with this code in another browser. Start \
                     again on the device to get a new code.</p>",
                );
            }
            let who = r
                .upn
                .as_deref()
                .or(r.email.as_deref())
                .or(r.display_name.as_deref())
                .unwrap_or_default();
            html(
                StatusCode::OK,
                "Approve the sign-in?",
                &format!(
                    "<p>Allow MyDM to {w} as <strong>{who}</strong>?</p>{card}\
                     <form method=post action=\"/s/{c}/decision\">\
                     <button name=decision value=approve>Approve</button>\
                     <button class=deny name=decision value=deny>Deny</button></form>",
                    w = what(&r),
                    who = esc(who),
                    c = esc(&r.code),
                ),
            )
        }
        _ => not_found(),
    }
}

async fn login(State(st): State<AppState>, Path(code): Path<String>) -> Response {
    let Some(r) = open(&st, &code).await.filter(|r| r.status == "pending") else {
        return not_found();
    };
    match oidc::broker_authorize_url(&st, r.tenant_id, r.id).await {
        Ok(url) => Redirect::to(url.as_str()).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "sign-in broker: identity provider not reachable");
            html(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in unavailable",
                "<p>The identity provider could not be reached. Try again in a moment.</p>",
            )
        }
    }
}

/// The identity provider signed the person in for request `rid` (OIDC callback): remember them
/// and this browser, then show the approval page.
pub async fn authenticated(st: &AppState, rid: Uuid, who: Person) -> Response {
    let Ok(Some(r)) = signin::get(&st.pool, rid).await else {
        return not_found();
    };
    let secret = secrets::generate_secret("mdmsib");
    let groups = who.groups_and_roles();
    let moved = async {
        let mut tx = st.pool.begin().await?;
        let moved = signin::authenticated(
            &mut tx,
            rid,
            &secrets::hash_secret(&secret),
            &signin::Person {
                subject: &who.subject,
                display_name: &who.display,
                upn: who.upn.as_deref(),
                email: who.email.as_deref(),
                groups: &groups,
            },
        )
        .await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(moved)
    }
    .await;
    match moved {
        Ok(true) => {
            let mut resp = Redirect::to(&format!("/s/{}", r.code)).into_response();
            if let Ok(v) = HeaderValue::from_str(&format!(
                "{COOKIE}={secret}; Path=/s/; HttpOnly; Secure; SameSite=Lax; Max-Age=900"
            )) {
                resp.headers_mut().insert(header::SET_COOKIE, v);
            }
            resp
        }
        Ok(false) => not_found(),
        Err(e) => {
            tracing::warn!(error = %e, "sign-in broker: storing the sign-in failed");
            failed(st, rid, "sign-in failed").await
        }
    }
}

/// The sign-in at the identity provider failed: say why, on the broker's page.
pub async fn failed(st: &AppState, rid: Uuid, why: &str) -> Response {
    let card = match signin::get(&st.pool, rid).await {
        Ok(Some(r)) => device_card(&r),
        _ => String::new(),
    };
    mdm_http::guard::as_probe(html(
        StatusCode::FORBIDDEN,
        "Sign-in failed",
        &format!(
            "{card}<p>{}.</p><p>Start again on the device to get a new code.</p>",
            esc(why)
        ),
    ))
}

#[derive(Deserialize)]
struct Decision {
    decision: String,
}

async fn decision(
    State(st): State<AppState>,
    Path(code): Path<String>,
    headers: HeaderMap,
    Form(f): Form<Decision>,
) -> Response {
    let approve = match f.decision.as_str() {
        "approve" => true,
        "deny" => false,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let Some(r) = open(&st, &code)
        .await
        .filter(|r| r.status == "authenticated")
    else {
        return not_found();
    };
    let done = async {
        let mut tx = st.pool.begin().await?;
        let moved = signin::decide(&mut tx, r.id, &cookie_hashes(&headers), approve).await?;
        if let Some(m) = &moved {
            let who = m.upn.as_deref().or(m.display_name.as_deref()).unwrap_or("");
            audit::append(
                &mut tx,
                m.tenant_id,
                &format!("user:{who}"),
                if approve {
                    "signin_request.approved"
                } else {
                    "signin_request.denied"
                },
                &format!("signin_request:{}", m.id),
                json!({"subject": m.idp_subject, "upn": m.upn, "purpose": m.purpose,
                    "device_id": m.device_id, "hostname": m.hostname, "platform": m.platform,
                    "groups": m.groups}),
            )
            .await?;
        }
        tx.commit().await?;
        Ok::<_, sqlx::Error>(moved)
    }
    .await;
    let m = match done {
        Ok(Some(m)) => m,
        Ok(None) => {
            return mdm_http::guard::as_probe(html(
                StatusCode::FORBIDDEN,
                "Not confirmed",
                "<p>This browser did not sign in for this code. Start again on the device.</p>",
            ))
        }
        Err(e) => {
            tracing::warn!(error = %e, "sign-in broker: storing the decision failed");
            return html(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Something went wrong",
                "<p>Try again on the device.</p>",
            );
        }
    };
    let status = if approve { "approved" } else { "denied" };
    if let Some(uri) = m
        .redirect_uri
        .as_deref()
        .filter(|u| mdm_core::signin::is_loopback_redirect(u))
    {
        let sep = if uri.contains('?') { '&' } else { '?' };
        return Redirect::to(&format!("{uri}{sep}status={status}")).into_response();
    }
    let host = esc(m.hostname.as_deref().unwrap_or("the device"));
    if approve {
        html(
            StatusCode::OK,
            "Approved",
            &format!("<p>Done. Go back to {host}; it continues by itself.</p>"),
        )
    } else {
        html(
            StatusCode::OK,
            "Denied",
            &format!("<p>{host} was not signed in. You can close this page.</p>"),
        )
    }
}
