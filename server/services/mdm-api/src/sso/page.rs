// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The sign-in, consent and account pages of MyDM's single sign-on
//! (docs/design/identity-sso-and-sign-in-security.md, "MyDM as an identity provider (SSO for web
//! apps)"). Server-rendered, our own script only (`/sso/passkey.js`), no third-party content.
//!
//! A sign-in is a flow (`sso_flows`) bound to the browser that started it by the flow cookie.
//! Its stages: `password` (the MyDM device-user password, or the upstream identity provider),
//! `change_password` (a one-time password must be replaced), `factor` (a second factor the person
//! already has: TOTP or HOTP from the device sign-in, a recovery code, or a passkey registered on
//! the account page), `consent`, then the session and the code for the app. A flow that started
//! from a live session (`session`) only adds what is missing (a second factor, consent); its
//! `auth_time` stays as it was. On a managed device the `password` page first tries the OS
//! sign-in (contract §41): its script gets a one-time ticket from the certificate address, and the
//! flow goes on as the person signed in to the device.
//!
//! Wrong passwords and wrong codes count towards the same lockout as device sign-ins
//! (`user_signin.lockout_*`). Never log, audit or store a password or code. Security path: review
//! needed.

use super::{config, db, esc, html, provider, Config, FLOW_COOKIE, SESSION_COOKIE};
use crate::AppState;
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form,
};
use chrono::{Duration, Utc};
use mdm_db::{audit, signin_factors, user_signin};
use mdm_http::{ApiError, ApiResult};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

const FLOW_MINUTES: i64 = 15;
/// How recent the sign-in must be to add a passkey on the account page.
const PASSKEY_ADD_MINUTES: i64 = 15;
const GENERIC_FAIL: &str = "Wrong username or password.";

async fn cfg(st: &AppState) -> ApiResult<Config> {
    config(st).await?.ok_or(ApiError::NotFound)
}

fn fail_page(text: &str) -> Response {
    html(
        StatusCode::BAD_REQUEST,
        "Sign-in",
        &format!(
            "<p class=error>{}</p><p><a href=\"/sso/account\">Your account</a></p>",
            esc(text)
        ),
    )
}

fn user_agent(headers: &HeaderMap) -> String {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(300)
        .collect()
}

/// This browser's flow cookie value, made when missing (the second value is the header to set).
fn browser(c: &Config, headers: &HeaderMap) -> (String, Option<HeaderValue>) {
    match super::cookie(headers, &c.cookie_name(FLOW_COOKIE)) {
        Some(b) if b.len() >= 32 => (b, None),
        _ => {
            let b = super::random_token(32);
            let h = c.set_cookie(FLOW_COOKIE, &b, FLOW_MINUTES * 60 * 4);
            (b, Some(h))
        }
    }
}

async fn load_flow(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    id: Uuid,
) -> ApiResult<Option<db::Flow>> {
    let Some(b) = super::cookie(headers, &c.cookie_name(FLOW_COOKIE)) else {
        return Ok(None);
    };
    Ok(db::flow(&st.pool, st.tenant_id, id, &super::hash(&b)).await?)
}

/// A flow without an app: a sign-in to the account page, or a passkey registration.
async fn account_flow(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    prompt: Option<&str>,
) -> ApiResult<(Uuid, Option<HeaderValue>)> {
    let (b, set) = browser(c, headers);
    let id = db::create_flow(
        &st.pool,
        &db::NewFlow {
            tenant_id: st.tenant_id,
            browser_hash: &super::hash(&b),
            app_id: None,
            redirect_uri: "",
            scope: "",
            state: None,
            nonce: None,
            code_challenge: "",
            prompt,
            max_age: None,
            acr_values: None,
            expires_at: Utc::now() + Duration::minutes(FLOW_MINUTES),
        },
    )
    .await?;
    Ok((id, set))
}

fn with_cookie(mut r: Response, h: Option<HeaderValue>) -> Response {
    if let Some(h) = h {
        r.headers_mut().append(header::SET_COOKIE, h);
    }
    r
}

async fn flow_app(st: &AppState, flow: &db::Flow) -> ApiResult<Option<db::App>> {
    Ok(match flow.app_id {
        Some(id) => db::app(&st.pool, st.tenant_id, id).await?,
        None => None,
    })
}

fn wants_fresh(flow: &db::Flow) -> bool {
    flow.max_age.is_some()
        || flow
            .prompt
            .as_deref()
            .is_some_and(|p| p.split_whitespace().any(|x| x == "login"))
}

// --- second factors -------------------------------------------------------------------------

/// The second factors a person can use on this page.
struct Factors {
    holder: Option<Uuid>,
    otp: Vec<signin_factors::Factor>,
    recovery: Vec<signin_factors::RecoveryCode>,
    passkeys: Vec<db::Passkey>,
}

impl Factors {
    fn any(&self) -> bool {
        !self.otp.is_empty() || !self.recovery.is_empty() || !self.passkeys.is_empty()
    }
}

async fn factors(st: &AppState, end_user_id: Uuid) -> ApiResult<Factors> {
    let holder = signin_factors::holder_of_user(&st.pool, st.tenant_id, end_user_id).await?;
    let (otp, recovery) = match &holder {
        Some(h) => (
            signin_factors::factors_of(&st.pool, &[h.id], false)
                .await?
                .into_iter()
                .filter(|f| (f.kind == "totp" || f.kind == "hotp") && f.secret_sealed.is_some())
                .collect(),
            signin_factors::recovery_of(&st.pool, &[h.id]).await?,
        ),
        None => (vec![], vec![]),
    };
    Ok(Factors {
        holder: holder.map(|h| h.id),
        otp,
        recovery,
        passkeys: db::passkeys(&st.pool, end_user_id).await?,
    })
}

/// Whether this sign-in must have a second factor, and whether it may go on without one.
fn factor_rule(c: &Config, app: Option<&db::App>, flow: &db::Flow, has_any: bool) -> (bool, bool) {
    let mandatory = c.second_factor == "required"
        || app.is_some_and(|a| a.require_second_factor)
        || flow
            .acr_values
            .as_deref()
            .is_some_and(|a| a.split_whitespace().any(|v| v == super::ACR_MFA));
    let ask = mandatory || (c.second_factor == "optional" && has_any);
    (ask, mandatory)
}

// --- the pages ------------------------------------------------------------------------------

fn heading(app: Option<&db::App>) -> String {
    match app {
        Some(a) => format!("<p>Sign in to continue to <b>{}</b>.</p>", esc(&a.name)),
        None => "<p>Sign in to your MyDM account.</p>".to_string(),
    }
}

fn err_html(error: Option<&str>) -> String {
    error
        .map(|e| format!("<p class=error role=alert>{}</p>", esc(e)))
        .unwrap_or_default()
}

/// How the page uses the OS sign-in of a managed device (contract §41).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Silent {
    /// Try it at once.
    Try,
    /// Offer a button: the person signed out here before, or the app wants them to choose.
    Ask,
    /// Not on this page (it would come back here, or the person must sign in again).
    No,
}

fn silent(c: &Config, headers: &HeaderMap, flow: &db::Flow) -> Silent {
    let asks = |w: &str| {
        flow.prompt
            .as_deref()
            .is_some_and(|p| p.split_whitespace().any(|x| x == w))
    };
    if c.device_origin.is_none() || asks("login") {
        Silent::No
    } else if asks("select_account")
        || super::cookie(headers, &c.cookie_name(super::SIGNED_OUT_COOKIE)).is_some()
    {
        Silent::Ask
    } else {
        Silent::Try
    }
}

async fn password_page(
    st: &AppState,
    c: &Config,
    flow: &db::Flow,
    app: Option<&db::App>,
    error: Option<&str>,
) -> ApiResult<Response> {
    password_page_with(st, c, flow, app, error, Silent::No).await
}

async fn password_page_with(
    st: &AppState,
    c: &Config,
    flow: &db::Flow,
    app: Option<&db::App>,
    error: Option<&str>,
    silent: Silent,
) -> ApiResult<Response> {
    let mut body = heading(app);
    body.push_str(&err_html(error));
    let origin = c.device_origin.as_deref().filter(|_| silent != Silent::No);
    if let Some(o) = origin {
        // Hidden until the certificate address answers with a ticket; without one the page is the
        // normal sign-in.
        body.push_str(&format!(
            "<form method=post action=\"/sso/signin\" id=devsso data-url=\"{}\" data-auto=\"{}\" hidden>\
             <input type=hidden name=flow value=\"{}\"><input type=hidden name=action value=device>\
             <input type=hidden name=ticket>\
             <button>Continue as the person signed in on this device</button></form>\
             <script src=\"/sso/device.js\" defer></script>",
            esc(o),
            silent == Silent::Try,
            flow.id
        ));
    }
    if c.user_signin != "upstream" {
        body.push_str(&format!(
            "<form method=post action=\"/sso/signin\" class=card>\
             <input type=hidden name=flow value=\"{f}\"><input type=hidden name=action value=password>\
             <label for=u>Username</label><input type=text id=u name=username autocomplete=username autofocus required maxlength=200>\
             <label for=p>Password</label><input type=password id=p name=password autocomplete=current-password required maxlength=1024>\
             <button>Sign in</button></form>",
            f = flow.id
        ));
    }
    if c.user_signin != "local" {
        // OpenID Connect providers only (`oidc::sso_authorize_url` says why).
        let provider = mdm_db::oidc::get(&st.pool, st.tenant_id).await?;
        if let Some(p) = provider.filter(|p| p.kind == "oidc") {
            let host = url::Url::parse(&p.issuer)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| p.issuer.clone());
            body.push_str(&format!(
                "<p><a class=\"button plain\" href=\"/sso/upstream?flow={}\">Sign in with your organisation's account ({})</a></p>",
                flow.id,
                esc(&host)
            ));
        } else if c.user_signin == "upstream" {
            body.push_str(
                "<p class=error>No OpenID Connect identity provider is set up. Ask IT.</p>",
            );
        }
    }
    body.push_str(&cancel_form(flow));
    Ok(super::html_connecting(
        if error.is_some() {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::OK
        },
        "Sign in",
        &body,
        origin,
    ))
}

fn cancel_form(flow: &db::Flow) -> String {
    if flow.app_id.is_none() {
        return String::new();
    }
    format!(
        "<form method=post action=\"/sso/signin\"><input type=hidden name=flow value=\"{}\">\
         <input type=hidden name=action value=cancel><button class=plain>Cancel</button></form>",
        flow.id
    )
}

async fn factor_page(
    st: &AppState,
    flow: &db::Flow,
    app: Option<&db::App>,
    f: &Factors,
    error: Option<&str>,
) -> ApiResult<Response> {
    let mut body = heading(app);
    body.push_str("<p>Confirm it's you with your second factor.</p>");
    body.push_str(&err_html(error));
    if !f.otp.is_empty() || !f.recovery.is_empty() {
        body.push_str(&format!(
            "<form method=post action=\"/sso/signin\" class=card>\
             <input type=hidden name=flow value=\"{}\"><input type=hidden name=action value=factor>\
             <label for=c>{}</label><input type=text id=c name=code inputmode=text autocomplete=one-time-code autofocus required maxlength=20>\
             <button>Continue</button></form>",
            flow.id,
            if f.otp.is_empty() {
                "Recovery code"
            } else {
                "Code from your authenticator app or token (or a recovery code)"
            }
        ));
    }
    if !f.passkeys.is_empty() {
        if let Some(rp) = st.webauthn_rp.as_ref() {
            let challenge = super::random_token(32);
            db::set_flow(
                &st.pool,
                flow.id,
                flow.end_user_id,
                &flow.stage,
                &flow.amr,
                flow.upstream.as_deref(),
                Some(&challenge),
            )
            .await?;
            let allow: Vec<&str> = f
                .passkeys
                .iter()
                .map(|p| p.credential_id.as_str())
                .collect();
            body.push_str(&format!(
                "<form method=post action=\"/sso/signin\" class=card>\
                 <input type=hidden name=flow value=\"{}\"><input type=hidden name=action value=passkey>\
                 <input type=hidden name=client_data><input type=hidden name=auth_data>\
                 <input type=hidden name=signature><input type=hidden name=credential_id>\
                 <button type=button data-passkey=get data-challenge=\"{}\" data-rp=\"{}\" data-allow=\"{}\">Use a passkey</button>\
                 <p id=pkerr class=error role=alert></p></form><script src=\"/sso/passkey.js\"></script>",
                flow.id,
                esc(&challenge),
                esc(&rp.id),
                esc(&serde_json::to_string(&allow).unwrap_or_default())
            ));
        }
    }
    body.push_str(&cancel_form(flow));
    Ok(html(
        if error.is_some() {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::OK
        },
        "Second factor",
        &body,
    ))
}

fn change_password_page(c: &Config, flow: &db::Flow, error: Option<&str>) -> Response {
    let body = format!(
        "<p>Your password was set by IT for one use. Choose your own password.</p>{}\
         <form method=post action=\"/sso/signin\" class=card>\
         <input type=hidden name=flow value=\"{}\"><input type=hidden name=action value=change_password>\
         <label for=n>New password (at least {} characters)</label>\
         <input type=password id=n name=new_password autocomplete=new-password required maxlength=1024>\
         <label for=n2>New password again</label>\
         <input type=password id=n2 name=new_password2 autocomplete=new-password required maxlength=1024>\
         <button>Change password</button></form>",
        err_html(error),
        flow.id,
        c.password_min
    );
    html(StatusCode::OK, "New password", &body)
}

fn scope_text(scope: &str) -> Vec<&'static str> {
    let mut out = vec!["Your MyDM identity (a stable ID)"];
    for s in scope.split_whitespace() {
        out.push(match s {
            "profile" => "Your name and username",
            "email" => "Your email address",
            "groups" => "Your device groups and roles",
            "offline_access" => "Staying signed in after you close the browser",
            _ => continue,
        });
    }
    out
}

fn consent_page(flow: &db::Flow, app: &db::App) -> Response {
    let items: String = scope_text(&flow.scope)
        .iter()
        .map(|t| format!("<li>{}</li>", esc(t)))
        .collect();
    let body = format!(
        "<p><b>{}</b> asks for:</p><ul>{}</ul>{}\
         <form method=post action=\"/sso/signin\"><input type=hidden name=flow value=\"{f}\">\
         <button name=action value=consent>Allow</button>\
         <button name=action value=deny class=plain>Don't allow</button></form>\
         <p class=muted>You can take this back on your account page.</p>",
        esc(&app.name),
        items,
        if app.description.is_empty() {
            String::new()
        } else {
            format!("<p class=muted>{}</p>", esc(&app.description))
        },
        f = flow.id
    );
    html(StatusCode::OK, "Allow access", &body)
}

/// Show the page for a flow's stage, or move it on when it needs nothing from the person.
async fn show(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    flow: db::Flow,
) -> ApiResult<Response> {
    let app = flow_app(st, &flow).await?;
    match flow.stage.as_str() {
        "password" => {
            let s = silent(c, headers, &flow);
            password_page_with(st, c, &flow, app.as_ref(), None, s).await
        }
        "change_password" => Ok(change_password_page(c, &flow, None)),
        "factor" | "factor_session" => {
            let uid = flow.end_user_id.ok_or(ApiError::NotFound)?;
            let f = factors(st, uid).await?;
            factor_page(st, &flow, app.as_ref(), &f, None).await
        }
        "consent" | "consent_session" => match &app {
            Some(a) => Ok(consent_page(&flow, a)),
            None => advance(st, c, headers, flow, false).await,
        },
        _ => advance(st, c, headers, flow, false).await,
    }
}

#[derive(Debug, Deserialize)]
pub struct FlowQuery {
    pub flow: Option<Uuid>,
    pub reauth: Option<String>,
}

pub async fn home() -> Response {
    Redirect::to("/sso/account").into_response()
}

pub async fn signin(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FlowQuery>,
) -> Response {
    let r = async {
        let c = cfg(&st).await?;
        let Some(id) = q.flow else {
            return Ok(Redirect::to("/sso/account").into_response());
        };
        match load_flow(&st, &c, &headers, id).await? {
            Some(flow) => show(&st, &c, &headers, flow).await,
            None => Ok(fail_page(
                "This sign-in expired or was started in another browser. Go back to the app and try again.",
            )),
        }
    }
    .await;
    r.unwrap_or_else(|e| e.into_response())
}

#[derive(Debug, Default, Deserialize)]
pub struct SigninForm {
    pub flow: Option<Uuid>,
    pub action: Option<String>,
    /// From the certificate address (`device.js`).
    pub ticket: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub code: Option<String>,
    pub new_password: Option<String>,
    pub new_password2: Option<String>,
    pub client_data: Option<String>,
    pub auth_data: Option<String>,
    pub signature: Option<String>,
    pub credential_id: Option<String>,
}

pub async fn signin_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<SigninForm>,
) -> Response {
    match signin_post_inner(&st, &headers, f).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "SSO sign-in step failed");
            e.into_response()
        }
    }
}

async fn signin_post_inner(
    st: &AppState,
    headers: &HeaderMap,
    f: SigninForm,
) -> ApiResult<Response> {
    let c = cfg(st).await?;
    let Some(id) = f.flow else {
        return Ok(fail_page("This sign-in is missing its flow."));
    };
    let Some(flow) = load_flow(st, &c, headers, id).await? else {
        return Ok(fail_page(
            "This sign-in expired or was started in another browser. Go back to the app and try again.",
        ));
    };
    let action = f.action.as_deref().unwrap_or("");
    match (action, flow.stage.as_str()) {
        ("cancel", _) => cancel(st, &c, flow).await,
        ("password", "password") => password_step(st, &c, headers, flow, &f).await,
        ("device", "password") => device_step(st, &c, headers, flow, &f).await,
        ("change_password", "change_password") => {
            change_password_step(st, &c, headers, flow, &f).await
        }
        ("factor", "factor" | "factor_session") => factor_step(st, &c, headers, flow, &f).await,
        ("passkey", "factor" | "factor_session") => passkey_step(st, &c, headers, flow, &f).await,
        ("consent", "consent" | "consent_session") => {
            let (Some(app), Some(uid)) = (flow_app(st, &flow).await?, flow.end_user_id) else {
                return Ok(fail_page("This sign-in can't continue."));
            };
            let scopes: Vec<String> = flow.scope.split_whitespace().map(str::to_string).collect();
            let mut tx = st.pool.begin().await?;
            db::grant_consent(&mut tx, st.tenant_id, uid, app.id, &scopes).await?;
            audit::append(
                &mut tx,
                st.tenant_id,
                &format!("end_user:{uid}"),
                "sso.consent_granted",
                &format!("sso_app:{}", app.id),
                json!({"app": app.name, "scopes": scopes}),
            )
            .await?;
            tx.commit().await?;
            advance(st, &c, headers, flow, true).await
        }
        ("deny", "consent" | "consent_session") => cancel(st, &c, flow).await,
        _ => show(st, &c, headers, flow).await,
    }
}

/// The person gave up (or refused consent): back to the app with `access_denied`.
async fn cancel(st: &AppState, c: &Config, flow: db::Flow) -> ApiResult<Response> {
    let mut tx = st.pool.begin().await?;
    db::delete_flow(&mut tx, flow.id).await?;
    tx.commit().await?;
    match flow_app(st, &flow).await? {
        Some(_) => Ok(provider::error_redirect(
            &c.issuer,
            &flow.redirect_uri,
            flow.state.as_deref(),
            "access_denied",
            "the person didn't sign in",
        )),
        None => Ok(Redirect::to("/sso/account").into_response()),
    }
}

async fn password_step(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    flow: db::Flow,
    f: &SigninForm,
) -> ApiResult<Response> {
    let app = flow_app(st, &flow).await?;
    if c.user_signin == "upstream" {
        return password_page(
            st,
            c,
            &flow,
            app.as_ref(),
            Some("Use your organisation's account."),
        )
        .await;
    }
    let username = f.username.as_deref().unwrap_or("").trim();
    let password = f.password.as_deref().unwrap_or("");
    if username.is_empty() || username.len() > 200 || password.is_empty() || password.len() > 1024 {
        return password_page(st, c, &flow, app.as_ref(), Some(GENERIC_FAIL)).await;
    }
    let mut tx = st.pool.begin().await?;
    let cred = user_signin::find_for_signin(&mut tx, st.tenant_id, username).await?;
    let now = Utc::now();
    let (ok, uid, reason, must_change) = match &cred {
        None => {
            mdm_db::passwords::dummy_verify(password);
            (false, None, "unknown_user", false)
        }
        Some(cr) if cr.locked_until.is_some_and(|l| l > now) => {
            mdm_db::passwords::dummy_verify(password);
            (false, Some(cr.id), "locked", false)
        }
        Some(cr) if cr.disabled || cr.password_hash.is_none() => {
            mdm_db::passwords::dummy_verify(password);
            (
                false,
                Some(cr.id),
                if cr.disabled {
                    "disabled"
                } else {
                    "no_password"
                },
                false,
            )
        }
        Some(cr) => {
            let good =
                mdm_db::passwords::verify(password, cr.password_hash.as_deref().unwrap_or(""));
            (
                good,
                Some(cr.id),
                if good { "" } else { "wrong_password" },
                cr.must_change,
            )
        }
    };
    if !ok {
        let mut locked = false;
        if reason == "wrong_password" {
            if let Some(id) = uid {
                locked =
                    user_signin::record_failure(&mut tx, id, c.lockout_failures, c.lockout_minutes)
                        .await?
                        .is_some();
            }
        }
        audit::append(
            &mut tx,
            st.tenant_id,
            &match uid {
                Some(id) => format!("end_user:{id}"),
                None => "anonymous".to_string(),
            },
            "sso.signin_failed",
            &format!(
                "end_user:{}",
                username.chars().take(200).collect::<String>()
            ),
            json!({"reason": reason, "locked": locked, "app_id": flow.app_id}),
        )
        .await?;
        tx.commit().await?;
        let msg = if reason == "locked" || locked {
            "Too many wrong attempts. Wait a while and try again."
        } else {
            GENERIC_FAIL
        };
        return password_page(st, c, &flow, app.as_ref(), Some(msg)).await;
    }
    let uid = uid.expect("checked");
    user_signin::record_success(&mut tx, uid).await?;
    tx.commit().await?;
    let stage = if must_change {
        "change_password"
    } else {
        "authenticated"
    };
    let amr = vec!["pwd".to_string()];
    db::set_flow(&st.pool, flow.id, Some(uid), stage, &amr, None, None).await?;
    let flow = db::flow_by_id(&st.pool, st.tenant_id, flow.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if must_change {
        return Ok(change_password_page(c, &flow, None));
    }
    advance(st, c, headers, flow, false).await
}

/// The browser showed a managed device's certificate: go on as the person signed in to the OS
/// (contract §41). The ticket was made for this flow only and works once.
async fn device_step(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    flow: db::Flow,
    f: &SigninForm,
) -> ApiResult<Response> {
    use mdm_db::device_sso;
    let app = flow_app(st, &flow).await?;
    let ticket = f.ticket.as_deref().unwrap_or("");
    let allowed = silent(c, headers, &flow) != Silent::No && (20..=100).contains(&ticket.len());
    let mut tx = st.pool.begin().await?;
    let mut d = None;
    if allowed {
        let hash = super::hash(ticket);
        if let Some(id) = device_sso::take_ticket(&mut tx, st.tenant_id, &hash, flow.id).await? {
            d = device_sso::usable(&mut tx, st.tenant_id, id, c.idle_minutes).await?;
        }
    }
    let refused = match &d {
        None => Some("The sign-in on this device can't be used right now. Sign in here."),
        Some(d) => flow
            .max_age
            .is_some_and(|m| (Utc::now() - d.auth_time).num_seconds() > m as i64)
            .then_some("This app wants a more recent sign-in than the one on this device."),
    };
    let Some(d) = d.filter(|_| refused.is_none()) else {
        tx.commit().await?;
        return password_page(st, c, &flow, app.as_ref(), refused).await;
    };
    db::set_flow_device(&mut tx, flow.id, &d).await?;
    tx.commit().await?;
    let flow = db::flow_by_id(&st.pool, st.tenant_id, flow.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    advance(st, c, headers, flow, false).await
}

async fn change_password_step(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    flow: db::Flow,
    f: &SigninForm,
) -> ApiResult<Response> {
    let Some(uid) = flow.end_user_id else {
        return Ok(fail_page("This sign-in can't continue."));
    };
    let n = f.new_password.as_deref().unwrap_or("");
    if n != f.new_password2.as_deref().unwrap_or("") {
        return Ok(change_password_page(
            c,
            &flow,
            Some("The two passwords differ."),
        ));
    }
    if n.chars().count() < c.password_min || n.len() > 1024 {
        return Ok(change_password_page(
            c,
            &flow,
            Some("The password is too short."),
        ));
    }
    let hash = mdm_db::passwords::hash(n);
    let mut tx = st.pool.begin().await?;
    user_signin::set_password(&mut tx, st.tenant_id, uid, &hash, false).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &format!("end_user:{uid}"),
        "sso.password_changed",
        &format!("end_user:{uid}"),
        json!({"reason": "one_time_password"}),
    )
    .await?;
    tx.commit().await?;
    db::set_flow(
        &st.pool,
        flow.id,
        Some(uid),
        "authenticated",
        &flow.amr,
        flow.upstream.as_deref(),
        None,
    )
    .await?;
    let flow = db::flow_by_id(&st.pool, st.tenant_id, flow.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    advance(st, c, headers, flow, false).await
}

async fn locked_now(st: &AppState, uid: Uuid) -> ApiResult<bool> {
    let until: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT locked_until FROM end_users WHERE tenant_id = $1 AND id = $2")
            .bind(st.tenant_id)
            .bind(uid)
            .fetch_optional(&st.pool)
            .await?
            .flatten();
    Ok(until.is_some_and(|u| u > Utc::now()))
}

fn add_amr(amr: &[String], m: &str) -> Vec<String> {
    let mut out = amr.to_vec();
    for x in [m, "mfa"] {
        if !out.iter().any(|a| a == x) {
            out.push(x.to_string());
        }
    }
    out
}

async fn factor_failed(
    st: &AppState,
    c: &Config,
    flow: &db::Flow,
    uid: Uuid,
    method: &str,
) -> ApiResult<Response> {
    let mut tx = st.pool.begin().await?;
    let locked = user_signin::record_failure(&mut tx, uid, c.lockout_failures, c.lockout_minutes)
        .await?
        .is_some();
    audit::append(
        &mut tx,
        st.tenant_id,
        &format!("end_user:{uid}"),
        "sso.signin_failed",
        &format!("end_user:{uid}"),
        json!({"reason": "wrong_second_factor", "method": method, "locked": locked, "app_id": flow.app_id}),
    )
    .await?;
    tx.commit().await?;
    let app = flow_app(st, flow).await?;
    let f = factors(st, uid).await?;
    factor_page(
        st,
        flow,
        app.as_ref(),
        &f,
        Some(if locked {
            "Too many wrong attempts. Wait a while and try again."
        } else {
            "That didn't work. Try again."
        }),
    )
    .await
}

async fn factor_step(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    flow: db::Flow,
    f: &SigninForm,
) -> ApiResult<Response> {
    let Some(uid) = flow.end_user_id else {
        return Ok(fail_page("This sign-in can't continue."));
    };
    if locked_now(st, uid).await? {
        return factor_failed(st, c, &flow, uid, "locked").await;
    }
    let code: String = f
        .code
        .as_deref()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if code.is_empty() || code.len() > 20 {
        return factor_failed(st, c, &flow, uid, "otp").await;
    }
    let fs = factors(st, uid).await?;
    let Some(holder) = fs.holder else {
        return factor_failed(st, c, &flow, uid, "otp").await;
    };
    let mut method = None;
    if code.chars().all(|ch| ch.is_ascii_digit()) {
        let kek = super::keys::kek(st)?;
        let now = Utc::now().timestamp();
        for fac in &fs.otp {
            let Some(sealed) = fac.secret_sealed.as_deref() else {
                continue;
            };
            let Ok(raw) = kek.open(&format!("signin_factor:{}", fac.id), sealed) else {
                tracing::warn!(factor = %fac.id, "a sign-in factor's secret didn't open");
                continue;
            };
            let Ok(secret) = String::from_utf8(raw) else {
                continue;
            };
            if fac.kind == "totp" {
                if let Some(step) = mdm_core::signin_factor::check_totp(&secret, &code, now, 0) {
                    let until = Utc::now() + Duration::minutes(10);
                    if db::use_once(
                        &st.pool,
                        st.tenant_id,
                        &format!("totp:{}:{step}", fac.id),
                        until,
                    )
                    .await?
                    {
                        let mut tx = st.pool.begin().await?;
                        db::factor_used(&mut tx, holder, fac.id).await?;
                        tx.commit().await?;
                        method = Some("otp");
                    }
                    break;
                }
            } else if let Some(next) =
                mdm_core::signin_factor::check_hotp(&secret, &code, fac.hotp_counter.max(0) as u64)
            {
                let mut tx = st.pool.begin().await?;
                if db::hotp_used(&mut tx, holder, fac.id, fac.hotp_counter, next as i64).await? {
                    method = Some("otp");
                }
                tx.commit().await?;
                break;
            }
        }
    } else {
        for r in &fs.recovery {
            if mdm_core::signin_factor::check_recovery(&r.hash, &code) {
                let mut tx = st.pool.begin().await?;
                if db::recovery_spent(&mut tx, holder, r.id).await? {
                    audit::append(
                        &mut tx,
                        st.tenant_id,
                        &format!("end_user:{uid}"),
                        "sso.recovery_code_used",
                        &format!("end_user:{uid}"),
                        json!({"left": fs.recovery.len() - 1}),
                    )
                    .await?;
                    method = Some("rec");
                }
                tx.commit().await?;
                break;
            }
        }
    }
    let Some(m) = method else {
        return factor_failed(st, c, &flow, uid, "otp").await;
    };
    factor_passed(st, c, headers, flow, uid, m).await
}

async fn factor_passed(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    flow: db::Flow,
    uid: Uuid,
    m: &str,
) -> ApiResult<Response> {
    let mut tx = st.pool.begin().await?;
    user_signin::record_success(&mut tx, uid).await?;
    tx.commit().await?;
    let amr = add_amr(&flow.amr, m);
    let mut conn = st.pool.acquire().await?;
    db::flow_interactive(&mut conn, flow.id).await?;
    drop(conn);
    db::set_flow(
        &st.pool,
        flow.id,
        Some(uid),
        "authenticated",
        &amr,
        flow.upstream.as_deref(),
        None,
    )
    .await?;
    let flow = db::flow_by_id(&st.pool, st.tenant_id, flow.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    advance(st, c, headers, flow, false).await
}

async fn passkey_step(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    flow: db::Flow,
    f: &SigninForm,
) -> ApiResult<Response> {
    let Some(uid) = flow.end_user_id else {
        return Ok(fail_page("This sign-in can't continue."));
    };
    if locked_now(st, uid).await? {
        return factor_failed(st, c, &flow, uid, "locked").await;
    }
    let (Some(rp), Some(challenge)) = (st.webauthn_rp.as_ref(), flow.challenge.as_deref()) else {
        return factor_failed(st, c, &flow, uid, "passkey").await;
    };
    let dec = |v: &Option<String>| v.as_deref().and_then(|s| crate::webauthn::unb64(s).ok());
    let (Some(cd), Some(ad), Some(sig)) =
        (dec(&f.client_data), dec(&f.auth_data), dec(&f.signature))
    else {
        return factor_failed(st, c, &flow, uid, "passkey").await;
    };
    let cred = f.credential_id.as_deref().unwrap_or("");
    let keys = db::passkeys(&st.pool, uid).await?;
    let Some(pk) = keys.iter().find(|k| k.credential_id == cred) else {
        return factor_failed(st, c, &flow, uid, "passkey").await;
    };
    // The challenge is spent whatever happens.
    db::set_flow(
        &st.pool,
        flow.id,
        flow.end_user_id,
        &flow.stage,
        &flow.amr,
        flow.upstream.as_deref(),
        None,
    )
    .await?;
    match crate::webauthn::verify_assertion(
        &cd,
        &ad,
        &sig,
        &pk.public_key,
        pk.sign_count.max(0) as u32,
        challenge,
        rp,
        false,
    ) {
        Ok(count) => {
            db::passkey_used(&st.pool, pk.id, count as i64).await?;
            factor_passed(st, c, headers, flow, uid, "hwk").await
        }
        Err(e) => {
            tracing::info!(error = %e, "passkey refused on the SSO page");
            factor_failed(st, c, &flow, uid, "passkey").await
        }
    }
}

/// Move a flow on: change of password, second factor, access, consent, then the session and the
/// code for the app. `consented`: the person just agreed on the consent page.
async fn advance(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    flow: db::Flow,
    consented: bool,
) -> ApiResult<Response> {
    let app = flow_app(st, &flow).await?;
    let Some(uid) = flow.end_user_id else {
        db::set_flow(&st.pool, flow.id, None, "password", &[], None, None).await?;
        let flow = db::flow_by_id(&st.pool, st.tenant_id, flow.id)
            .await?
            .ok_or(ApiError::NotFound)?;
        return password_page(st, c, &flow, app.as_ref(), None).await;
    };
    let person = db::person(&st.pool, st.tenant_id, uid).await?;
    if !person.as_ref().is_some_and(|p| !p.disabled) {
        let mut tx = st.pool.begin().await?;
        db::delete_flow(&mut tx, flow.id).await?;
        tx.commit().await?;
        return Ok(fail_page("This account can't sign in. Ask IT."));
    }
    let from_session = flow.stage.ends_with("session");
    // Second factor.
    if !super::has_second_factor(&super::effective_amr(app.as_ref(), &flow.amr)) {
        let fs = factors(st, uid).await?;
        let (ask, mandatory) = factor_rule(c, app.as_ref(), &flow, fs.any());
        if ask {
            if !fs.any() {
                debug_assert!(mandatory);
                let mut tx = st.pool.begin().await?;
                db::delete_flow(&mut tx, flow.id).await?;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    &format!("end_user:{uid}"),
                    "sso.signin_failed",
                    &format!("end_user:{uid}"),
                    json!({"reason": "no_second_factor", "app_id": flow.app_id}),
                )
                .await?;
                tx.commit().await?;
                return Ok(fail_page(
                    "This sign-in needs a second factor and you have none yet. Set one up under Sign-in security on your MyDM device, or ask IT.",
                ));
            }
            let stage = if from_session {
                "factor_session"
            } else {
                "factor"
            };
            db::set_flow(
                &st.pool,
                flow.id,
                Some(uid),
                stage,
                &flow.amr,
                flow.upstream.as_deref(),
                None,
            )
            .await?;
            let flow = db::flow_by_id(&st.pool, st.tenant_id, flow.id)
                .await?
                .ok_or(ApiError::NotFound)?;
            return factor_page(st, &flow, app.as_ref(), &fs, None).await;
        }
    }
    if let Some(app) = &app {
        if !super::may_use(st, app, uid).await? {
            let mut tx = st.pool.begin().await?;
            db::delete_flow(&mut tx, flow.id).await?;
            audit::append(
                &mut tx,
                st.tenant_id,
                &format!("end_user:{uid}"),
                "sso.access_denied",
                &format!("sso_app:{}", app.id),
                json!({"app": app.name}),
            )
            .await?;
            tx.commit().await?;
            return Ok(provider::error_redirect(
                &c.issuer,
                &flow.redirect_uri,
                flow.state.as_deref(),
                "access_denied",
                "you may not use this app; ask your administrator",
            ));
        }
        let scopes: Vec<String> = flow.scope.split_whitespace().map(str::to_string).collect();
        let forced = flow
            .prompt
            .as_deref()
            .is_some_and(|p| p.split_whitespace().any(|x| x == "consent"));
        let ok = provider::consent_covers(st, app, uid, &scopes).await?;
        if !consented && app.consent == "ask" && (!ok || forced) {
            let stage = if from_session {
                "consent_session"
            } else {
                "consent"
            };
            db::set_flow(
                &st.pool,
                flow.id,
                Some(uid),
                stage,
                &flow.amr,
                flow.upstream.as_deref(),
                None,
            )
            .await?;
            return Ok(consent_page(&flow, app));
        }
    }
    finish(st, c, headers, flow, uid, app).await
}

/// The person is through: keep (or step up) the browser's session or start one, then go back.
async fn finish(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    flow: db::Flow,
    uid: Uuid,
    app: Option<db::App>,
) -> ApiResult<Response> {
    let fresh = !flow.stage.ends_with("session");
    // From a managed device and nothing proved in the browser since: the OS sign-in's time.
    let auth_time = flow.device_auth_time.unwrap_or_else(Utc::now);
    let interactive = flow.device_auth_time.is_none();
    let existing = super::current_session(st, c, headers).await?;
    let mut other: Option<Uuid> = None;
    let mut new_cookie = None;
    let mut tx = st.pool.begin().await?;
    let session = match existing {
        // A sign-in from a device session gets its own browser session, which ends with it.
        Some((s, _))
            if s.end_user_id == uid
                && (flow.device_session_id.is_none()
                    || flow.device_session_id == s.device_session_id) =>
        {
            let mut amr = s.amr.clone();
            for m in &flow.amr {
                if !amr.contains(m) {
                    amr.push(m.clone());
                }
            }
            let mut s = s;
            if fresh || amr != s.amr {
                db::step_up_session(&mut tx, s.id, &amr, auth_time, interactive).await?;
                s.auth_time = auth_time;
            }
            s.amr = amr;
            s
        }
        existing => {
            if let Some((s, _)) = existing {
                other = Some(s.id);
            }
            let token = super::random_token(32);
            let s = db::create_session(
                &mut tx,
                st.tenant_id,
                uid,
                &super::hash(&token),
                &flow.amr,
                auth_time,
                flow.upstream.as_deref(),
                &user_agent(headers),
                Utc::now() + Duration::hours(c.max_hours),
                flow.device_session_id,
                interactive,
            )
            .await?;
            new_cookie = Some(token);
            s
        }
    };
    db::delete_flow(&mut tx, flow.id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &format!("end_user:{uid}"),
        "sso.signin",
        &match &app {
            Some(a) => format!("sso_app:{}", a.id),
            None => "sso:account".to_string(),
        },
        json!({"app": app.as_ref().map(|a| &a.name), "amr": session.amr, "session_id": session.id,
            "new_session": new_cookie.is_some(), "upstream": flow.upstream.is_some(),
            "device_session_id": session.device_session_id}),
    )
    .await?;
    tx.commit().await?;
    if let Some(old) = other {
        provider::end_and_notify(st, Some(old), None, "replaced", &format!("end_user:{uid}"))
            .await?;
    }
    let mut r = match &app {
        Some(app) => {
            provider::issue_code(
                st,
                c,
                app,
                &session,
                &flow.redirect_uri,
                &flow.scope,
                flow.nonce.as_deref(),
                flow.state.as_deref(),
                &flow.code_challenge,
            )
            .await?
        }
        None => Redirect::to("/sso/account").into_response(),
    };
    if let Some(t) = new_cookie {
        r.headers_mut().append(
            header::SET_COOKIE,
            c.set_cookie(SESSION_COOKIE, &t, c.max_hours * 3600),
        );
    }
    if super::cookie(headers, &c.cookie_name(super::SIGNED_OUT_COOKIE)).is_some() {
        r.headers_mut()
            .append(header::SET_COOKIE, c.clear_cookie(super::SIGNED_OUT_COOKIE));
    }
    Ok(r)
}

// --- upstream identity provider -------------------------------------------------------------

pub async fn upstream(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FlowQuery>,
) -> Response {
    let r = async {
        let c = cfg(&st).await?;
        if c.user_signin == "local" {
            return Ok(fail_page("Sign-in with the organisation's account is off."));
        }
        let Some(flow) = (match q.flow {
            Some(id) => load_flow(&st, &c, &headers, id).await?,
            None => None,
        }) else {
            return Ok(fail_page(
                "This sign-in expired. Go back to the app and try again.",
            ));
        };
        if flow.stage != "password" {
            return show(&st, &c, &headers, flow).await;
        }
        let url =
            crate::oidc::sso_authorize_url(&st, st.tenant_id, flow.id, wants_fresh(&flow)).await?;
        Ok(Redirect::to(url.as_str()).into_response())
    }
    .await;
    r.unwrap_or_else(|e| e.into_response())
}

/// The upstream identity provider's answer for a flow (called from `oidc::callback`).
pub async fn upstream_done(
    st: &AppState,
    headers: &HeaderMap,
    flow_id: Uuid,
    who: Result<crate::oidc::Person, &'static str>,
) -> Response {
    let r = async {
        let c = cfg(st).await?;
        let Some(flow) = load_flow(st, &c, headers, flow_id).await? else {
            return Ok(fail_page(
                "This sign-in expired or was started in another browser. Go back to the app and try again.",
            ));
        };
        let app = flow_app(st, &flow).await?;
        let p = match who {
            Ok(p) => p,
            Err(msg) => return password_page(st, &c, &flow, app.as_ref(), Some(msg)).await,
        };
        let mut uid = db::person_by_idp_subject(&st.pool, st.tenant_id, &p.subject).await?;
        let mut tx = st.pool.begin().await?;
        if uid.is_none() && c.upstream_new_people {
            let groups = p.groups_and_roles();
            let (id, created) = mdm_db::end_users::upsert_from_idp(
                &mut tx,
                st.tenant_id,
                &mdm_db::end_users::IdpPerson {
                    subject: &p.subject,
                    display_name: &p.display,
                    upn: p.upn.as_deref(),
                    email: p.email.as_deref(),
                    groups: &groups,
                },
                "system:sso",
            )
            .await?;
            if created {
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    "system:sso",
                    "end_user.created",
                    &format!("end_user:{id}"),
                    json!({"source": "sso_upstream"}),
                )
                .await?;
            }
            uid = Some(id);
        }
        let Some(uid) = uid else {
            audit::append(
                &mut tx,
                st.tenant_id,
                "anonymous",
                "sso.signin_failed",
                "sso:upstream",
                json!({"reason": "unknown_person", "app_id": flow.app_id}),
            )
            .await?;
            tx.commit().await?;
            return password_page(
                st,
                &c,
                &flow,
                app.as_ref(),
                Some("Your account isn't known to MyDM yet. Ask IT."),
            )
            .await;
        };
        tx.commit().await?;
        let amr = vec!["fed".to_string()];
        db::set_flow(&st.pool, flow.id, Some(uid), "authenticated", &amr, Some(&p.subject), None)
            .await?;
        let flow = db::flow_by_id(&st.pool, st.tenant_id, flow.id)
            .await?
            .ok_or(ApiError::NotFound)?;
        advance(st, &c, headers, flow, false).await
    }
    .await;
    r.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "SSO upstream sign-in failed");
        e.into_response()
    })
}

/// Whether the person proved who they are recently enough to add a passkey. A managed device's
/// sign-in alone isn't enough: whoever sits at the open desktop has that.
fn proved_lately(s: &db::Session) -> bool {
    let at = match s.device_session_id {
        Some(_) => s.interactive_at,
        None => Some(s.auth_time),
    };
    at.is_some_and(|t| (Utc::now() - t).num_minutes() <= PASSKEY_ADD_MINUTES)
}

// --- account page ---------------------------------------------------------------------------

pub async fn account(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FlowQuery>,
) -> Response {
    account_inner(&st, &headers, q.reauth.is_some(), None)
        .await
        .unwrap_or_else(|e| e.into_response())
}

async fn account_inner(
    st: &AppState,
    headers: &HeaderMap,
    reauth: bool,
    note: Option<&str>,
) -> ApiResult<Response> {
    let c = cfg(st).await?;
    let Some((s, cookie)) = super::current_session(st, &c, headers).await? else {
        let (flow, set) = account_flow(st, &c, headers, None).await?;
        return Ok(with_cookie(
            Redirect::to(&format!("/sso/signin?flow={flow}")).into_response(),
            set,
        ));
    };
    if reauth {
        let (flow, set) = account_flow(st, &c, headers, Some("login")).await?;
        return Ok(with_cookie(
            Redirect::to(&format!("/sso/signin?flow={flow}")).into_response(),
            set,
        ));
    }
    let person = db::person(&st.pool, st.tenant_id, s.end_user_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let ft = super::form_token(&cookie);
    let form = |action: &str, extra: &str, label: &str, class: &str| {
        format!(
            "<form method=post action=\"/sso/account\" style=display:inline>\
             <input type=hidden name=form value=\"{ft}\"><input type=hidden name=action value=\"{action}\">{extra}\
             <button class=\"{class}\">{}</button></form>",
            esc(label)
        )
    };
    let mut body = format!(
        "<p>Signed in as <b>{}</b> ({}).</p>{}",
        esc(if person.display_name.is_empty() {
            &person.username
        } else {
            &person.display_name
        }),
        esc(&person.username),
        note.map(|n| format!("<p role=status>{}</p>", esc(n)))
            .unwrap_or_default()
    );
    // Apps the person may use.
    let apps = db::apps(&st.pool, st.tenant_id).await?;
    let mut rows = String::new();
    for a in &apps {
        if a.launch_url.is_some() && super::may_use(st, a, person.id).await? {
            rows.push_str(&format!(
                "<tr><td><a href=\"{}\" rel=noopener>{}</a></td></tr>",
                esc(a.launch_url.as_deref().unwrap_or("")),
                esc(&a.name)
            ));
        }
    }
    if !rows.is_empty() {
        body.push_str(&format!("<h2>Your apps</h2><table>{rows}</table>"));
    }
    // Sessions.
    body.push_str("<h2>Where you are signed in</h2><table>");
    for x in db::sessions(&st.pool, st.tenant_id, Some(person.id)).await? {
        body.push_str(&format!(
            "<tr><td>{}{}<br><span class=muted>since {} UTC, last used {} UTC</span></td><td>{}</td></tr>",
            esc(if x.user_agent.is_empty() { "Unknown browser" } else { &x.user_agent }),
            if x.id == s.id { " <b>(this browser)</b>" } else { "" },
            x.created_at.format("%Y-%m-%d %H:%M"),
            x.last_seen_at.format("%Y-%m-%d %H:%M"),
            if x.id == s.id {
                String::new()
            } else {
                form("end_session", &format!("<input type=hidden name=id value=\"{}\">", x.id), "Sign out", "plain")
            }
        ));
    }
    body.push_str("</table>");
    let devices = mdm_db::device_sso::list(&st.pool, st.tenant_id, Some(person.id)).await?;
    if !devices.is_empty() {
        body.push_str(
            "<h2>Your devices</h2><p class=muted>Signing in to these devices signs you in to your apps. \
             Signing out here keeps you signed in to the device itself.</p><table>",
        );
        for d in devices {
            body.push_str(&format!(
                "<tr><td>{}{}<br><span class=muted>since {} UTC, last seen {} UTC</span></td><td>{}</td></tr>",
                esc(d.hostname.as_deref().unwrap_or("Unnamed device")),
                if s.device_session_id == Some(d.id) { " <b>(this device)</b>" } else { "" },
                d.created_at.format("%Y-%m-%d %H:%M"),
                d.last_seen_at.format("%Y-%m-%d %H:%M"),
                form("end_session", &format!("<input type=hidden name=id value=\"{}\">", d.id), "Sign out of work apps", "plain")
            ));
        }
        body.push_str("</table>");
    }
    body.push_str(&form("signout", "", "Sign out here", "plain"));
    body.push_str(&form("signout_all", "", "Sign out everywhere", "danger"));
    // Consents.
    let consents = db::consents_of(&st.pool, person.id).await?;
    if !consents.is_empty() {
        body.push_str("<h2>Apps you allowed</h2><table>");
        for k in consents {
            let name = apps
                .iter()
                .find(|a| a.id == k.app_id)
                .map(|a| a.name.clone())
                .unwrap_or_else(|| "Removed app".into());
            body.push_str(&format!(
                "<tr><td>{}<br><span class=muted>{}</span></td><td>{}</td></tr>",
                esc(&name),
                esc(&scope_text(&k.scopes.join(" ")).join(", ")),
                form(
                    "revoke_consent",
                    &format!("<input type=hidden name=id value=\"{}\">", k.app_id),
                    "Take back",
                    "plain"
                )
            ));
        }
        body.push_str("</table>");
    }
    // Passkeys.
    body.push_str("<h2>Passkeys</h2><p class=muted>A passkey on this computer, your phone or a security key can be your second factor here.</p><table>");
    let pks = db::passkeys(&st.pool, person.id).await?;
    for k in &pks {
        body.push_str(&format!(
            "<tr><td>{}<br><span class=muted>added {} UTC</span></td><td>{}</td></tr>",
            esc(&k.label),
            k.created_at.format("%Y-%m-%d"),
            form(
                "remove_passkey",
                &format!("<input type=hidden name=id value=\"{}\">", k.id),
                "Remove",
                "plain"
            )
        ));
    }
    body.push_str("</table>");
    let mut set = None;
    if let Some(rp) = st.webauthn_rp.as_ref() {
        if proved_lately(&s) {
            let (flow, h) = account_flow(st, &c, headers, None).await?;
            set = h;
            let challenge = super::random_token(32);
            db::set_flow(
                &st.pool,
                flow,
                Some(person.id),
                "passkey_register",
                &s.amr,
                None,
                Some(&challenge),
            )
            .await?;
            let exclude: Vec<&str> = pks.iter().map(|p| p.credential_id.as_str()).collect();
            body.push_str(&format!(
                "<form method=post action=\"/sso/account\" class=card>\
                 <input type=hidden name=form value=\"{ft}\"><input type=hidden name=action value=add_passkey>\
                 <input type=hidden name=flow value=\"{flow}\">\
                 <input type=hidden name=client_data><input type=hidden name=attestation><input type=hidden name=credential_id>\
                 <label for=l>Name for the new passkey</label><input type=text id=l name=label maxlength=80 value=\"Passkey\">\
                 <button type=button data-passkey=create data-challenge=\"{}\" data-rp=\"{}\" data-user=\"{}\" data-name=\"{}\" data-display=\"{}\" data-exclude=\"{}\">Add a passkey</button>\
                 <p id=pkerr class=error role=alert></p></form><script src=\"/sso/passkey.js\"></script>",
                esc(&challenge),
                esc(&rp.id),
                crate::webauthn::b64(person.sso_subject.as_bytes()),
                esc(&person.username),
                esc(if person.display_name.is_empty() { &person.username } else { &person.display_name }),
                esc(&serde_json::to_string(&exclude).unwrap_or_default()),
            ));
        } else {
            body.push_str("<p><a class=\"button plain\" href=\"/sso/account?reauth=1\">Sign in again to add a passkey</a></p>");
        }
    }
    Ok(with_cookie(
        html(StatusCode::OK, "Your account", &body),
        set,
    ))
}

#[derive(Debug, Default, Deserialize)]
pub struct AccountForm {
    pub form: Option<String>,
    pub action: Option<String>,
    pub id: Option<Uuid>,
    pub flow: Option<Uuid>,
    pub label: Option<String>,
    pub client_data: Option<String>,
    pub attestation: Option<String>,
    pub credential_id: Option<String>,
}

pub async fn account_post(
    State(st): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<AccountForm>,
) -> Response {
    account_post_inner(&st, &headers, f)
        .await
        .unwrap_or_else(|e| e.into_response())
}

async fn account_post_inner(
    st: &AppState,
    headers: &HeaderMap,
    f: AccountForm,
) -> ApiResult<Response> {
    let c = cfg(st).await?;
    let Some((s, cookie)) = super::current_session(st, &c, headers).await? else {
        return Ok(Redirect::to("/sso/account").into_response());
    };
    // Forms come only from the account page of this session.
    if f.form.as_deref() != Some(super::form_token(&cookie).as_str()) {
        return Ok(fail_page(
            "This form expired. Open your account page again.",
        ));
    }
    let uid = s.end_user_id;
    let actor = format!("end_user:{uid}");
    let note = match f.action.as_deref().unwrap_or("") {
        "signout" => {
            provider::end_and_notify(st, Some(s.id), None, "signed_out", &actor).await?;
            let mut r = html(
                StatusCode::OK,
                "Signed out",
                "<p>You are signed out in this browser.</p>",
            );
            r.headers_mut()
                .append(header::SET_COOKIE, c.clear_cookie(SESSION_COOKIE));
            provider::signed_out(&c, &mut r);
            return Ok(r);
        }
        "signout_all" => {
            provider::end_and_notify(st, None, Some(uid), "signed_out_everywhere", &actor).await?;
            let mut r = html(
                StatusCode::OK,
                "Signed out",
                "<p>You are signed out everywhere, and apps lost the access you gave them.</p>",
            );
            r.headers_mut()
                .append(header::SET_COOKIE, c.clear_cookie(SESSION_COOKIE));
            provider::signed_out(&c, &mut r);
            return Ok(r);
        }
        "end_session" => {
            let Some(id) = f.id else {
                return Err(super::bad("no session"));
            };
            let mine = db::sessions(&st.pool, st.tenant_id, Some(uid))
                .await?
                .iter()
                .any(|x| x.id == id)
                || mdm_db::device_sso::list(&st.pool, st.tenant_id, Some(uid))
                    .await?
                    .iter()
                    .any(|x| x.id == id);
            if mine {
                super::device::end_any(st, id, "signed_out", &actor).await?;
            }
            "That session is signed out."
        }
        "revoke_consent" => {
            let Some(app) = f.id else {
                return Err(super::bad("no app"));
            };
            let mut tx = st.pool.begin().await?;
            if db::revoke_consent(&mut tx, uid, app).await? {
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    &actor,
                    "sso.consent_revoked",
                    &format!("sso_app:{app}"),
                    json!({}),
                )
                .await?;
            }
            tx.commit().await?;
            "The app's access is taken back."
        }
        "remove_passkey" => {
            let Some(id) = f.id else {
                return Err(super::bad("no passkey"));
            };
            if db::remove_passkey(&st.pool, uid, id).await? {
                let mut tx = st.pool.begin().await?;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    &actor,
                    "sso.passkey_removed",
                    &format!("end_user:{uid}"),
                    json!({"passkey_id": id}),
                )
                .await?;
                tx.commit().await?;
            }
            "The passkey is removed."
        }
        "add_passkey" => add_passkey(st, &c, headers, &s, &f).await?,
        _ => "",
    };
    account_inner(st, headers, false, (!note.is_empty()).then_some(note)).await
}

async fn add_passkey(
    st: &AppState,
    c: &Config,
    headers: &HeaderMap,
    s: &db::Session,
    f: &AccountForm,
) -> ApiResult<&'static str> {
    let uid = s.end_user_id;
    if !proved_lately(s) {
        return Ok("Sign in again to add a passkey.");
    }
    let Some(rp) = st.webauthn_rp.as_ref() else {
        return Ok("Passkeys need the console's address (MDM_CONSOLE_URL).");
    };
    let flow = match f.flow {
        Some(id) => load_flow(st, c, headers, id).await?,
        None => None,
    };
    let Some(flow) =
        flow.filter(|fl| fl.stage == "passkey_register" && fl.end_user_id == Some(uid))
    else {
        return Ok("This form expired. Try again.");
    };
    let Some(challenge) = flow.challenge.clone() else {
        return Ok("This form expired. Try again.");
    };
    let mut tx = st.pool.begin().await?;
    db::delete_flow(&mut tx, flow.id).await?;
    tx.commit().await?;
    let dec = |v: &Option<String>| v.as_deref().and_then(|x| crate::webauthn::unb64(x).ok());
    let (Some(cd), Some(att)) = (dec(&f.client_data), dec(&f.attestation)) else {
        return Ok("The passkey wasn't added.");
    };
    let reg = match crate::webauthn::verify_registration(&cd, &att, &challenge, rp, false) {
        Ok(r) => r,
        Err(e) => {
            tracing::info!(error = %e, "passkey registration refused on the SSO page");
            return Ok("The passkey wasn't added.");
        }
    };
    let cred = crate::webauthn::b64(&reg.credential_id);
    if db::passkeys(&st.pool, uid)
        .await?
        .iter()
        .any(|p| p.credential_id == cred)
    {
        return Ok("That passkey is already added.");
    }
    let label: String = f
        .label
        .as_deref()
        .unwrap_or("Passkey")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    let label = if label.is_empty() {
        "Passkey".to_string()
    } else {
        label
    };
    let id = db::add_passkey(
        &st.pool,
        st.tenant_id,
        uid,
        &cred,
        &reg.public_key,
        reg.sign_count as i64,
        &label,
    )
    .await?;
    let mut tx = st.pool.begin().await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &format!("end_user:{uid}"),
        "sso.passkey_added",
        &format!("end_user:{uid}"),
        json!({"passkey_id": id, "aaguid": reg.aaguid, "label": label}),
    )
    .await?;
    tx.commit().await?;
    Ok("The passkey is added.")
}

// --- script ---------------------------------------------------------------------------------

const PASSKEY_JS: &str = r#"// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
(function () {
  function b64u(buf) {
    var s = '', b = new Uint8Array(buf);
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function unb64u(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var r = atob(s), b = new Uint8Array(r.length);
    for (var i = 0; i < r.length; i++) b[i] = r.charCodeAt(i);
    return b;
  }
  function creds(list) {
    return JSON.parse(list || '[]').map(function (id) { return { type: 'public-key', id: unb64u(id) }; });
  }
  document.querySelectorAll('[data-passkey]').forEach(function (btn) {
    btn.addEventListener('click', function (ev) {
      ev.preventDefault();
      var f = btn.form, d = btn.dataset, err = document.getElementById('pkerr');
      var p;
      if (d.passkey === 'get') {
        p = navigator.credentials.get({ publicKey: {
          challenge: unb64u(d.challenge), rpId: d.rp, allowCredentials: creds(d.allow),
          userVerification: 'preferred', timeout: 120000 } }).then(function (c) {
          f.client_data.value = b64u(c.response.clientDataJSON);
          f.auth_data.value = b64u(c.response.authenticatorData);
          f.signature.value = b64u(c.response.signature);
          f.credential_id.value = b64u(c.rawId);
        });
      } else {
        p = navigator.credentials.create({ publicKey: {
          challenge: unb64u(d.challenge), rp: { id: d.rp, name: 'MyDM' },
          user: { id: unb64u(d.user), name: d.name, displayName: d.display },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
          excludeCredentials: creds(d.exclude), attestation: 'none', timeout: 120000 } }).then(function (c) {
          f.client_data.value = b64u(c.response.clientDataJSON);
          f.attestation.value = b64u(c.response.attestationObject);
          f.credential_id.value = b64u(c.rawId);
        });
      }
      p.then(function () { f.submit(); }, function (e) {
        if (err) err.textContent = 'The passkey was not used (' + e.name + ').';
      });
    });
  });
})();
"#;

/// Asks the certificate address for a ticket. A simple request (no preflight, which browsers send
/// without certificates); whatever goes wrong, the normal sign-in page is there. A browser
/// remembers its certificate, or that it had none, until a handshake is refused: so a failed try
/// is repeated once. `again`: it used a revoked one, which the next handshake refuses.
const DEVICE_JS: &str = r#"// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
(function () {
  var f = document.getElementById('devsso');
  if (!f || !window.fetch) return;
  var stop = new AbortController();
  var timer = setTimeout(function () { stop.abort(); }, 8000);
  function ask() {
    return fetch(f.dataset.url + '/v1/ticket', {
      method: 'POST', mode: 'cors', credentials: 'include', cache: 'no-store',
      headers: { 'Content-Type': 'text/plain' }, body: f.flow.value, signal: stop.signal
    }).then(function (r) { return r.ok ? r.json() : {}; });
  }
  function get() { return ask().catch(ask); }
  get().then(function (a) { return a.again ? get() : a; }).then(function (a) {
    clearTimeout(timer);
    if (!a.ticket) return;
    f.ticket.value = a.ticket;
    var typed = Array.prototype.some.call(
      document.querySelectorAll('#u, #p'), function (i) { return i.value !== ''; });
    if (f.dataset.auto === 'true' && !typed) f.submit();
    else f.hidden = false;
  }).catch(function () { clearTimeout(timer); });
})();
"#;

pub async fn passkey_js() -> Response {
    script(PASSKEY_JS)
}

pub async fn device_js() -> Response {
    script(DEVICE_JS)
}

fn script(js: &'static str) -> Response {
    let mut r = js.into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    h.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    r
}
