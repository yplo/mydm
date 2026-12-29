// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Silent sign-on on managed devices, the server's browser side (contract §41;
//! docs/design/identity-sso-and-sign-in-security.md, "Silent SSO on managed devices
//! (device-bound)").
//!
//! The certificate address (`MDM_SSO_DEVICE_URL`, its own listener) does one thing: asked by the
//! sign-in page's script in a browser that shows a device-user certificate, it answers with a
//! one-time ticket for that sign-in. The certificate must be one MyDM issued and hasn't revoked,
//! and the same person must be signed in to that device right now; both are looked up on every
//! request. It sets no cookie and answers only to the console's own origin.
//!
//! Also here: ending device sessions with everything that came from them, the sweep that ends
//! sessions whose device, person or assignment changed, and the address stamped into
//! `desktop.device_sso@1`. Security path: review needed.

use crate::AppState;
use anyhow::Context;
use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue},
    middleware,
    response::{IntoResponse, Response},
    routing::post,
    Extension, Json, Router,
};
use mdm_core::{device_sso as wire, policy::Setting};
use mdm_db::{audit, device_sso as db, served_certs};
use mdm_http::{served, tls, ApiResult};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// How often the listener's own certificate and the accepted authorities are looked at again.
const RELOAD: Duration = tls::RECHECK;

// --- the certificate address ------------------------------------------------------------------

/// The certificate address's only route, behind the same bans and limits as the console.
pub fn router(st: AppState, refused: tls::Refused) -> Router {
    let inner = Router::new()
        .route(
            "/v1/ticket",
            post(ticket).layer(middleware::from_fn(mdm_http::guard::limit_public)),
        )
        .fallback(mdm_http::guard::unrecognised_fallback)
        .layer(Extension(refused))
        .with_state(st.clone());
    Router::new()
        .fallback_service(inner)
        .layer(middleware::from_fn(mdm_http::guard::hide_405))
        .layer(middleware::from_fn_with_state(st, crate::shield))
}

/// `POST /v1/ticket`: the body is the sign-in's ID. An empty answer when the certificate isn't
/// usable: the page then stays the normal sign-in. `again` when it is revoked: the next handshake
/// refuses it, and the browser then takes the one that replaced it, if any.
async fn ticket(
    State(st): State<AppState>,
    headers: HeaderMap,
    cert: Option<Extension<tls::PeerCertSha256>>,
    Extension(refused): Extension<tls::Refused>,
    body: String,
) -> Response {
    let console = st.webauthn_rp.as_ref().map(|rp| rp.origin.clone());
    let from = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let Some(origin) = console.filter(|o| from == Some(o.as_str())) else {
        return mdm_http::guard::unrecognised();
    };
    let cert = cert.map(|Extension(c)| c.0);
    let mut r = match make_ticket(&st, cert.as_deref(), &body).await {
        Ok(Some(t)) => Json(json!({ "ticket": t })).into_response(),
        Ok(None) => match revoked(&st, cert.as_deref()).await {
            Ok(Some(c)) => {
                refused.add(c);
                Json(json!({ "again": true })).into_response()
            }
            Ok(None) => Json(json!({})).into_response(),
            Err(e) => e.into_response(),
        },
        Err(e) => e.into_response(),
    };
    let h = r.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&origin) {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
    h.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    h.insert(header::VARY, HeaderValue::from_static("Origin"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // The certificate belongs to the connection: the next sign-in makes a new one.
    h.insert(header::CONNECTION, HeaderValue::from_static("close"));
    r
}

/// The certificate when MyDM issued and revoked it.
async fn revoked<'a>(st: &AppState, cert: Option<&'a str>) -> ApiResult<Option<&'a str>> {
    let Some(c) = cert else { return Ok(None) };
    Ok(db::is_revoked(&st.pool, st.tenant_id, c)
        .await?
        .then_some(c))
}

async fn make_ticket(st: &AppState, cert: Option<&str>, body: &str) -> ApiResult<Option<String>> {
    let Some(c) = super::config(st)
        .await?
        .filter(|c| c.device_origin.is_some())
    else {
        return Ok(None);
    };
    let (Some(cert), Ok(flow)) = (cert, body.trim().parse::<Uuid>()) else {
        return Ok(None);
    };
    let Some(flow) = super::db::flow_by_id(&st.pool, st.tenant_id, flow)
        .await?
        .filter(|f| f.stage == "password")
    else {
        return Ok(None);
    };
    let mut tx = st.pool.begin().await?;
    let Some(s) = db::by_certificate(&mut tx, st.tenant_id, cert, c.idle_minutes).await? else {
        tx.commit().await?;
        tracing::debug!("a certificate without a usable device session");
        return Ok(None);
    };
    let t = super::random_token(32);
    db::add_ticket(&mut tx, st.tenant_id, &super::hash(&t), flow.id, s.id).await?;
    tx.commit().await?;
    Ok(Some(t))
}

/// Serve the certificate address. Without a server TLS CA yet, it waits for one. Returns the
/// address it listens on.
pub async fn listen(
    st: AppState,
    addr: &str,
    files: Option<(String, String)>,
) -> anyhow::Result<std::net::SocketAddr> {
    let origin = st
        .sso_device_origin
        .clone()
        .context("MDM_SSO_DEVICE_LISTEN needs MDM_SSO_DEVICE_URL")?;
    let host = url::Url::parse(&origin)?
        .host_str()
        .context("MDM_SSO_DEVICE_URL needs a host name")?
        .to_string();
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding {addr}"))?;
    let local = listener.local_addr()?;
    tracing::info!(listen = %local, %origin, "certificate address of silent sign-on listening");
    // Not behind the supervisor: no internal key here.
    let shield = mdm_http::guard::Shield::from_env(st.pool.clone(), st.tenant_id);
    let refused = tls::Refused::default();
    let app = router(st.clone().with_shield(shield), refused.clone());
    tokio::spawn(async move {
        let mut own: Option<Chain> = None;
        let mut tx: Option<tokio::sync::watch::Sender<Arc<rustls::ServerConfig>>> = None;
        let mut listener = Some(listener);
        let mut said = false;
        // For certificate health: the chain in use, also while replacing it fails.
        let mut serving: Option<Vec<Vec<u8>>> = None;
        let mut reporter = served::Reporter::new(
            st.pool.clone(),
            st.tenant_id,
            served_certs::DEVICE_SSO,
            &local.to_string(),
        );
        loop {
            let mut error = None;
            let wait = match config(&st, &host, files.as_ref(), &mut own, &refused).await {
                Ok((chain, cfg)) => {
                    serving = Some(chain);
                    let cfg = Arc::new(cfg);
                    match &tx {
                        Some(tx) => {
                            let _ = tx.send(cfg);
                        }
                        None => {
                            let (t, rx) = tokio::sync::watch::channel(cfg);
                            tx = Some(t);
                            let (l, app) = (listener.take().expect("served once"), app.clone());
                            tokio::spawn(async move {
                                if let Err(e) = tls::serve_changing(l, rx, app).await {
                                    tracing::error!(error = %e, "certificate address stopped");
                                }
                            });
                        }
                    }
                    RELOAD
                }
                Err(e) => {
                    if !said {
                        tracing::warn!(error = %e, "certificate address of silent sign-on waits");
                        said = true;
                    }
                    error = Some(format!("{e:#}"));
                    Duration::from_secs(30)
                }
            };
            let fact = match (&serving, files.is_some()) {
                (Some(c), true) => served::from_file(c, error),
                (Some(c), false) => served::issued(served::MAIN, c, error),
                (None, from_file) => served::missing(
                    served::MAIN,
                    if from_file {
                        served_certs::FROM_FILE
                    } else {
                        served_certs::FROM_CA
                    },
                    std::slice::from_ref(&host),
                    error.unwrap_or_default(),
                ),
            };
            reporter.report(vec![fact]).await;
            tokio::time::sleep(wait).await;
        }
    });
    Ok(local)
}

type Chain = (Vec<Vec<u8>>, Vec<u8>);

/// The chain to serve and the TLS settings with it.
async fn config(
    st: &AppState,
    host: &str,
    files: Option<&(String, String)>,
    own: &mut Option<Chain>,
    refused: &tls::Refused,
) -> anyhow::Result<(Vec<Vec<u8>>, rustls::ServerConfig)> {
    let (chain, key) = match files {
        Some((c, k)) => tls::from_files(c, k)?,
        None => {
            let due = match own.as_ref() {
                Some((chain, _)) => tls::issue_due(&st.pool, chain).await?,
                None => true,
            };
            if due {
                let kek = st.signer.as_ref().map(|s| &s.kek);
                *own = Some(tls::issue_from_ca(&st.pool, kek, &[host.to_string()]).await?);
            }
            own.clone().expect("just set")
        }
    };
    let issuers = tls::device_identity_subjects(&st.pool, st.tenant_id).await?;
    let cfg = tls::browser_config(chain.clone(), key, issuers, refused.clone())?;
    Ok((chain, cfg))
}

// --- ending sessions --------------------------------------------------------------------------

/// End a device session with the browser sessions and tokens that came from it.
pub async fn end_device(st: &AppState, id: Uuid, reason: &str, actor: &str) -> ApiResult<bool> {
    let mut tx = st.pool.begin().await?;
    let was = db::end(&mut tx, st.tenant_id, id, reason).await?;
    if was {
        audit::append(
            &mut tx,
            st.tenant_id,
            actor,
            "sso.device_session_ended",
            &format!("device_sso_session:{id}"),
            json!({"session_id": id, "reason": reason}),
        )
        .await?;
    }
    tx.commit().await?;
    if was {
        let st = st.clone();
        tokio::spawn(async move {
            if let Err(e) = notify_pending(&st).await {
                tracing::warn!(error = %e, "telling apps about a sign-out failed");
            }
        });
    }
    Ok(was)
}

/// End a session by its ID, of a browser or of a device. A browser session that came from a
/// device ends together with the device's, or that browser would be signed in again at once.
pub async fn end_any(st: &AppState, id: Uuid, reason: &str, actor: &str) -> ApiResult<usize> {
    let browser = super::db::session(&st.pool, st.tenant_id, id).await?;
    let parent = match &browser {
        Some(s) if s.ended_at.is_none() => s.device_session_id,
        Some(_) => None,
        None => Some(id),
    };
    let mut n = 0;
    if browser.is_some() {
        n += super::provider::end_and_notify(st, Some(id), None, reason, actor).await?;
    }
    if let Some(p) = parent {
        n += end_device(st, p, reason, actor).await? as usize;
    }
    Ok(n)
}

/// Back-channel logout for browser sessions ended by the device API or with a device session.
async fn notify_pending(st: &AppState) -> ApiResult<()> {
    for (sid, uid, apps) in db::take_pending_logouts(&st.pool, st.tenant_id).await? {
        let Some(p) = super::db::person(&st.pool, st.tenant_id, uid).await? else {
            continue;
        };
        for app in apps {
            if let Err(e) = super::provider::backchannel(st, sid, p.sso_subject, app).await {
                tracing::warn!(error = %e, app_id = %app, "back-channel logout failed");
            }
        }
    }
    Ok(())
}

/// Silent sign-on (or SSO as a whole) is off: nothing of it stays.
pub async fn switched_off(st: &AppState) -> ApiResult<()> {
    let mut tx = st.pool.begin().await?;
    let s = db::end_all(&mut tx, st.tenant_id, "device_signin_off").await?;
    let c = db::revoke_all(&mut tx, st.tenant_id, "device_signin_off").await?;
    if s + c > 0 {
        audit::append(
            &mut tx,
            st.tenant_id,
            "system",
            "sso.device_signin_off",
            "sso:all",
            json!({"sessions": s, "certificates": c}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Write down and tell the apps what already counts: sessions and certificates whose device,
/// person or assignment changed stop working at once, at every use.
pub fn spawn_sweep(st: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = sweep(&st).await {
                tracing::warn!(error = %e, "device session housekeeping failed");
            }
        }
    });
}

pub async fn sweep(st: &AppState) -> ApiResult<()> {
    let cfg = super::config(st).await?;
    if let Some(c) = cfg.filter(|c| c.device_origin.is_some()) {
        for (id, device, person, reason) in
            db::stale(&st.pool, st.tenant_id, c.idle_minutes).await?
        {
            let mut tx = st.pool.begin().await?;
            if db::end(&mut tx, st.tenant_id, id, &reason).await? {
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    "system",
                    "sso.device_session_ended",
                    &format!("end_user:{person}"),
                    json!({"device_id": device, "session_id": id, "reason": reason}),
                )
                .await?;
            }
            tx.commit().await?;
        }
        let mut tx = st.pool.begin().await?;
        for (id, device, person) in db::revoke_stale(&mut tx, st.tenant_id).await? {
            audit::append(
                &mut tx,
                st.tenant_id,
                "system",
                "sso.device_certificate_revoked",
                &format!("device:{device}"),
                json!({"certificate_id": id, "end_user_id": person, "reason": "not_allowed"}),
            )
            .await?;
        }
        tx.commit().await?;
    }
    notify_pending(st).await
}

// --- the setting ------------------------------------------------------------------------------

/// Write the certificate address into `desktop.device_sso@1`: always the server's, never the
/// request's, since browsers hand their certificate to it without asking.
pub fn stamp(st: &AppState, settings: &mut [Setting]) -> Vec<String> {
    let mut problems = vec![];
    for s in settings
        .iter_mut()
        .filter(|s| s.type_name() == wire::SETTING_NAME)
    {
        let name = format!("{} `{}`", s.setting_type, s.id);
        let Some(v) = s.value.as_object_mut() else {
            continue;
        };
        v.remove("url");
        match &st.sso_device_origin {
            Some(o) => {
                v.insert("url".into(), json!(o));
            }
            None => problems.push(format!(
                "{name}: the server has no certificate address yet (MDM_SSO_DEVICE_URL)"
            )),
        }
    }
    problems
}
