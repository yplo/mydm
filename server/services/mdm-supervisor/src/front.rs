// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The public console port (`MDM_PUBLIC_LISTEN`, 8080 in the image): the supervisor answers it so
//! the web admin can show boot and upgrade progress while `mdm-api` isn't running (PLAN.md,
//! "First-run setup, recovery and system status in the web admin").
//!
//! - `GET /system/v1/status` and `GET /system/v1/events` (server-sent events) are always served
//!   here, also once the API runs; so is `GET /system/v1/resources` (memory, disk and network
//!   figures for the sizing page, `resources.rs`).
//! - Everything else goes to `mdm-api` on its internal address once the API answered. A late answer
//!   doesn't change that: requests wait for a busy API ([`Watch`]). Before the first answer, after
//!   its process has gone or after a long silence, `/api/…` gets `503 {"error":{"code":"starting"|"unavailable"}}`
//!   with `Retry-After`, and any other path (the console) gets the status page, which reloads
//!   itself into the console once the server runs.
//! - Windows Update's four paths ([`for_windows_update`]) go to `mdm-device`: Windows can only use
//!   a name that resolves and a certificate it trusts, which behind a reverse proxy is the
//!   console's address (docs/design/windows-updates-from-the-wsus-catalog.md, "Choosing the update
//!   server").
//!
//! Interim: plain HTTP like the API today; TLS moves to `mdm-gateway`.

use crate::status::{State, Status};
use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::{stream, Stream, StreamExt};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const PAGE: &str = include_str!("status.html");

#[derive(Clone)]
pub struct Front {
    pub status: Status,
    /// Whether the admin API answered its last readiness check.
    pub ready: Arc<AtomicBool>,
    /// `http://127.0.0.1:8079`: where `mdm-api` listens inside the container.
    pub api: String,
    /// `http://127.0.0.1:8081`: where `mdm-device` listens, when this container runs it.
    pub device: Option<String>,
    pub client: reqwest::Client,
    pub resources: crate::resources::Probe,
    /// The per-start key `mdm-api` requires on every request (`MDM_INTERNAL_KEY`), so only this
    /// supervisor can reach its internal listener (PLAN.md, "Quiet answers to unrecognised
    /// traffic"). `None` for an API started without one.
    pub internal_key: Option<String>,
    /// Proxies in front of the supervisor whose `X-Forwarded-For` is believed
    /// (`MDM_TRUSTED_PROXIES`; loopback always).
    pub trusted: mdm_http::guard::TrustedProxies,
}

/// Add the internal key to a request for `mdm-api`.
fn internal(rb: reqwest::RequestBuilder, key: Option<&str>) -> reqwest::RequestBuilder {
    match key {
        Some(k) => rb.header(mdm_http::guard::INTERNAL_KEY_HEADER, k),
        None => rb,
    }
}

/// What Windows Update calls on its update server (MS-WUSP; `mdm-device`'s `wsus.rs`). Nothing
/// else of the device service is reachable on the console port.
pub fn for_windows_update(path: &str) -> bool {
    [
        "/ClientWebService/",
        "/SimpleAuthWebService/",
        "/ReportingWebService/",
        "/Content/",
    ]
    .iter()
    .any(|p| path.starts_with(p))
}

/// Where this supervisor reaches a service that listens on `listen`.
pub fn local_url(listen: &str) -> Option<String> {
    let mut a: SocketAddr = listen.trim().parse().ok()?;
    if a.ip().is_unspecified() {
        a.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    Some(format!("http://{a}"))
}

/// The supervisor's own routes (`/system/v1/*`) and Windows Update's paths answer the bare 404 to a client that sends proxy
/// headers without being a trusted proxy; proxied requests are flagged for the API instead.
async fn no_spoofing(
    axum::extract::State(trusted): axum::extract::State<mdm_http::guard::TrustedProxies>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path();
    if (path.starts_with("/system/") || for_windows_update(path))
        && mdm_http::guard::injected_proxy_headers(req.headers(), peer.ip(), &trusted)
    {
        return mdm_http::guard::not_found();
    }
    next.run(req).await
}

pub fn router(front: Front) -> Router {
    let trusted = front.trusted.clone();
    let routes = Router::new()
        .route("/system/v1/status", get(status))
        .route("/system/v1/events", get(events))
        .route("/system/v1/resources", get(resources))
        .fallback(forward)
        .with_state(front);
    // As one service, so `Allow` from method routing is removed too.
    Router::new()
        .fallback_service(routes)
        .layer(axum::middleware::from_fn(mdm_http::guard::hide_405))
        .layer(axum::middleware::from_fn_with_state(trusted, no_spoofing))
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The state for everyone; the server's version only for a signed-in admin or API token, so
/// visitors can't look up what runs here. One exception: right after an approved host update
/// started this server, until the updater reports (15 minutes at most), because the updater of
/// v26.12.2 reads the version without its token and rolls back when it is missing.
async fn status(
    axum::extract::State(f): axum::extract::State<Front>,
    headers: HeaderMap,
) -> Response {
    let mut s = f.status.snapshot().await;
    if f.status.host_update_waiting().await || admin_ok(&f, &headers).await {
        s.version = Some(mdm_http::SERVER_VERSION);
    }
    no_store(Json(s).into_response())
}

/// Memory, disk and network figures for the console's sizing panel: only for a signed-in admin
/// (the API checks the caller's bearer credential on `/api/v1/me`); anyone else gets a bare 404.
async fn resources(
    axum::extract::State(f): axum::extract::State<Front>,
    headers: HeaderMap,
) -> Response {
    if !admin_ok(&f, &headers).await {
        return mdm_http::guard::not_found();
    }
    no_store(Json(f.resources.get().await).into_response())
}

/// Whether the request's bearer credential is accepted by the admin API.
async fn admin_ok(f: &Front, headers: &HeaderMap) -> bool {
    let Some(auth) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    if !f.ready.load(Ordering::Relaxed) {
        return false;
    }
    internal(
        f.client.get(format!("{}/api/v1/me", f.api)),
        f.internal_key.as_deref(),
    )
    .header(header::AUTHORIZATION, auth.clone())
    .timeout(std::time::Duration::from_secs(5))
    .send()
    .await
    .is_ok_and(|r| r.status().is_success())
}

async fn events(
    axum::extract::State(f): axum::extract::State<Front>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let first = f.status.snapshot().await;
    let rx = f.status.subscribe();
    let later = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(s) => return Some((s, rx)),
                // A slow reader skipped some updates: the next one is complete anyway.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return None,
            }
        }
    });
    let all = stream::once(async move { first }).chain(later).map(|s| {
        Ok(Event::default()
            .event("status")
            .json_data(&s)
            .unwrap_or_default())
    });
    Sse::new(all).keep_alive(KeepAlive::default())
}

async fn forward(
    axum::extract::State(f): axum::extract::State<Front>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    if for_windows_update(req.uri().path()) {
        return windows_update(&f, peer, req).await;
    }
    if f.ready.load(Ordering::Relaxed) {
        let path = req.uri().path().to_string();
        match proxy(&f, &f.api, f.internal_key.as_deref(), peer, req).await {
            Ok(r) => return r,
            Err(e) => {
                // The API went away between checks: say so now rather than at the next check. A
                // connection that broke while the API still listens is this request's trouble only.
                tracing::warn!(error = %e, %path, "admin API unreachable");
                if refused(&e) {
                    f.ready.store(false, Ordering::Relaxed);
                }
                return unavailable(&f, &path).await;
            }
        }
    }
    unavailable(&f, req.uri().path()).await
}

/// Passes a Windows Update request to `mdm-device`, whether or not the admin API runs.
async fn windows_update(f: &Front, peer: SocketAddr, mut req: Request) -> Response {
    let Some(device) = &f.device else {
        return mdm_http::guard::not_found();
    };
    // Windows Update shows no device certificate, so nobody gets to claim one here.
    use mdm_http::proxy_cert::{CERT_HEADER, KEY_HEADER};
    for h in [CERT_HEADER, KEY_HEADER] {
        req.headers_mut().remove(h);
    }
    match proxy(f, device, None, peer, req).await {
        Ok(r) => r,
        Err(e) if e.is_connect() => {
            tracing::warn!(error = %e, "device service unreachable for Windows Update");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "30")],
            )
                .into_response()
        }
        // mdm-device dropped the connection (a banned address, `protection.answer` = drop).
        Err(_) => {
            let mut r = mdm_http::guard::not_found();
            r.extensions_mut().insert(mdm_http::guard::Silence);
            r
        }
    }
}

async fn unavailable(f: &Front, path: &str) -> Response {
    let state = f.status.state().await;
    let (code, message) = match state {
        State::Starting => ("starting", "The server is starting. Try again in a moment."),
        State::Stopping => ("stopping", "The server is shutting down."),
        _ => (
            "unavailable",
            "The admin API isn't answering. The status page shows why.",
        ),
    };
    let mut r = if path.starts_with("/api/") || path.starts_with("/mdm/") {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": {"code": code, "message": message}})),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            PAGE,
        )
            .into_response()
    };
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    no_store(r)
}

/// Headers that belong to one connection and must not be passed on (RFC 9110 §7.6.1).
fn hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

pub fn copy_headers(from: &HeaderMap, to: &mut HeaderMap) {
    for (k, v) in from {
        if !hop_by_hop(k) {
            to.append(k.clone(), v.clone());
        }
    }
}

/// Passes a request on to the service at `to`, with that service's internal `key` if it has one.
async fn proxy(
    f: &Front,
    to: &str,
    key: Option<&str>,
    peer: SocketAddr,
    req: Request,
) -> Result<Response, reqwest::Error> {
    let (parts, body) = req.into_parts();
    let pq = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let mut headers = HeaderMap::new();
    copy_headers(&parts.headers, &mut headers);
    // Never pass on a key or flag the client made up; add ours.
    headers.remove(mdm_http::guard::INTERNAL_KEY_HEADER);
    headers.remove(mdm_http::guard::SPOOFED_HEADER);
    // Proxy headers from a client that isn't a trusted proxy: the API answers quietly and counts a
    // probe against the address this connection really came from.
    if mdm_http::guard::injected_proxy_headers(&parts.headers, peer.ip(), &f.trusted) {
        headers.insert(
            mdm_http::guard::SPOOFED_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if let Some(k) = key.and_then(|k| HeaderValue::from_str(k).ok()) {
        headers.insert(mdm_http::guard::INTERNAL_KEY_HEADER, k);
    }
    // Keep any address an outer proxy added, then add the one this connection came from.
    // (A forged one from an untrusted client is dropped: the API sees the real address.)
    let forged = headers.contains_key(mdm_http::guard::SPOOFED_HEADER);
    let xff = match parts
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .filter(|_| !forged)
    {
        Some(prev) => format!("{prev}, {}", peer.ip()),
        None => peer.ip().to_string(),
    };
    if let Ok(v) = HeaderValue::from_str(&xff) {
        headers.insert("x-forwarded-for", v);
    }
    let resp = f
        .client
        .request(parts.method, format!("{to}{pq}"))
        .headers(headers)
        .body(reqwest::Body::wrap_stream(body.into_data_stream()))
        .send()
        .await?;
    let mut out = Response::builder().status(resp.status());
    if let Some(h) = out.headers_mut() {
        copy_headers(resp.headers(), h);
        h.remove(mdm_http::guard::QUIET_HEADER);
    }
    // mdm-api asks for no answer at all: drop the client's connection (mdm_http::serve).
    let drop_it = resp
        .headers()
        .get(mdm_http::guard::QUIET_HEADER)
        .is_some_and(|v| v == "drop");
    let mut r = out
        .body(Body::from_stream(resp.bytes_stream()))
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
    if drop_it {
        r.extensions_mut().insert(mdm_http::guard::Silence);
    }
    Ok(r)
}

/// The HTTP client for the internal hop: no redirects followed, no timeout on the whole request
/// (uploads of agent packages and apps can be large). A closed port is refused at once (on Windows
/// after two seconds), so the connect timeout only ends a wait for a machine that is too busy.
pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(10))
        .pool_idle_timeout(std::time::Duration::from_secs(30))
        .build()
        .expect("HTTP client")
}

/// How the API took a readiness check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// It answered.
    Ready,
    /// Nothing listens there: its process has gone, or hasn't got that far yet.
    Gone,
    /// It listens, but didn't answer in time or not as it should.
    Late,
}

/// Nothing listens at the address. A connection that wasn't made in time says only that the
/// machine is busy.
fn refused(e: &reqwest::Error) -> bool {
    e.is_connect() && !e.is_timeout()
}

/// How long one readiness check waits for its answer: longer than Windows takes to refuse a
/// connection to a closed port.
const CHECK: std::time::Duration = std::time::Duration::from_secs(3);

/// Ask the API whether it answers (`GET /api/versions`, no authentication needed).
pub async fn ask_api(client: &reqwest::Client, api: &str, key: Option<&str>) -> Answer {
    match internal(client.get(format!("{api}/api/versions")), key)
        .timeout(CHECK)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => Answer::Ready,
        Err(e) if refused(&e) => Answer::Gone,
        _ => Answer::Late,
    }
}

/// A running API that stays silent for this long counts as down. On a machine that is short of
/// memory, answers can take several seconds; while they do, requests wait instead of being refused.
pub const SILENT: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether requests go to the API, from the checks made once a second.
#[derive(Default)]
pub struct Watch {
    /// When the API last answered; `None` before its first answer and once it counts as down.
    answered: Option<std::time::Instant>,
}

impl Watch {
    /// The API's state after a check at `now`.
    pub fn ready(&mut self, answer: Answer, now: std::time::Instant) -> bool {
        self.answered = match (answer, self.answered) {
            (Answer::Ready, _) => Some(now),
            (Answer::Late, Some(t)) if now.duration_since(t) < SILENT => Some(t),
            _ => None,
        };
        self.answered.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;

    async fn serve(app: Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap()
        });
        format!("http://{addr}")
    }

    fn front(api: &str) -> Front {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Front {
            status: Status::new("server", &["mdm-api"]),
            ready: Arc::new(AtomicBool::new(false)),
            api: api.to_string(),
            device: None,
            client: client(),
            resources: crate::resources::Probe::new(&["mdm-api"]),
            internal_key: Some("test-internal-key".into()),
            trusted: Default::default(),
        }
    }

    /// The API side of the internal key: like `mdm-api`, answers only with the key.
    async fn needs_key(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
        if req
            .headers()
            .get(mdm_http::guard::INTERNAL_KEY_HEADER)
            .is_some_and(|v| v == "test-internal-key")
        {
            next.run(req).await
        } else {
            mdm_http::guard::not_found()
        }
    }

    #[tokio::test]
    async fn starting_page_and_503_until_the_api_answers_then_proxies() {
        let api = serve(
            Router::new()
                .route("/api/versions", get(|| async { "{}" }))
                .route(
                    "/api/v1/me",
                    get(|h: HeaderMap| async move {
                        if h.get("authorization").is_some_and(|v| v == "Bearer good") {
                            StatusCode::OK
                        } else {
                            StatusCode::UNAUTHORIZED
                        }
                    }),
                )
                .route(
                    "/api/v1/echo",
                    post(|h: HeaderMap, b: String| async move {
                        let xff = h
                            .get("x-forwarded-for")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let key = h.contains_key(mdm_http::guard::INTERNAL_KEY_HEADER);
                        ([("x-test", "1")], format!("{b}|{xff}|{key}"))
                    }),
                )
                .layer(axum::middleware::from_fn(needs_key)),
        )
        .await;
        let f = front(&api);
        let base = serve(router(f.clone())).await;
        let http = reqwest::Client::new();

        // Not ready: the console gets the status page, the API a JSON 503.
        let page = http.get(format!("{base}/devices")).send().await.unwrap();
        assert_eq!(page.status(), 503);
        assert_eq!(page.headers()["retry-after"], "5");
        assert!(page.text().await.unwrap().contains("/system/v1/events"));
        let api503 = http
            .get(format!("{base}/api/v1/devices"))
            .send()
            .await
            .unwrap();
        assert_eq!(api503.status(), 503);
        let body: serde_json::Value = api503.json().await.unwrap();
        assert_eq!(body["error"]["code"], "starting");

        // Status is always served by the supervisor.
        let s: serde_json::Value = http
            .get(format!("{base}/system/v1/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(s["state"], "starting");
        assert_eq!(s["v"], 1);
        assert!(s.get("version").is_none());

        // The sizing figures only for a signed-in admin, so not before the API answers.
        let res = http
            .get(format!("{base}/system/v1/resources"))
            .bearer_auth("good")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 404);

        // Ready: requests reach the API with body, response headers and X-Forwarded-For.
        let ask = |key| ask_api(&f.client, &api, key);
        assert_eq!(ask(None).await, Answer::Late, "key required");
        assert_eq!(ask(f.internal_key.as_deref()).await, Answer::Ready);
        f.ready.store(true, Ordering::Relaxed);

        // The version only for a signed-in admin; visitors still get the state.
        for (token, shown) in [(None, false), (Some("wrong"), false), (Some("good"), true)] {
            let mut rq = http.get(format!("{base}/system/v1/status"));
            if let Some(t) = token {
                rq = rq.bearer_auth(t);
            }
            let s: serde_json::Value = rq.send().await.unwrap().json().await.unwrap();
            assert_eq!(s["state"], "starting");
            assert_eq!(s["version"] == mdm_http::SERVER_VERSION, shown, "{s}");
            assert_eq!(s.get("version").is_some(), shown, "{s}");
        }
        // While the host updater waits for this server, its older script sees it without a token.
        for (line, shown) in [
            ("MDM-HOST-UPDATE waiting", true),
            ("MDM-HOST-UPDATE finished", false),
        ] {
            let waiting = crate::status::parse_host_update(line).unwrap();
            f.status.host_update(waiting).await;
            let s: serde_json::Value = http
                .get(format!("{base}/system/v1/status"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(s.get("version").is_some(), shown, "{s}");
        }
        // The event stream never carries it (browsers can't send a credential there).
        let mut ev = http
            .get(format!("{base}/system/v1/events"))
            .bearer_auth("good")
            .send()
            .await
            .unwrap();
        let first = String::from_utf8(ev.chunk().await.unwrap().unwrap().to_vec()).unwrap();
        assert!(first.contains("\"state\""), "{first}");
        assert!(!first.contains("\"version\""), "{first}");
        drop(ev);

        // Sizing figures, with no paths or process details, for an admin; nothing for others.
        for bad in [None, Some("wrong")] {
            let mut rq = http.get(format!("{base}/system/v1/resources"));
            if let Some(b) = bad {
                rq = rq.bearer_auth(b);
            }
            let r = rq.send().await.unwrap();
            assert_eq!(r.status(), 404);
            assert!(r.bytes().await.unwrap().is_empty());
        }
        let res = http
            .get(format!("{base}/system/v1/resources"))
            .bearer_auth("good")
            .send()
            .await
            .unwrap();
        assert_eq!(res.headers()["cache-control"], "no-store");
        let res: serde_json::Value = res.json().await.unwrap();
        assert_eq!(res["v"], 1);
        assert!(res["memory"]["host_total_mb"].as_u64().unwrap() > 0);
        assert_eq!(res["services"][0]["name"], "mdm-api");
        assert!(!res.to_string().contains("/sys/"));

        // A client can't send its own internal key: the supervisor replaces it.
        let r = http
            .post(format!("{base}/api/v1/echo"))
            .header(mdm_http::guard::INTERNAL_KEY_HEADER, "made-up")
            .body("hello")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["x-test"], "1");
        assert_eq!(r.text().await.unwrap(), "hello|127.0.0.1|true");
        // Without the supervisor, the API is silent.
        let direct = http
            .post(format!("{api}/api/v1/echo"))
            .send()
            .await
            .unwrap();
        assert_eq!(direct.status(), 404);
        // Methods aren't listed.
        let r = http
            .delete(format!("{base}/system/v1/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404);
        assert!(r.headers().get("allow").is_none());
    }

    /// Windows Update reaches `mdm-device` on the console's address, also before the API answers.
    #[tokio::test]
    async fn windows_update_goes_to_the_device_service() {
        let device = serve(Router::new().fallback(|req: Request| async move {
            let h = |n: &str| {
                let v = req.headers().get(n).and_then(|v| v.to_str().ok());
                v.unwrap_or("-").to_string()
            };
            format!(
                "{} {} {} {} {} {}",
                req.uri().path(),
                h("host"),
                h("x-forwarded-proto"),
                h("x-forwarded-for"),
                h("mdm-proxy-key"),
                h(mdm_http::guard::INTERNAL_KEY_HEADER)
            )
        }))
        .await;
        let mut f = front("http://127.0.0.1:9");
        f.device = Some(device);
        let base = serve(router(f.clone())).await;
        let http = reqwest::Client::new();
        let path = "/ClientWebService/client.asmx";
        // As Nginx Proxy Manager sends it (loopback is a trusted proxy).
        let r = http
            .post(format!("{base}{path}"))
            .header("host", "mdm.example")
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", "192.0.2.7")
            .header("mdm-proxy-key", "made-up")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            r.text().await.unwrap(),
            format!("{path} mdm.example https 192.0.2.7, 127.0.0.1 - -")
        );
        // Nothing else of the device service is on the console port.
        for p in [
            "/device/v1/sync",
            "/wsus/v1/Content/x/y",
            "/boot/v1/menu",
            "/content/x",
        ] {
            let r = http.get(format!("{base}{p}")).send().await.unwrap();
            assert_eq!(r.status(), 503, "{p}: the console's status page");
        }
        // The device service is down, and a container without one.
        f.device = Some("http://127.0.0.1:9".into());
        let down = serve(router(f.clone())).await;
        let r = http.post(format!("{down}{path}")).send().await.unwrap();
        assert_eq!(r.status(), 503);
        f.device = None;
        let none = serve(router(f)).await;
        let r = http.post(format!("{none}{path}")).send().await.unwrap();
        assert_eq!(r.status(), 404);
    }

    #[test]
    fn local_addresses() {
        let u = |l| local_url(l);
        assert_eq!(u("0.0.0.0:8081").as_deref(), Some("http://127.0.0.1:8081"));
        assert_eq!(u("[::]:8081").as_deref(), Some("http://127.0.0.1:8081"));
        assert_eq!(u("10.0.0.5:81").as_deref(), Some("http://10.0.0.5:81"));
        assert_eq!(u("nonsense"), None);
    }

    #[tokio::test]
    async fn an_api_that_goes_away_turns_into_503_at_once() {
        let f = front("http://127.0.0.1:9"); // nothing listens on the discard port
        f.ready.store(true, Ordering::Relaxed);
        let base = serve(router(f.clone())).await;
        let r = reqwest::get(format!("{base}/api/v1/devices"))
            .await
            .unwrap();
        assert_eq!(r.status(), 503);
        assert!(!f.ready.load(Ordering::Relaxed));
        assert_eq!(ask_api(&f.client, &f.api, None).await, Answer::Gone);
    }

    #[test]
    fn a_late_answer_is_not_an_outage() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut w = Watch::default();
        // Starting: nothing listens yet, or it listens and hasn't answered once.
        assert!(!w.ready(Answer::Gone, at(0)));
        assert!(!w.ready(Answer::Late, at(1)));
        assert!(w.ready(Answer::Ready, at(2)));
        // Slow for a while, then an answer: never down, and the silence counts anew.
        assert!(w.ready(Answer::Late, at(5)));
        assert!(w.ready(Answer::Late, at(31)));
        assert!(w.ready(Answer::Ready, at(31)));
        assert!(w.ready(Answer::Late, at(60)));
        // Silent for too long: down until it answers, however often it is late again.
        assert!(!w.ready(Answer::Late, at(61)));
        assert!(!w.ready(Answer::Late, at(62)));
        assert!(w.ready(Answer::Ready, at(63)));
        // Its process has gone: down at once.
        assert!(!w.ready(Answer::Gone, at(64)));
    }

    /// A request to an API that answers later than a readiness check allows waits for its answer.
    #[tokio::test]
    async fn requests_wait_for_a_slow_api() {
        let slow = || async {
            tokio::time::sleep(CHECK + std::time::Duration::from_millis(700)).await;
            "late"
        };
        let api = serve(
            Router::new()
                .route("/api/versions", get(slow))
                .route("/api/v1/devices", get(slow)),
        )
        .await;
        let f = front(&api);
        f.ready.store(true, Ordering::Relaxed);
        let base = serve(router(f.clone())).await;
        let (asked, r) = tokio::join!(
            ask_api(&f.client, &api, None),
            reqwest::get(format!("{base}/api/v1/devices"))
        );
        assert_eq!(asked, Answer::Late);
        assert_eq!(r.unwrap().text().await.unwrap(), "late");
        assert!(f.ready.load(Ordering::Relaxed));
    }

    /// The API closes a connection without an answer: that request fails, the others go on.
    #[tokio::test]
    async fn a_broken_connection_is_no_outage() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                drop(c);
            }
        });
        let f = front(&api);
        f.ready.store(true, Ordering::Relaxed);
        let base = serve(router(f.clone())).await;
        let r = reqwest::get(format!("{base}/api/v1/devices"))
            .await
            .unwrap();
        assert_eq!(r.status(), 503);
        assert!(f.ready.load(Ordering::Relaxed));
    }

    #[test]
    fn drops_hop_by_hop_headers() {
        let mut from = HeaderMap::new();
        from.insert("connection", HeaderValue::from_static("keep-alive"));
        from.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        from.insert("authorization", HeaderValue::from_static("Bearer x"));
        let mut to = HeaderMap::new();
        copy_headers(&from, &mut to);
        assert_eq!(to.len(), 1);
        assert!(to.contains_key("authorization"));
    }
}
