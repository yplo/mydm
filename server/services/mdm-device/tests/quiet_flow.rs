// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Quiet answers to unrecognised traffic, rate limits and bans (PLAN.md, "Quiet answers to
//! unrecognised traffic"), against PostgreSQL (`sqlx::test`, needs `DATABASE_URL`).

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_http::guard::{Shield, DIAGNOSTICS_HEADER, INTERNAL_KEY_HEADER};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::net::SocketAddr;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const DIAG: &str = "diagnostics-key-0123456789abcdef0123456789";

fn admin_app(pool: &PgPool) -> Router {
    mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_shield(
            Shield::new(pool.clone(), DEFAULT_TENANT_ID)
                .with_diagnostic_keys(&[DIAG])
                .with_trusted(mdm_http::guard::TrustedProxies::default()),
        ),
    )
}

fn device_app(pool: &PgPool) -> Router {
    mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(pool)))
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    /// The bare 404: no body, no MyDM headers, no `Allow`.
    fn is_bare_404(&self) -> bool {
        self.status == StatusCode::NOT_FOUND
            && self.body.is_empty()
            && !self.headers.contains_key("mdm-api-version")
            && !self.headers.contains_key(header::ALLOW)
            && !self.headers.contains_key(header::WWW_AUTHENTICATE)
            && !self.headers.contains_key(header::CONTENT_TYPE)
    }
}

/// One request; `from` sets the connection's peer address (as `axum::serve` with connect info).
async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    from: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Resp {
    let mut rb = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    let mut req = match body {
        Some(b) => rb
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => rb.body(Body::empty()).unwrap(),
    };
    if let Some(f) = from {
        let addr: SocketAddr = f.parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
    }
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Resp {
        status,
        headers,
        body,
    }
}

fn bearer(t: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {t}"))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn strangers_get_the_same_bare_404_everywhere(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = admin_app(&pool);
    let device = device_app(&pool);

    // Admin API without a credential: known route, unknown route, wrong method: all alike.
    for (m, uri) in [
        (Method::GET, "/api/v1/devices"),
        (Method::GET, "/api/v1/no-such-thing"),
        (Method::DELETE, "/api/v1/devices"),
        (Method::POST, "/api/v1/settings/export"),
        (Method::GET, "/api/v2/devices"),
        (Method::GET, "/wp-login.php"),
    ] {
        let r = send(&admin, m.clone(), uri, None, &[], None).await;
        assert!(r.is_bare_404(), "{m} {uri}: {} {:?}", r.status, r.headers);
    }
    // A wrong credential: 401 whether the route exists or not (the console goes back to sign-in).
    let (k, v) = bearer("mdmapi_nope");
    for uri in ["/api/v1/devices", "/api/v1/no-such-thing"] {
        let r = send(&admin, Method::GET, uri, None, &[(k, &v)], None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    // A signed-in admin still gets normal answers; a wrong method is the bare 404 too.
    let (k, v) = bearer(ADMIN);
    let r = send(
        &admin,
        Method::GET,
        "/api/v1/devices",
        None,
        &[(k, &v)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["mdm-api-version"], "1");
    let r = send(
        &admin,
        Method::DELETE,
        "/api/v1/devices",
        None,
        &[(k, &v)],
        None,
    )
    .await;
    assert!(r.is_bare_404());

    // Public routes stay open.
    for uri in [
        "/api/versions",
        "/api/v1/auth/branding",
        "/healthz",
        "/api/v1/auth/oidc",
    ] {
        let r = send(&admin, Method::GET, uri, None, &[], None).await;
        assert_eq!(r.status, StatusCode::OK, "{uri}");
    }

    // The API description: the public part signed out (or with a wrong credential), all of it
    // signed in (owner, 5 Dec 2026).
    let paths = |r: &Resp| r.json()["paths"].as_object().unwrap().len();
    let get_spec = |h: Vec<(&'static str, String)>| {
        let admin = admin.clone();
        async move {
            let h: Vec<(&str, &str)> = h.iter().map(|(a, b)| (*a, b.as_str())).collect();
            send(&admin, Method::GET, "/api/v1/openapi.json", None, &h, None).await
        }
    };
    let out = get_spec(vec![]).await;
    assert_eq!(out.status, StatusCode::OK);
    let wrong = get_spec(vec![bearer("mdmapi_wrong")]).await;
    let full = get_spec(vec![bearer(ADMIN)]).await;
    assert_eq!(paths(&out), paths(&wrong));
    assert!(
        paths(&out) < 20 && paths(&full) > 200,
        "{} {}",
        paths(&out),
        paths(&full)
    );

    // Device API: no credential at all, known or unknown, any method: bare 404.
    for (m, uri) in [
        (Method::GET, "/device/v1/sync"),
        (Method::POST, "/device/v1/checkin"),
        (Method::GET, "/device/v1/nothing-here"),
        (Method::DELETE, "/device/v1/sync"),
        (Method::GET, "/recover"),
        (Method::POST, "/device/v1/recover/renew"),
        (Method::GET, "/.env"),
        (Method::DELETE, "/device/discovery"),
    ] {
        let r = send(&device, m.clone(), uri, None, &[], None).await;
        assert!(r.is_bare_404(), "{m} {uri}: {}", r.status);
    }
    // A wrong device credential: 401 everywhere under /device/v1 (agents start recovery on it).
    let (k, v) = bearer("mdmdev_nope");
    for uri in ["/device/v1/sync", "/device/v1/nothing-here"] {
        let r = send(&device, Method::GET, uri, None, &[(k, &v)], None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    // Discovery, install scripts and enrollment stay open.
    assert_eq!(
        send(&device, Method::GET, "/device/discovery", None, &[], None)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send(&device, Method::GET, "/mdm/install.sh", None, &[], None)
            .await
            .status,
        StatusCode::OK
    );
    let r = send(
        &device,
        Method::POST,
        "/device/v1/enroll",
        None,
        &[],
        Some(json!({"token": "mdmenr_wrong", "platform": "linux"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn failed_sign_ins_ban_the_address_until_an_admin_unbans_it(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = admin_app(&pool);
    let device = device_app(&pool);
    let attacker = "203.0.113.5:40000";
    let login = |n: u32| json!({"username": format!("nobody{n}"), "password": "wrong password"});
    // A small limit, so slow password hashing in debug builds can't refill the bucket meanwhile.
    let (k, v) = bearer(ADMIN);
    let r = send(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        None,
        &[(k, &v)],
        Some(json!({"values": {"protection.login_failures_per_minute": 2}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());

    // That many failed sign-ins a minute are allowed (protection.login_failures_per_minute).
    for n in 0..2 {
        let r = send(
            &admin,
            Method::POST,
            "/api/v1/auth/login",
            Some(attacker),
            &[],
            Some(login(n)),
        )
        .await;
        assert!(r.status.is_client_error(), "{n}: {}", r.status);
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "{n}");
    }
    // The next one is refused and bans the address.
    let r = send(
        &admin,
        Method::POST,
        "/api/v1/auth/login",
        Some(attacker),
        &[],
        Some(login(99)),
    )
    .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers.contains_key(header::RETRY_AFTER));

    // Banned: every route answers the bare 404, on the admin and (shared ban list) device APIs.
    for uri in ["/api/versions", "/healthz"] {
        assert!(send(&admin, Method::GET, uri, Some(attacker), &[], None)
            .await
            .is_bare_404());
    }
    assert!(send(
        &device,
        Method::GET,
        "/device/discovery",
        Some(attacker),
        &[],
        None
    )
    .await
    .is_bare_404());
    // Other addresses are unaffected.
    assert_eq!(
        send(
            &admin,
            Method::GET,
            "/api/versions",
            Some("198.51.100.20:1"),
            &[],
            None
        )
        .await
        .status,
        StatusCode::OK
    );

    // Recorded and audited.
    let (strikes, reason): (i32, String) =
        sqlx::query_as("SELECT strikes, reason FROM address_bans WHERE address = '203.0.113.5'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((strikes, reason.as_str()), (1, "login"));
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'address.banned' AND target = 'address:203.0.113.5'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);

    // The admin sees it on the list and lifts it.
    let (k, v) = bearer(ADMIN);
    let list = send(
        &admin,
        Method::GET,
        "/api/v1/blocked-addresses",
        None,
        &[(k, &v)],
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::OK);
    let items = list.json()["items"].clone();
    assert_eq!(items[0]["address"], "203.0.113.5");
    assert_eq!(items[0]["banned"], true);
    assert_eq!(items[0]["reason"], "login");
    assert!(items[0]["banned_until"].is_string());
    let r = send(
        &admin,
        Method::DELETE,
        "/api/v1/blocked-addresses/203.0.113.5",
        None,
        &[(k, &v)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        send(
            &admin,
            Method::GET,
            "/api/versions",
            Some(attacker),
            &[],
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    let list = send(
        &admin,
        Method::GET,
        "/api/v1/blocked-addresses",
        None,
        &[(k, &v)],
        None,
    )
    .await;
    assert_eq!(list.json()["items"][0]["banned"], false);
    assert!(list.json()["items"][0]["lifted_by"].is_string());
    // Unknown address: 404; not an address: 400; a read-only role can't unban.
    assert_eq!(
        send(
            &admin,
            Method::DELETE,
            "/api/v1/blocked-addresses/192.0.2.99",
            None,
            &[(k, &v)],
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            &admin,
            Method::DELETE,
            "/api/v1/blocked-addresses/nope",
            None,
            &[(k, &v)],
            None
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );

    // A second offence within the forget time bans twice as long.
    sqlx::query("UPDATE address_bans SET banned_until = NULL WHERE address = '203.0.113.5'")
        .execute(&pool)
        .await
        .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let (n, until) = mdm_db::bans::strike(
        &mut conn,
        "203.0.113.5",
        "login",
        chrono::Duration::minutes(15),
        chrono::Duration::hours(24),
        chrono::Duration::hours(24),
    )
    .await
    .unwrap()
    .unwrap();
    // Unbanning forgot the strikes, so this is the first again; one more doubles.
    assert_eq!(n, 1);
    assert!(until - chrono::Utc::now() <= chrono::Duration::minutes(15));
    sqlx::query("UPDATE address_bans SET banned_until = now() - interval '1 second' WHERE address = '203.0.113.5'")
        .execute(&pool)
        .await
        .unwrap();
    let (n, until) = mdm_db::bans::strike(
        &mut conn,
        "203.0.113.5",
        "login",
        chrono::Duration::minutes(15),
        chrono::Duration::hours(24),
        chrono::Duration::hours(24),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(n, 2);
    assert!(until - chrono::Utc::now() > chrono::Duration::minutes(29));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn probing_bans_but_successful_and_allowlisted_callers_never_are(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = admin_app(&pool);
    let device = device_app(&pool);
    let (k, v) = bearer(ADMIN);

    // Allowlist a network first (Owner setting).
    let r = send(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        None,
        &[(k, &v)],
        Some(json!({"values": {"protection.allowlist": "198.51.100.0/24"}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    // A bad list is refused.
    let r = send(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        None,
        &[(k, &v)],
        Some(json!({"values": {"protection.allowlist": "10.0.0.0/40"}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // 30 unrecognised requests a minute; the 30th empties the bucket and bans.
    let prober = "192.0.2.77:5555";
    for n in 0..30 {
        let r = send(
            &device,
            Method::GET,
            &format!("/admin{n}.php"),
            Some(prober),
            &[],
            None,
        )
        .await;
        assert!(r.is_bare_404(), "{n}");
    }
    let banned: Option<String> =
        sqlx::query_scalar("SELECT reason FROM address_bans WHERE address = '192.0.2.77'")
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert_eq!(banned.as_deref(), Some("probe"));
    // Even the open routes are silent for it now, on both services.
    assert!(send(
        &device,
        Method::GET,
        "/device/discovery",
        Some(prober),
        &[],
        None
    )
    .await
    .is_bare_404());
    assert!(send(
        &admin,
        Method::GET,
        "/api/versions",
        Some(prober),
        &[],
        None
    )
    .await
    .is_bare_404());

    // The allowlisted network probes as much as it likes and is never banned.
    let friend = "198.51.100.7:5555";
    for n in 0..40 {
        send(
            &device,
            Method::GET,
            &format!("/x{n}"),
            Some(friend),
            &[],
            None,
        )
        .await;
    }
    assert_eq!(
        send(
            &device,
            Method::GET,
            "/device/discovery",
            Some(friend),
            &[],
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    // Nor is loopback.
    for n in 0..40 {
        send(
            &admin,
            Method::GET,
            &format!("/api/v1/x{n}"),
            Some("127.0.0.1:1"),
            &[],
            None,
        )
        .await;
    }
    assert_eq!(
        send(
            &admin,
            Method::GET,
            "/api/versions",
            Some("127.0.0.1:1"),
            &[],
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM address_bans")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn public_limits_delay_without_banning(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = admin_app(&pool);
    let (k, v) = bearer(ADMIN);
    let r = send(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        None,
        &[(k, &v)],
        Some(json!({"values": {"protection.public_requests_per_minute": 3}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let from = "192.0.2.10:1";
    for _ in 0..3 {
        assert_eq!(
            send(&admin, Method::GET, "/api/versions", Some(from), &[], None)
                .await
                .status,
            StatusCode::OK
        );
    }
    let r = send(&admin, Method::GET, "/api/versions", Some(from), &[], None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers.contains_key(header::RETRY_AFTER));
    // Not banned: other routes still answer.
    assert_eq!(
        send(&admin, Method::GET, "/healthz", Some(from), &[], None)
            .await
            .status,
        StatusCode::OK
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM address_bans")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn diagnostics_key_shows_normal_answers_from_allowed_addresses_only(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = admin_app(&pool);
    let diag = [(DIAGNOSTICS_HEADER, DIAG)];

    // From loopback: the real 401 and 405, but no access.
    let r = send(
        &admin,
        Method::GET,
        "/api/v1/devices",
        Some("127.0.0.1:9"),
        &diag,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json()["error"]["code"], "unauthorized");
    let (k, v) = bearer(ADMIN);
    let r = send(
        &admin,
        Method::DELETE,
        "/api/v1/devices",
        Some("127.0.0.1:9"),
        &[diag[0], (k, &v)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(r.headers.contains_key(header::ALLOW));
    // Its use is audited (once an hour per key).
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'diagnostics.used'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 1);

    // From anywhere else the key is ignored.
    let r = send(
        &admin,
        Method::GET,
        "/api/v1/devices",
        Some("192.0.2.200:9"),
        &diag,
        None,
    )
    .await;
    assert!(r.is_bare_404());
    // A wrong key is no key.
    let r = send(
        &admin,
        Method::GET,
        "/api/v1/devices",
        Some("127.0.0.1:9"),
        &[(DIAGNOSTICS_HEADER, "wrong-key-0123456789abcdef0123456789")],
        None,
    )
    .await;
    assert!(r.is_bare_404());
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn behind_the_supervisor_only_its_key_gets_in(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_shield(
            Shield::new(pool.clone(), DEFAULT_TENANT_ID).with_internal_key("per-start-key"),
        ),
    );
    let loopback = Some("127.0.0.1:7");
    let (k, v) = bearer(ADMIN);
    // Another local process without the key: silent, even on public routes.
    for uri in ["/api/versions", "/healthz", "/api/v1/auth/branding"] {
        assert!(
            send(&admin, Method::GET, uri, loopback, &[], None)
                .await
                .is_bare_404(),
            "{uri}"
        );
    }
    let key = [(INTERNAL_KEY_HEADER, "per-start-key")];
    assert_eq!(
        send(&admin, Method::GET, "/api/versions", loopback, &key, None)
            .await
            .status,
        StatusCode::OK
    );
    let r = send(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        loopback,
        &[key[0], (k, &v)],
        Some(json!({"values": {"protection.login_failures_per_minute": 2}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    // With the key, the supervisor's X-Forwarded-For names the client: failed sign-ins count
    // against that address, not against loopback (which is never banned).
    for n in 0..3 {
        send(
            &admin,
            Method::POST,
            "/api/v1/auth/login",
            loopback,
            &[key[0], ("x-forwarded-for", "192.0.2.150")],
            Some(json!({"username": format!("u{n}"), "password": "x"})),
        )
        .await;
    }
    let reason: Option<String> =
        sqlx::query_scalar("SELECT reason FROM address_bans WHERE address = '192.0.2.150'")
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("login"));
}

/// Raw HTTP/1.1 over TCP: what a scanner gets back, byte for byte.
async fn raw(addr: SocketAddr, request: &str) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    // A reset counts as "nothing came back" too.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), s.read_to_end(&mut out)).await;
    out
}

async fn listen(app: Router) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(mdm_http::serve::serve(l, app, std::future::pending::<()>()));
    addr
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn no_answer_at_all_unless_the_404_is_chosen(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: mdm\r\nConnection: close\r\n\r\n");
    let addr = listen(device_app(&pool)).await;
    // Default (protection.answer = drop): the connection closes without a byte.
    for path in ["/nothing-here", "/device/v1/sync"] {
        assert!(raw(addr, &get(path)).await.is_empty(), "{path}");
    }
    // Public routes and wrong credentials still answer.
    let ok = raw(addr, &get("/device/discovery")).await;
    assert!(
        ok.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&ok)
    );
    let r = raw(
        addr,
        "GET /device/v1/sync HTTP/1.1\r\nHost: mdm\r\nAuthorization: Bearer mdmdev_nope\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r.starts_with(b"HTTP/1.1 401"),
        "{}",
        String::from_utf8_lossy(&r)
    );

    // The admin API too, when it serves the console port itself.
    let admin_addr = listen(admin_app(&pool)).await;
    assert!(raw(admin_addr, &get("/api/v1/devices")).await.is_empty());

    // Behind the supervisor, mdm-api asks it to drop the connection instead.
    let behind = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_shield(Shield::new(pool.clone(), DEFAULT_TENANT_ID).with_internal_key("k")),
    );
    let r = send(
        &behind,
        Method::GET,
        "/api/v1/devices",
        Some("127.0.0.1:3"),
        &[(INTERNAL_KEY_HEADER, "k")],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.headers["mdm-quiet"], "drop");
    // ...and answers the supervisor: dropping the internal connection would make the supervisor
    // think the API is down (it logged "admin API unreachable" and answered 503).
    let addr = listen(behind).await;
    let r = raw(
        addr,
        "GET /api/v1/me HTTP/1.1\r\nHost: mdm\r\nMdm-Internal-Key: k\r\nConnection: close\r\n\r\n",
    )
    .await;
    let text = String::from_utf8_lossy(&r);
    assert!(text.starts_with("HTTP/1.1 404"), "{text}");
    assert!(
        text.to_ascii_lowercase().contains("mdm-quiet: drop"),
        "{text}"
    );

    // Choose the bare 404 instead.
    let (k, v) = bearer(ADMIN);
    let r = send(
        &admin_app(&pool),
        Method::PATCH,
        "/api/v1/settings",
        None,
        &[(k, &v)],
        Some(json!({"values": {"protection.answer": "not_found"}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    let addr = listen(device_app(&pool)).await;
    let r = raw(addr, &get("/nothing-here")).await;
    let text = String::from_utf8_lossy(&r);
    assert!(text.starts_with("HTTP/1.1 404"), "{text}");
    assert!(text.ends_with("\r\n\r\n"), "no body: {text}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn injected_proxy_headers_get_the_quiet_answer(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let device = device_app(&pool);
    let stranger = Some("192.0.2.40:4444");
    // A public route answers normally...
    assert_eq!(
        send(
            &device,
            Method::GET,
            "/device/discovery",
            stranger,
            &[],
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    // ...but not to a caller passing itself off as a proxy, whatever header it uses.
    for h in [
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "true-client-ip",
        "mdm-internal-key",
    ] {
        let r = send(
            &device,
            Method::GET,
            "/device/discovery",
            stranger,
            &[(h, "10.1.2.3")],
            None,
        )
        .await;
        assert!(r.is_bare_404(), "{h}: {}", r.status);
    }
    // Loopback (the supervisor, a local reverse proxy) may send them.
    assert_eq!(
        send(
            &device,
            Method::GET,
            "/device/discovery",
            Some("127.0.0.1:5"),
            &[("x-forwarded-for", "192.0.2.41")],
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    // Forging counts as probing, against the real address (not the forged one).
    for _ in 0..30 {
        send(
            &device,
            Method::GET,
            "/device/discovery",
            stranger,
            &[("x-forwarded-for", "10.1.2.3")],
            None,
        )
        .await;
    }
    let banned: Vec<String> = sqlx::query_scalar("SELECT address FROM address_bans")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(banned, vec!["192.0.2.40".to_string()]);

    // Behind the supervisor: it flags such a request, and mdm-api answers quietly.
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_shield(Shield::new(pool.clone(), DEFAULT_TENANT_ID).with_internal_key("k")),
    );
    let r = send(
        &admin,
        Method::GET,
        "/api/versions",
        Some("127.0.0.1:6"),
        &[
            (INTERNAL_KEY_HEADER, "k"),
            ("mdm-spoofed", "1"),
            ("x-forwarded-for", "192.0.2.50"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.headers["mdm-quiet"], "drop");
}

/// A diagnostics key rolls through a restart with both keys, then one with the new key only.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn diagnostics_keys_roll(opts: PgPoolOptions, connect: PgConnectOptions) {
    const NEXT: &str = "diagnostics-key-next-0123456789abcdef0123456789";
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    // Whether each key turns the bare 404 into the normal 401.
    let works = |keys: &'static [&'static str]| {
        let pool = pool.clone();
        async move {
            let app = mdm_api::router(
                mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
                    .with_shield(
                        Shield::new(pool, DEFAULT_TENANT_ID)
                            .with_diagnostic_keys(keys)
                            .with_trusted(mdm_http::guard::TrustedProxies::default()),
                    ),
            );
            let mut out = vec![];
            for key in [DIAG, NEXT] {
                let r = send(
                    &app,
                    Method::GET,
                    "/api/v1/devices",
                    Some("127.0.0.1:9"),
                    &[(DIAGNOSTICS_HEADER, key)],
                    None,
                )
                .await;
                assert!(r.is_bare_404() || r.status == StatusCode::UNAUTHORIZED);
                out.push(!r.is_bare_404());
            }
            out
        }
    };
    assert_eq!(works(&[DIAG]).await, [true, false]);
    assert_eq!(works(&[DIAG, NEXT]).await, [true, true]);
    assert_eq!(works(&[NEXT]).await, [false, true]);
}
