// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Log forwarding (docs/design/syslog-and-siem-forwarding.md) against log servers in this
//! process: what arrives over TCP, UDP and TLS and in which order, a connection that breaks in
//! the middle of a batch, two API processes, resending, who may use it, and refused servers.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_api::syslog::Forwarder;
use mdm_api::AppState;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

type Seen = Arc<Mutex<Vec<String>>>;

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn set(app: &Router, values: Value) {
    let (s, v) = call(
        app,
        Method::PATCH,
        "/api/v1/settings",
        ADMIN,
        Some(json!({"values": values})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn server(opts: PgPoolOptions, connect: PgConnectOptions) -> (PgPool, AppState, Router) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    (pool, st.clone(), mdm_api::router(st))
}

async fn audit(pool: &PgPool, action: &str, n: i64) {
    let mut tx = pool.begin().await.unwrap();
    mdm_db::audit::append(
        &mut tx,
        DEFAULT_TENANT_ID,
        "test",
        action,
        "t",
        json!({"n": n}),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// Read messages with the length before each one, at most `limit` of them.
async fn read_frames(mut s: impl AsyncRead + Unpin, seen: Seen, limit: usize) {
    for _ in 0..limit {
        let mut len = 0usize;
        loop {
            match s.read_u8().await {
                Ok(b' ') => break,
                Ok(c) => len = len * 10 + usize::from(c - b'0'),
                Err(_) => return,
            }
        }
        let mut m = vec![0; len];
        if s.read_exact(&mut m).await.is_err() {
            return;
        }
        seen.lock().unwrap().push(String::from_utf8(m).unwrap());
    }
}

/// A TCP log server that hangs up on its connections after so many messages; the last limit
/// stays for later connections.
async fn tcp_server(limits: Vec<usize>) -> (String, Seen) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = l.local_addr().unwrap().to_string();
    let seen = Seen::default();
    let out = seen.clone();
    tokio::spawn(async move {
        let mut i = 0;
        loop {
            let (s, _) = l.accept().await.unwrap();
            let limit = *limits.get(i).or(limits.last()).unwrap();
            i += 1;
            read_frames(s, seen.clone(), limit).await;
        }
    });
    (address, out)
}

/// The entry in a message's JSON part.
fn entry(m: &str) -> Value {
    serde_json::from_str(&m[m.find(" - {").unwrap() + 3..]).unwrap()
}

fn numbers(seen: &Seen, action: &str) -> Vec<i64> {
    let seen = seen.lock().unwrap();
    let entries = seen.iter().map(|m| entry(m));
    entries
        .filter(|e| e["action"] == action)
        .map(|e| e["detail"]["n"].as_i64().unwrap())
        .collect()
}

/// Let `f` work until `done`, for at most 40 seconds.
async fn until(f: &mut Forwarder, st: &AppState, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(40), "nothing arrived");
        f.tick(st).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn entries_arrive_in_order_and_once(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, st, app) = server(opts, connect).await;
    let (address, seen) = tcp_server(vec![usize::MAX]).await;
    let (mut a, mut b) = (Forwarder::default(), Forwarder::default());

    audit(&pool, "test.before", 0).await;
    a.tick(&st).await.unwrap();
    let (s, v) = call(&app, Method::GET, "/api/v1/syslog", ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["enabled"], false);
    let since = json!({"since": "2020-01-01T00:00:00Z"});
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/v1/syslog/resend",
        ADMIN,
        Some(since.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "nothing to resend while it is off");

    set(
        &app,
        json!({"syslog.enabled": true, "syslog.address": address, "syslog.transport": "tcp"}),
    )
    .await;
    // More than one batch, and two processes that take turns.
    for n in 1..=700 {
        audit(&pool, "test.entry", n).await;
    }
    until(&mut a, &st, || numbers(&seen, "test.entry").len() >= 700).await;
    for n in 701..=705 {
        audit(&pool, "test.entry", n).await;
        b.tick(&st).await.unwrap();
        a.tick(&st).await.unwrap();
    }
    until(&mut a, &st, || numbers(&seen, "test.entry").len() >= 705).await;
    b.tick(&st).await.unwrap();
    assert_eq!(numbers(&seen, "test.entry"), (1..=705).collect::<Vec<_>>());
    assert!(
        numbers(&seen, "test.before").is_empty(),
        "older entries stay where they are"
    );
    let on = seen.lock().unwrap().iter().any(|m| {
        let e = entry(m);
        e["action"] == "setting.changed" && e["detail"]["key"] == "syslog.enabled"
    });
    assert!(on, "turning it on is itself sent");

    let (_, v) = call(&app, Method::GET, "/api/v1/syslog", ADMIN, None).await;
    assert_eq!((&v["enabled"], &v["waiting"]), (&json!(true), &json!(0)));
    assert!(v["last_error"].is_null() && v["sent_total"].as_i64() >= Some(705));

    // Older entries on request.
    let (s, v) = call(
        &app,
        Method::POST,
        "/api/v1/syslog/resend",
        ADMIN,
        Some(since),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["entries"].as_i64() > Some(705), "{v}");
    until(&mut a, &st, || numbers(&seen, "test.before") == [0]).await;

    // Turning it off is the last thing the log server hears.
    set(&app, json!({"syslog.enabled": false})).await;
    let off = || {
        let seen = seen.lock().unwrap();
        let last = entry(seen.last().unwrap());
        last["detail"]["key"] == "syslog.enabled" && last["detail"]["new"] == false
    };
    until(&mut a, &st, off).await;
    let count = seen.lock().unwrap().len();
    audit(&pool, "test.after", 0).await;
    a.tick(&st).await.unwrap();
    b.tick(&st).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(seen.lock().unwrap().len(), count);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_broken_connection_loses_nothing(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, st, app) = server(opts, connect).await;
    let (address, seen) = tcp_server(vec![5, usize::MAX]).await;
    set(
        &app,
        json!({"syslog.enabled": true, "syslog.address": address, "syslog.transport": "tcp"}),
    )
    .await;
    for n in 1..=50 {
        audit(&pool, "test.entry", n).await;
    }
    let all = || {
        let got = numbers(&seen, "test.entry");
        (1..=50).all(|n| got.contains(&n))
    };
    until(&mut Forwarder::default(), &st, all).await;
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn udp_tls_and_refusals(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, st, app) = server(opts, connect).await;
    let test = || {
        call(
            &app,
            Method::POST,
            "/api/v1/syslog/test",
            ADMIN,
            Some(json!({})),
        )
    };

    // Only the Owner may send with these settings; others may look.
    for (role, look) in [("admin", StatusCode::OK), ("read_only", StatusCode::OK)] {
        let (s, t) = call(
            &app,
            Method::POST,
            "/api/v1/api-tokens",
            ADMIN,
            Some(json!({"name": role, "role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        let token = t["token"].as_str().unwrap();
        let (s, _) = call(&app, Method::GET, "/api/v1/syslog", token, None).await;
        assert_eq!(s, look);
        for path in ["test", "resend"] {
            let (s, _) = call(
                &app,
                Method::POST,
                &format!("/api/v1/syslog/{path}"),
                token,
                Some(json!({"since": "2020-01-01T00:00:00Z"})),
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{role} {path}");
        }
    }

    // UDP: one message in one datagram, without a length.
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to = udp.local_addr().unwrap().to_string();
    set(
        &app,
        json!({"syslog.address": to, "syslog.transport": "udp"}),
    )
    .await;
    let (_, v) = test().await;
    assert_eq!((&v["ok"], &v["confirmed"]), (&json!(true), &json!(false)));
    let mut buf = [0; 2000];
    let n = tokio::time::timeout(Duration::from_secs(5), udp.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let m = std::str::from_utf8(&buf[..n]).unwrap();
    assert!(m.starts_with("<109>1 "), "{m}");
    assert_eq!(entry(m)["test"], true);

    // TLS, with the authority that issued the log server's certificate and with another.
    let (root, key) = mdm_pki::new_root("Log Root", 1).unwrap();
    let (other, _) = mdm_pki::new_root("Other Root", 1).unwrap();
    let (cert, cert_key) = mdm_pki::issue_server_cert(
        &root,
        &key,
        &["127.0.0.1".into()],
        47,
        &mdm_pki::IssuerLinks::default(),
    )
    .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.into()], cert_key.try_into().unwrap())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = l.local_addr().unwrap().to_string();
    let seen = Seen::default();
    let out = seen.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            if let Ok(s) = acceptor.accept(s).await {
                read_frames(s, out.clone(), usize::MAX).await;
            }
        }
    });
    set(
        &app,
        json!({"syslog.address": to, "syslog.transport": "tls",
            "syslog.ca": mdm_pki::der_to_pem(&other)}),
    )
    .await;
    let (_, v) = test().await;
    assert_eq!(v["ok"], false);
    assert!(v["error"].as_str().unwrap().contains("TLS"), "{v}");
    assert!(seen.lock().unwrap().is_empty());
    set(&app, json!({"syslog.ca": mdm_pki::der_to_pem(&root)})).await;
    let (_, v) = test().await;
    assert_eq!((&v["ok"], &v["confirmed"]), (&json!(true), &json!(true)));
    set(&app, json!({"syslog.enabled": true})).await;
    let tests = || {
        let seen = seen.lock().unwrap();
        // The test itself, and the later audit entry that turned forwarding on.
        seen.iter().any(|m| entry(m)["test"] == true)
            && seen.iter().any(|m| entry(m)["action"] == "setting.changed")
    };
    let mut f = Forwarder::default();
    until(&mut f, &st, tests).await;

    // A public address is refused, and the state says why although nothing waits yet: the
    // entry about the change went to the previous log server.
    set(
        &app,
        json!({"syslog.address": "9.9.9.9:514", "syslog.transport": "tcp"}),
    )
    .await;
    let (_, v) = test().await;
    assert!(
        v["error"].as_str().unwrap().contains("public address"),
        "{v}"
    );
    f.tick(&st).await.unwrap();
    audit(&pool, "test.waits", 1).await;
    let (_, v) = call(&app, Method::GET, "/api/v1/syslog", ADMIN, None).await;
    assert!(
        v["last_error"].as_str().unwrap().contains("public address"),
        "{v}"
    );
    assert!(v["error_since"].is_string() && v["waiting"].as_i64() > Some(0));
}
