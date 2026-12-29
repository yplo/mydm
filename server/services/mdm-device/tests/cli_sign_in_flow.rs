// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signing in the command line from the console (docs/design/role-based-access-control-for-admins.md,
//! "Build spec: signing in the command line"): only the holder of the secret collects the session, once
//! and in time; looking at a request approves nothing; tokens, the emergency account, a session with
//! another account's rights and a command line's own session can't approve; and the session ends with
//! the account.

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::{secrets, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::net::SocketAddr;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const PW: &str = "correct horse battery";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder().method(m).uri(format!("/api/v1{uri}"));
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let mut r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    r.extensions_mut()
        .insert(ConnectInfo("127.0.0.1:5000".parse::<SocketAddr>().unwrap()));
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn post(app: &Router, uri: &str, bearer: &str, b: Value) -> (StatusCode, Value) {
    call(app, Method::POST, uri, Some(bearer), Some(b)).await
}

async fn get(app: &Router, uri: &str, bearer: &str) -> (StatusCode, Value) {
    call(app, Method::GET, uri, Some(bearer), None).await
}

fn refused(r: &(StatusCode, Value), code: &str) {
    assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.1);
    assert_eq!(r.1["error"]["code"], code, "{}", r.1);
}

async fn server(opts: PgPoolOptions, connect: PgConnectOptions) -> (PgPool, Router) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek)
            .with_console_url("https://mdm.example")
            .unwrap(),
    );
    set(&app, "auth.require_second_factor", json!(false)).await;
    (pool, app)
}

/// Change one setting as the bootstrap Owner.
async fn set(app: &Router, key: &str, value: Value) {
    let (s, v) = call(
        app,
        Method::PATCH,
        "/settings",
        Some(ADMIN),
        Some(json!({"values": {key: value}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn account(app: &Router, name: &str, role: &str, groups: Option<Vec<Value>>) -> String {
    let (s, u) = post(
        app,
        "/users",
        ADMIN,
        json!({"username": name, "role": role, "password": PW, "device_group_ids": groups}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    u["id"].as_str().unwrap().into()
}

async fn sign_in(app: &Router, name: &str) -> String {
    let (s, l) = call(
        app,
        Method::POST,
        "/auth/login",
        None,
        Some(json!({"username": name, "password": PW})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    let b = json!({"challenge": l["challenge"], "kind": "skip", "code": ""});
    let (s, v) = call(app, Method::POST, "/auth/login/verify", None, Some(b)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["token"].as_str().unwrap().into()
}

async fn alive(app: &Router, token: &str) -> bool {
    get(app, "/me", token).await.0 == StatusCode::OK
}

/// A command line that asks to be signed in.
struct Cli {
    id: Value,
    code: String,
    verifier: String,
}

impl Cli {
    async fn start(app: &Router) -> Cli {
        let verifier = secrets::generate_secret("mdmcli");
        let (s, v) = call(
            app,
            Method::POST,
            "/auth/command-line",
            None,
            Some(json!({
                "verifier_sha256": secrets::sha256_hex(verifier.as_bytes()),
                "hostname": "ana-laptop\u{1b}[2J",
                "system": "linux x86_64",
            })),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        assert_eq!(v["console_url"], "https://mdm.example");
        Cli {
            id: v["id"].clone(),
            code: v["code"].as_str().unwrap().into(),
            verifier,
        }
    }

    async fn collect_with(&self, app: &Router, verifier: &str) -> (StatusCode, Value) {
        call(
            app,
            Method::POST,
            "/auth/command-line/token",
            None,
            Some(json!({"id": self.id, "verifier": verifier})),
        )
        .await
    }

    async fn collect(&self, app: &Router) -> Value {
        let (s, v) = self.collect_with(app, &self.verifier).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["token"].is_string(), v["status"] == "approved", "{v}");
        v
    }

    fn uri(&self) -> String {
        format!("/me/command-line/requests/{}", self.code)
    }

    async fn decide(&self, app: &Router, bearer: &str, approve: bool) -> (StatusCode, Value) {
        post(app, &self.uri(), bearer, json!({"approve": approve})).await
    }

    /// Approved by `bearer` and collected.
    async fn signed_in(app: &Router, bearer: &str) -> String {
        let c = Cli::start(app).await;
        let (s, v) = c.decide(app, bearer, true).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
        c.collect(app).await["token"].as_str().unwrap().into()
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn approved_in_the_console(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    let (s, g) = post(&app, "/device-groups", ADMIN, json!({"name": "Site A"})).await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let ben_id = account(&app, "ben", "helpdesk", Some(vec![g["id"].clone()])).await;
    let ben = sign_in(&app, "ben").await;

    // Opening the page approves nothing, whoever opens it.
    let c = Cli::start(&app).await;
    let (s, r) = get(&app, &c.uri(), &ben).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["code"], json!(c.code));
    assert_eq!(r["hostname"], "ana-laptop[2J");
    assert_eq!(r["same_address"], true);
    assert_eq!(r["session_hours"], 12);
    assert_eq!(r.get("id"), None);
    assert_eq!(c.collect(&app).await["status"], "pending");

    // Approved: still only for the holder of the secret, and a wrong one spoils nothing.
    assert_eq!(c.decide(&app, &ben, true).await.0, StatusCode::NO_CONTENT);
    let hash = secrets::sha256_hex(c.verifier.as_bytes());
    for wrong in ["mdmcli_00", hash.as_str(), c.code.as_str(), ""] {
        let (s, v) = c.collect_with(&app, wrong).await;
        assert_eq!((s, v), (StatusCode::NOT_FOUND, Value::Null));
    }
    let v = c.collect(&app).await;
    assert_eq!(v["status"], "approved");
    let t = v["token"].as_str().unwrap().to_string();
    // Once.
    assert_eq!(c.collect(&app).await["status"], "used");
    assert_eq!(c.decide(&app, &ben, true).await.0, StatusCode::NOT_FOUND);

    // It is ben's own role and device groups, for the length of a console session.
    let (_, me) = get(&app, "/me", &t).await;
    assert_eq!(me["actor"], "user:ben");
    assert_eq!(me["role"], "helpdesk");
    assert_eq!(me["device_groups"], json!([g["id"]]));
    let hours: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM s.expires_at - now())::float8 / 3600
           FROM admin_sessions s JOIN cli_sign_ins r ON r.session_id = s.id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((11.9..=12.0).contains(&hours), "{hours}");

    // Listed for ben only, who can end it; the console session goes on.
    let (_, l) = get(&app, "/me/command-line", &ben).await;
    assert_eq!(l["items"].as_array().unwrap().len(), 1, "{l}");
    let id = l["items"][0]["id"].as_str().unwrap().to_string();
    account(&app, "ana", "owner", None).await;
    let ana = sign_in(&app, "ana").await;
    let (_, none) = get(&app, "/me/command-line", &ana).await;
    assert_eq!(none["items"], json!([]));
    let end = format!("/me/command-line/sessions/{id}");
    let (s, _) = call(&app, Method::DELETE, &end, Some(&ana), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, Method::DELETE, &end, Some(&ben), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(!alive(&app, &t).await);
    assert!(alive(&app, &ben).await);

    // Signing out on the command line ends its own session only.
    let t = Cli::signed_in(&app, &ben).await;
    post(&app, "/auth/logout", &t, json!({})).await;
    assert!(!alive(&app, &t).await);
    assert!(alive(&app, &ben).await);

    // Disabling the account ends it too.
    let t = Cli::signed_in(&app, &ben).await;
    let reset = format!("/users/{ben_id}/reset");
    post(&app, &reset, ADMIN, json!({"disabled": true})).await;
    assert!(!alive(&app, &t).await);

    let (_, a) = get(&app, "/audit?limit=200", ADMIN).await;
    assert_eq!(a["chain_ok"], true);
    let items = a["items"].as_array().unwrap();
    let find = |action: &str, method: Option<&str>| {
        items
            .iter()
            .find(|e| {
                e["action"] == action && method.is_none_or(|m| e["detail"]["method"] == json!(m))
            })
            .unwrap_or_else(|| panic!("no {action}"))
            .clone()
    };
    let e = find("cli_sign_in.approved", None);
    assert_eq!(e["actor"], "user:ben");
    assert_eq!(e["detail"]["hostname"], "ana-laptop[2J");
    assert_eq!(e["detail"]["address"], "127.0.0.1");
    let e = find("admin.sign_in", Some("command_line"));
    assert_eq!(e["actor"], "user:ben");
    find("cli_sign_in.ended", None);
    // Neither the secret nor the code is written down there.
    let text = a.to_string();
    assert!(!text.contains(&c.verifier) && !text.contains(&hash) && !text.contains(&c.code));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn denied_or_too_late(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    account(&app, "ana", "owner", None).await;
    let ana = sign_in(&app, "ana").await;
    let past = || {
        sqlx::query("UPDATE cli_sign_ins SET expires_at = now() - interval '1 second'")
            .execute(&pool)
    };

    // Denied, for good.
    let c = Cli::start(&app).await;
    assert_eq!(c.decide(&app, &ana, false).await.0, StatusCode::NO_CONTENT);
    assert_eq!(c.collect(&app).await["status"], "denied");
    assert_eq!(c.decide(&app, &ana, true).await.0, StatusCode::NOT_FOUND);

    // Nobody decided in time.
    let c = Cli::start(&app).await;
    past().await.unwrap();
    assert_eq!(c.collect(&app).await["status"], "expired");
    assert_eq!(get(&app, &c.uri(), &ana).await.0, StatusCode::NOT_FOUND);
    assert_eq!(c.decide(&app, &ana, true).await.0, StatusCode::NOT_FOUND);

    // Approved, but not collected within two minutes.
    let c = Cli::start(&app).await;
    assert_eq!(c.decide(&app, &ana, true).await.0, StatusCode::NO_CONTENT);
    let left: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM expires_at - now())::float8 FROM cli_sign_ins WHERE status = 'approved'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(left <= 120.0, "{left}");
    past().await.unwrap();
    assert_eq!(c.collect(&app).await["status"], "expired");

    // Approved, but whoever approved has signed out since.
    let c = Cli::start(&app).await;
    assert_eq!(c.decide(&app, &ana, true).await.0, StatusCode::NO_CONTENT);
    post(&app, "/auth/logout", &ana, json!({})).await;
    assert_eq!(c.collect(&app).await["status"], "expired");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn who_may_not_approve(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    account(&app, "ana", "owner", None).await;
    let ben_id = account(&app, "ben", "helpdesk", None).await;
    let ana = sign_in(&app, "ana").await;
    let c = Cli::start(&app).await;

    // Nobody without a sign-in, and no token.
    let (s, _) = call(
        &app,
        Method::POST,
        &c.uri(),
        None,
        Some(json!({"approve": true})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    refused(&c.decide(&app, ADMIN, true).await, "session_required");

    // No session with another account's rights, not even to look.
    let (s, v) = post(
        &app,
        &format!("/users/{ben_id}/impersonate"),
        &ana,
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let as_ben = v["token"].as_str().unwrap();
    refused(&c.decide(&app, as_ben, true).await, "impersonating");
    refused(&get(&app, &c.uri(), as_ben).await, "impersonating");

    // Not the emergency account.
    account(&app, "emergency", "owner", None).await;
    let emergency = sign_in(&app, "emergency").await;
    sqlx::query("UPDATE admin_users SET break_glass = true WHERE username = 'emergency'")
        .execute(&pool)
        .await
        .unwrap();
    refused(&c.decide(&app, &emergency, true).await, "break_glass");

    // Not a command line, which could go on like that for ever.
    assert_eq!(c.collect(&app).await["status"], "pending");
    let t = Cli::signed_in(&app, &ana).await;
    refused(&c.decide(&app, &t, true).await, "command_line_session");
    assert_eq!(c.decide(&app, &t, false).await.0, StatusCode::NO_CONTENT);

    // Too many at once from one address, and the switch.
    for _ in 0..10 {
        Cli::start(&app).await;
    }
    let ask = json!({"verifier_sha256": secrets::sha256_hex(b"x")});
    let start = || {
        call(
            &app,
            Method::POST,
            "/auth/command-line",
            None,
            Some(ask.clone()),
        )
    };
    assert_eq!(start().await.0, StatusCode::TOO_MANY_REQUESTS);
    set(&app, "auth.command_line_sign_in", json!(false)).await;
    refused(&start().await, "command_line_sign_in_off");
    assert!(alive(&app, &t).await);
}
