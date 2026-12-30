// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The emergency ("break-glass") Owner account (docs/design/role-based-access-control-for-admins.md,
//! "Build spec: break-glass owner account"): made with a fresh second factor, signs in without one and
//! without ever being locked, every use is a warning only a normal Owner account confirms, approvals
//! and step-up refuse it, and a replaced password, its sessions and started sign-ins end at once.

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_api::otp;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::net::SocketAddr;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const BG: &str = "/api/v1/break-glass";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder().method(m).uri(uri);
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
    // Loopback is never banned; the limit per minute still applies, as for every address.
    r.extensions_mut()
        .insert(ConnectInfo("127.0.0.1:5000".parse::<SocketAddr>().unwrap()));
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn post(app: &Router, uri: &str, bearer: Option<&str>, b: Value) -> (StatusCode, Value) {
    call(app, Method::POST, uri, bearer, Some(b)).await
}

/// An account with an authenticator app, signed in. Codes are single-use, so every step-up clears
/// the last used step first.
struct Person {
    token: String,
    secret: String,
}

impl Person {
    async fn new(app: &Router, name: &str, role: &str) -> Person {
        let pw = "correct horse battery";
        let (s, u) = post(
            app,
            "/api/v1/users",
            Some(ADMIN),
            json!({"username": name, "role": role, "password": pw}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        let (_, l) = post(
            app,
            "/api/v1/auth/login",
            None,
            json!({"username": name, "password": pw}),
        )
        .await;
        let secret = l["enroll"]["secret"].as_str().unwrap().to_string();
        let (s, v) = post(
            app,
            "/api/v1/auth/login/verify",
            None,
            json!({"challenge": l["challenge"], "kind": "totp", "code": code(&secret)}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        Person {
            token: v["token"].as_str().unwrap().into(),
            secret,
        }
    }

    async fn factor(&self, pool: &PgPool) -> Value {
        sqlx::query("UPDATE user_factors SET counter = 0 WHERE kind = 'totp'")
            .execute(pool)
            .await
            .unwrap();
        json!({"kind": "totp", "code": code(&self.secret)})
    }
}

fn code(secret: &str) -> String {
    let step = chrono::Utc::now().timestamp() / otp::TOTP_STEP;
    otp::hotp(
        &otp::base32_decode(secret).unwrap(),
        step as u64,
        otp::DIGITS,
    )
}

async fn password_step(app: &Router, password: &str) -> (StatusCode, Value) {
    post(
        app,
        "/api/v1/auth/login",
        None,
        json!({"username": "emergency", "password": password}),
    )
    .await
}

async fn sign_in(app: &Router, password: &str) -> String {
    let (s, l) = password_step(app, password).await;
    assert_eq!(s, StatusCode::OK, "{l}");
    assert_eq!(l["break_glass"], true);
    assert_eq!(l["factors"], json!([]));
    assert!(l.get("enroll").is_none(), "no second step is set up: {l}");
    let verify = json!({"challenge": l["challenge"], "kind": "break_glass", "code": ""});
    let (s, v) = post(app, "/api/v1/auth/login/verify", None, verify.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = post(app, "/api/v1/auth/login/verify", None, verify).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a started sign-in counts once");
    v["token"].as_str().unwrap().into()
}

async fn overview(app: &Router, token: &str) -> Value {
    let (s, v) = call(app, Method::GET, BG, Some(token), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

async fn server(opts: PgPoolOptions, connect: PgConnectOptions) -> (PgPool, Router) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    (pool, app)
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn emergency_account(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    let ana = Person::new(&app, "ana", "owner").await;
    let ben = Person::new(&app, "ben", "owner").await;
    let adam = Person::new(&app, "adam", "admin").await;

    // Nothing is there by itself; only Owners see it.
    let o = overview(&app, &ana.token).await;
    assert_eq!(o["account"], Value::Null);
    assert_eq!(o["bootstrap_token"], true);
    assert_eq!(
        call(&app, Method::GET, BG, Some(&adam.token), None).await.0,
        StatusCode::FORBIDDEN
    );

    // Tokens can't make it, nor can anyone without a fresh second factor.
    let body = |f: Value| json!({"username": "Emergency", "second_factor": f});
    let f = ana.factor(&pool).await;
    let (s, e) = post(&app, BG, Some(ADMIN), body(f.clone())).await;
    assert_eq!(
        (s, &e["error"]["code"]),
        (StatusCode::FORBIDDEN, &json!("session_required"))
    );
    let (s, _) = post(
        &app,
        BG,
        Some(&ana.token),
        body(json!({"kind": "totp", "code": "000000"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, sheet) = post(&app, BG, Some(&ana.token), body(f)).await;
    assert_eq!(s, StatusCode::CREATED, "{sheet}");
    assert_eq!(sheet["username"], "emergency");
    let first = sheet["password"].as_str().unwrap().to_string();
    assert_eq!(first.replace('-', "").len(), 32);
    let f = ana.factor(&pool).await;
    let (s, _) = post(
        &app,
        BG,
        Some(&ana.token),
        json!({"username": "another", "second_factor": f}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "one per tenant");

    // Wrong passwords look like any other account's and never lock it (others lock after 10).
    for _ in 0..12 {
        let (s, e) = password_step(&app, "WRONG").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(e["error"]["code"], "invalid_login");
    }

    // Typed from paper: lower case and spaces do. Second factors are required on this server
    // (the default), and this account still gets in without one.
    let emergency = sign_in(&app, &first.to_lowercase().replace('-', " ")).await;
    let (_, me) = call(&app, Method::GET, "/api/v1/me", Some(&emergency), None).await;
    assert_eq!(me["role"], "owner");
    let minutes: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM s.expires_at - now())::float8 / 60
           FROM admin_sessions s JOIN break_glass_uses b ON b.session_id = s.id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((59.0..=60.0).contains(&minutes), "{minutes}");

    // It does an Owner's work...
    let (s, _) = post(
        &app,
        "/api/v1/users",
        Some(&emergency),
        json!({"username": "carla", "role": "owner", "password": "correct horse battery"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    // ...but nothing that asks for a second factor, and it gets none of its own.
    let (s, e) = post(
        &app,
        "/api/v1/me/factors",
        Some(&emergency),
        json!({"kind": "totp"}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    let (s, e) = post(&app, "/api/v1/me/step-up", Some(&emergency), json!({})).await;
    assert_eq!(
        (s, &e["error"]["code"]),
        (StatusCode::FORBIDDEN, &json!("step_up_unavailable"))
    );
    let (s, p) = post(
        &app,
        "/api/v1/end-users",
        Some(&emergency),
        json!({"username": "dana", "display_name": "Dana Lim"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    sqlx::query(
        "INSERT INTO signin_factor_holders (id, tenant_id, end_user_id) VALUES ($1, $2, $3)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(DEFAULT_TENANT_ID)
    .bind(p["id"].as_str().unwrap().parse::<uuid::Uuid>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (s, e) = post(
        &app,
        &format!(
            "/api/v1/end-users/{}/signin-factors/reset",
            p["id"].as_str().unwrap()
        ),
        Some(&emergency),
        json!({"reason": "lost phone", "second_factor": {"kind": "totp", "code": "123456"}}),
    )
    .await;
    assert_eq!(
        (s, &e["error"]["code"]),
        (StatusCode::FORBIDDEN, &json!("step_up_unavailable"))
    );

    // Every Owner sees the use, with its address; the account itself can't confirm it, and neither
    // can a token.
    let mut id = String::new();
    for t in [&ana.token, &ben.token, &emergency] {
        let o = overview(&app, t).await;
        let uses = o["uses"].as_array().unwrap();
        assert_eq!(uses.len(), 1, "{o}");
        assert_eq!(uses[0]["confirmed_at"], Value::Null);
        assert_eq!(uses[0]["address"], "127.0.0.1");
        assert_eq!(o["account"]["password_used"], true);
        assert_eq!(o["you"], t == &emergency);
        id = uses[0]["id"].as_str().unwrap().into();
    }
    let confirm = format!("{BG}/uses/{id}/confirm");
    let why = json!({"reason": "identity provider was down, ticket 42"});
    for t in [emergency.as_str(), ADMIN, adam.token.as_str()] {
        assert_eq!(
            post(&app, &confirm, Some(t), why.clone()).await.0,
            StatusCode::FORBIDDEN
        );
    }
    let (s, _) = post(&app, &confirm, Some(&ben.token), json!({"reason": " "})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = post(&app, &confirm, Some(&ben.token), why.clone()).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = post(&app, &confirm, Some(&ana.token), why).await;
    assert_eq!(s, StatusCode::CONFLICT, "once");
    let o = overview(&app, &ana.token).await;
    assert_eq!(o["uses"][0]["confirmed_by"], "user:ben");

    // What the session did is in the audit log by actor and time.
    let until = chrono::Utc::now() + chrono::Duration::hours(1);
    let (_, a) = call(
        &app,
        Method::GET,
        &format!(
            "/api/v1/audit?actor=user:emergency&from={}&until={}",
            o["uses"][0]["used_at"].as_str().unwrap(),
            until.format("%Y-%m-%dT%H:%M:%SZ")
        ),
        Some(&ana.token),
        None,
    )
    .await;
    let actions: Vec<&str> = a["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        ["end_user.create", "user.create", "break_glass.sign_in"],
        "{a}"
    );

    // It can't replace its own password or remove itself, and the normal account endpoints leave
    // it alone.
    let f = ana.factor(&pool).await;
    for (m, uri) in [
        (Method::POST, "/api/v1/break-glass/password"),
        (Method::DELETE, BG),
    ] {
        let (s, _) = call(
            &app,
            m,
            uri,
            Some(&emergency),
            Some(json!({"second_factor": f})),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    let (_, users) = call(&app, Method::GET, "/api/v1/users", Some(&ana.token), None).await;
    let bg = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"]["break_glass"] == true)
        .unwrap()["user"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let user = format!("/api/v1/users/{bg}");
    for (m, uri, b) in [
        (Method::PATCH, user.clone(), json!({"role": "admin"})),
        (
            Method::POST,
            format!("{user}/reset"),
            json!({"disabled": true}),
        ),
        (
            Method::POST,
            format!("{user}/reset"),
            json!({"password": "a password of mine"}),
        ),
        (Method::DELETE, user.clone(), json!({})),
    ] {
        let (s, e) = call(&app, m, &uri, Some(&ana.token), Some(b)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{e}");
    }

    // Replacing the password ends the old one, its sessions and a sign-in already started.
    let (_, started) = password_step(&app, &first).await;
    let f = ana.factor(&pool).await;
    let (s, sheet) = post(
        &app,
        "/api/v1/break-glass/password",
        Some(&ana.token),
        json!({"second_factor": f}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{sheet}");
    let second = sheet["password"].as_str().unwrap().to_string();
    assert_ne!(first, second);
    let (s, _) = call(&app, Method::GET, "/api/v1/me", Some(&emergency), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = post(
        &app,
        "/api/v1/auth/login/verify",
        None,
        json!({"challenge": started["challenge"], "kind": "break_glass", "code": ""}),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(password_step(&app, &first).await.0, StatusCode::FORBIDDEN);
    let o = overview(&app, &ana.token).await;
    assert_eq!(o["account"]["password_used"], false);
    assert_eq!(o["account"]["password_old"], false);

    // The reminder for an old password.
    sqlx::query(
        "UPDATE admin_users SET password_set_at = now() - interval '366 days' WHERE break_glass",
    )
    .execute(&pool)
    .await
    .unwrap();
    let o = overview(&app, &ana.token).await;
    assert_eq!(o["account"]["password_old"], true);

    // Single sign-on is set up but its provider can't be reached, and no other Owner can sign in.
    let (s, v) = call(
        &app,
        Method::PUT,
        "/api/v1/oidc",
        Some(&ana.token),
        Some(
            json!({"issuer": "http://127.0.0.1:9", "client_id": "mydm-console",
            "redirect_uri": "https://mdm.lan/api/v1/auth/oidc/callback", "role_mappings": []}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    sqlx::query(
        "UPDATE admin_users SET disabled_at = now() WHERE username IN ('ana', 'ben', 'carla')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let emergency = sign_in(&app, &second).await;
    let (s, _) = call(&app, Method::GET, BG, Some(&emergency), None).await;
    assert_eq!(s, StatusCode::OK);

    // Neither password is in any table.
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
          WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for t in tables {
        for p in [&first, &second] {
            let n: i64 = sqlx::query_scalar(&format!(
                "SELECT count(*) FROM \"{t}\" x WHERE x::text ILIKE '%' || $1 || '%' OR x::text ILIKE '%' || $2 || '%'"
            ))
            .bind(p)
            .bind(p.replace('-', ""))
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(n, 0, "password in {t}");
        }
    }
    assert_eq!(
        mdm_db::audit::verify_chain(&pool, DEFAULT_TENANT_ID)
            .await
            .unwrap(),
        None
    );
}

/// The emergency account never counts as the Owner who must stay, can't be a second admin, and its
/// removal keeps the record of its uses.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn approvals_last_owner_and_removal(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    let ana = Person::new(&app, "ana", "owner").await;
    let f = ana.factor(&pool).await;
    let (s, sheet) = post(
        &app,
        BG,
        Some(&ana.token),
        json!({"username": "emergency", "second_factor": f}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{sheet}");
    let emergency = sign_in(&app, sheet["password"].as_str().unwrap()).await;

    // Ana is the last normal Owner.
    let (_, users) = call(&app, Method::GET, "/api/v1/users", Some(&ana.token), None).await;
    let id = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["user"]["username"] == "ana")
        .unwrap()["user"]["id"]
        .as_str()
        .unwrap();
    let (s, e) = call(
        &app,
        Method::DELETE,
        &format!("/api/v1/users/{id}"),
        Some(&emergency),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");

    // Two-admin approval of Owner-only settings: the emergency account is no second admin.
    let put = |t: String, values: Value| {
        let app = app.clone();
        async move {
            call(
                &app,
                Method::PATCH,
                "/api/v1/settings",
                Some(&t),
                Some(json!({"values": values})),
            )
            .await
        }
    };
    let (s, v) = put(ana.token.clone(), json!({"settings.two_admin": true})).await;
    assert!(s.is_success(), "{s} {v}");
    let (s, v) = put(ana.token.clone(), json!({"auth.session_hours": 8})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let (_, r) = call(
        &app,
        Method::GET,
        "/api/v1/settings/requests",
        Some(&ana.token),
        None,
    )
    .await;
    let list = r["items"].as_array().or(r.as_array()).unwrap();
    let rid = list[0]["id"].as_str().unwrap();
    let (s, e) = post(
        &app,
        &format!("/api/v1/settings/requests/{rid}/approve"),
        Some(&emergency),
        json!({}),
    )
    .await;
    assert_eq!(
        (s, &e["error"]["code"]),
        (StatusCode::FORBIDDEN, &json!("break_glass"))
    );

    // Removed with a fresh second factor: its session ends, the unconfirmed use stays a warning,
    // and a new one can be made under the same name.
    let f = ana.factor(&pool).await;
    let (s, _) = call(
        &app,
        Method::DELETE,
        BG,
        Some(&ana.token),
        Some(json!({"second_factor": f})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, Method::GET, "/api/v1/me", Some(&emergency), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let o = overview(&app, &ana.token).await;
    assert_eq!(o["account"], Value::Null);
    assert_eq!(o["uses"][0]["username"], "emergency");
    assert_eq!(o["uses"][0]["confirmed_at"], Value::Null);
    let f = ana.factor(&pool).await;
    let (s, _) = post(
        &app,
        BG,
        Some(&ana.token),
        json!({"username": "emergency", "second_factor": f}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
}

/// The account is just a password: the Owner chooses it, the name is `emergency` by itself, and the
/// sign-in asks for the password alone.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_chosen_password(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    let ana = Person::new(&app, "ana", "owner").await;
    let alone = |p: &str| json!({"emergency": true, "password": p});
    let login = "/api/v1/auth/login";

    // No emergency account yet: answered like a wrong password.
    let (s, e) = post(&app, login, None, alone("lantern otter velvet 47")).await;
    assert_eq!(
        (s, &e["error"]["code"]),
        (StatusCode::FORBIDDEN, &json!("invalid_login"))
    );

    // A weak password is refused before the code is used, so the same code still works after it.
    let f = ana.factor(&pool).await;
    let chosen = "Lantern otter-velvet 47";
    let make = |p: &str, f: &Value| json!({"password": p, "second_factor": f});
    let (s, e) = post(&app, BG, Some(&ana.token), make("emergency 2026", &f)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    // A chosen password doesn't replace the Owner's own second factor.
    let wrong = json!({"kind": "totp", "code": "000000"});
    let (s, _) = post(&app, BG, Some(&ana.token), make(chosen, &wrong)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, sheet) = post(&app, BG, Some(&ana.token), make(chosen, &f)).await;
    assert_eq!(s, StatusCode::CREATED, "{sheet}");
    assert_eq!(sheet, json!({"username": "emergency", "password": null}));

    // The password alone signs in, however it is typed; the name still works as well.
    let (s, _) = post(&app, login, None, alone("lantern otter velvet 48")).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // An Owner's own password doesn't open it.
    let (s, _) = post(&app, login, None, alone("correct horse battery")).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, l) = post(&app, login, None, alone("LANTERN-OTTER-VELVET-47")).await;
    assert_eq!((s, &l["break_glass"]), (StatusCode::OK, &json!(true)));
    sign_in(&app, chosen).await;
    let o = overview(&app, &ana.token).await;
    assert_eq!(o["uses"].as_array().unwrap().len(), 1);

    // Replacing it needs another password; a new code each time.
    let replace = "/api/v1/break-glass/password";
    let f = ana.factor(&pool).await;
    let (s, e) = post(&app, replace, Some(&ana.token), make(chosen, &f)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    let f = ana.factor(&pool).await;
    let next = "copper meadow 19 violin";
    let (s, sheet) = post(&app, replace, Some(&ana.token), make(next, &f)).await;
    assert_eq!((s, &sheet["password"]), (StatusCode::OK, &Value::Null));
    assert_eq!(password_step(&app, chosen).await.0, StatusCode::FORBIDDEN);
    sign_in(&app, next).await;

    // The audit log says who made the password, never what it is.
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT detail::text FROM audit_log WHERE action IN
            ('break_glass.create', 'break_glass.replace_password') ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    for d in rows {
        assert!(d.contains("\"chosen\""), "{d}");
        for p in ["lantern", "copper"] {
            assert!(!d.to_lowercase().contains(p), "{d}");
        }
    }
}
