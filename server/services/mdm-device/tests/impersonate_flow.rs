// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signing in as another console account (docs/design/role-based-access-control-for-admins.md,
//! "Build spec: signing in as another account"): only an Owner's or Admin's own session starts one (an
//! Admin's not for Owners and Admins), it has the other account's rights and nothing of its sign-in, the audit log names the person and the account,
//! and it ends with either account. Also "don't ask me again" for setting up a second step.

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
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
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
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

async fn password_step(app: &Router, name: &str) -> Value {
    let (s, l) = call(
        app,
        Method::POST,
        "/auth/login",
        None,
        Some(json!({"username": name, "password": PW})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    l
}

async fn skip(app: &Router, l: &Value, again: bool) -> (StatusCode, Value) {
    let mut b = json!({"challenge": l["challenge"], "kind": "skip", "code": ""});
    if again {
        b["dont_ask_again"] = json!(true);
    }
    call(app, Method::POST, "/auth/login/verify", None, Some(b)).await
}

async fn sign_in(app: &Router, name: &str) -> String {
    let l = password_step(app, name).await;
    let (s, v) = skip(app, &l, false).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["token"].as_str().unwrap().into()
}

async fn start(app: &Router, own: &str, id: &str) -> String {
    let (s, v) = post(
        app,
        &format!("/users/{id}/impersonate"),
        own,
        json!({"reason": "ticket 7"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().unwrap().into()
}

async fn alive(app: &Router, token: &str) -> bool {
    get(app, "/me", token).await.0 == StatusCode::OK
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn sign_in_as_another_account(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    set(&app, "auth.require_second_factor", json!(false)).await;
    let (s, g) = post(&app, "/device-groups", ADMIN, json!({"name": "Site A"})).await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let ana_id = account(&app, "ana", "owner", None).await;
    let ben_id = account(&app, "ben", "helpdesk", Some(vec![g["id"].clone()])).await;
    let carla_id = account(&app, "carla", "owner", None).await;
    let adam_id = account(&app, "adam", "admin", None).await;
    let alma_id = account(&app, "alma", "admin", None).await;
    account(&app, "hugo", "helpdesk", None).await;
    let ana = sign_in(&app, "ana").await;
    let adam = sign_in(&app, "adam").await;
    let as_ben = format!("/users/{ben_id}/impersonate");

    // Owners and Admins only, with their own session, and never as themselves.
    let hugo = sign_in(&app, "hugo").await;
    refused(&post(&app, &as_ben, &hugo, json!({})).await, "forbidden");
    refused(
        &get(&app, "/impersonation/accounts", &hugo).await,
        "forbidden",
    );
    refused(
        &post(&app, &as_ben, ADMIN, json!({})).await,
        "session_required",
    );
    let (s, _) = post(
        &app,
        &format!("/users/{ana_id}/impersonate"),
        &ana,
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // An Admin: every account but Owners' and other Admins', and the list says the same.
    for id in [&ana_id, &alma_id] {
        refused(
            &post(&app, &format!("/users/{id}/impersonate"), &adam, json!({})).await,
            "role",
        );
    }
    let names = |v: &Value| -> Vec<String> {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["username"].as_str().unwrap().to_string())
            .collect()
    };
    let (_, l) = get(&app, "/impersonation/accounts", &adam).await;
    assert_eq!(names(&l), ["ben", "hugo"]);
    let (_, l) = get(&app, "/impersonation/accounts", &ana).await;
    assert_eq!(names(&l), ["adam", "alma", "ben", "carla", "hugo"]);
    let t = start(&app, &adam, &ben_id).await;
    let (_, me) = get(&app, "/me", &t).await;
    assert_eq!(
        (&me["actor"], &me["role"]),
        (&json!("user:adam"), &json!("helpdesk"))
    );
    let (s, _) = call(&app, Method::DELETE, "/me/impersonation", Some(&t), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // An Owner as an Admin can't go on from there, and finds nobody to go on to.
    let t = start(&app, &ana, &adam_id).await;
    refused(&post(&app, &as_ben, &t, json!({})).await, "impersonating");
    let (_, l) = get(&app, "/impersonation/accounts", &t).await;
    assert!(names(&l).is_empty());
    call(&app, Method::DELETE, "/me/impersonation", Some(&t), None).await;

    // The session has ben's rights and says so; the person stays ana.
    let t = start(&app, &ana, &ben_id).await;
    let (_, me) = get(&app, "/me", &t).await;
    assert_eq!(me["actor"], "user:ana");
    assert_eq!(me["role"], "helpdesk");
    assert_eq!(me["device_groups"], json!([g["id"]]));
    assert_eq!(me["impersonating"]["username"], "ben");
    let (_, own) = get(&app, "/me", &ana).await;
    assert_eq!(own["impersonating"], Value::Null);
    assert_eq!(own["role"], "owner");
    refused(&get(&app, "/users", &t).await, "forbidden");
    let minutes: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM expires_at - now())::float8 / 60
           FROM admin_sessions WHERE impersonated_user_id IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((59.0..=60.0).contains(&minutes), "{minutes}");

    // Nobody's second steps from here.
    refused(&get(&app, "/me/factors", &t).await, "impersonating");
    refused(
        &post(&app, "/me/factors", &t, json!({"kind": "totp"})).await,
        "impersonating",
    );

    // As another Owner: an Owner's view, but no accounts, tokens, roles or further hops.
    let c = start(&app, &ana, &carla_id).await;
    assert_eq!(get(&app, "/users", &c).await.0, StatusCode::OK);
    for (uri, b) in [
        (
            format!("/users/{carla_id}/reset"),
            json!({"password": "another password"}),
        ),
        (as_ben.clone(), json!({})),
        (
            "/api-tokens".into(),
            json!({"name": "x", "role": "owner", "ttl_days": 1}),
        ),
        (
            "/roles".into(),
            json!({"name": "x", "permissions": ["device.view"]}),
        ),
    ] {
        refused(&post(&app, &uri, &c, b).await, "impersonating");
    }
    // What is done names the person and the account.
    let (s, v) = post(&app, "/device-groups", &c, json!({"name": "Site B"})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // Returning ends that session only.
    let (s, _) = call(&app, Method::DELETE, "/me/impersonation", Some(&c), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(!alive(&app, &c).await);
    assert!(alive(&app, &ana).await);
    let (s, _) = call(&app, Method::DELETE, "/me/impersonation", Some(&ana), None).await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (_, a) = get(&app, "/audit?limit=200", ADMIN).await;
    assert_eq!(a["chain_ok"], true);
    let find = |action: &str| {
        a["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["action"] == action)
            .unwrap_or_else(|| panic!("no {action}"))
            .clone()
    };
    let e = find("admin.impersonate_start");
    assert_eq!(e["actor"], "user:ana");
    assert_eq!(e["target"], format!("user:{carla_id}"));
    assert_eq!(e["detail"]["reason"], "ticket 7");
    assert_eq!(e["detail"].get("acting_as"), None);
    let e = find("device_group.create");
    assert_eq!(e["actor"], "user:ana");
    assert_eq!(e["detail"]["acting_as"], "user:carla");
    assert_eq!(find("admin.impersonate_end")["detail"]["username"], "carla");

    // A change of ben's role, or disabling ben, ends it; a disabled account can't be used.
    let patch = |b: Value| {
        let (app, uri) = (app.clone(), format!("/users/{ben_id}"));
        async move { call(&app, Method::PATCH, &uri, Some(ADMIN), Some(b)).await }
    };
    assert_eq!(patch(json!({"role": "auditor"})).await.0, StatusCode::OK);
    assert!(!alive(&app, &t).await);
    let t = start(&app, &ana, &ben_id).await;
    let reset = format!("/users/{ben_id}/reset");
    post(&app, &reset, ADMIN, json!({"disabled": true})).await;
    assert!(!alive(&app, &t).await);
    assert_eq!(
        post(&app, &as_ben, &ana, json!({})).await.0,
        StatusCode::CONFLICT
    );
    post(&app, &reset, ADMIN, json!({"disabled": false})).await;

    // Signing out there signs the person out; so does ending the person's own session.
    let t = start(&app, &ana, &ben_id).await;
    post(&app, "/auth/logout", &t, json!({})).await;
    assert!(!alive(&app, &t).await);
    assert!(!alive(&app, &ana).await);
    let ana = sign_in(&app, "ana").await;
    let t = start(&app, &ana, &ben_id).await;
    post(&app, "/auth/logout", &ana, json!({})).await;
    assert!(!alive(&app, &t).await);

    // An Owner limited to device groups can't take on an account that reaches more.
    account(&app, "olga", "owner", Some(vec![g["id"].clone()])).await;
    let olga = sign_in(&app, "olga").await;
    refused(
        &post(
            &app,
            &format!("/users/{carla_id}/impersonate"),
            &olga,
            json!({}),
        )
        .await,
        "scope",
    );
    start(&app, &olga, &ben_id).await;

    // 0 turns it off.
    set(&app, "auth.impersonation_minutes", json!(0)).await;
    refused(
        &post(&app, &as_ben, &olga, json!({})).await,
        "impersonation_off",
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn second_step_prompt_stays_away(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (_pool, app) = server(opts, connect).await;
    set(&app, "auth.require_second_factor", json!(false)).await;
    let id = account(&app, "ana", "owner", None).await;

    // Skipping once asks again next time; "don't ask again" holds for later sign-ins.
    sign_in(&app, "ana").await;
    let l = password_step(&app, "ana").await;
    assert_eq!(l["skip_allowed"], true);
    assert_eq!(l["skip_remembered"], false);
    assert_eq!(skip(&app, &l, true).await.0, StatusCode::OK);
    let l = password_step(&app, "ana").await;
    assert_eq!(l["skip_remembered"], true);
    assert_eq!(skip(&app, &l, false).await.0, StatusCode::OK);

    // A server that requires a second step asks whatever was chosen, and refuses the skip.
    set(&app, "auth.require_second_factor", json!(true)).await;
    let l = password_step(&app, "ana").await;
    assert_eq!(l["skip_allowed"], false);
    assert_eq!(l["skip_remembered"], false);
    assert!(l["enroll"]["secret"].is_string());
    refused(&skip(&app, &l, true).await, "second_factor_required");
    set(&app, "auth.require_second_factor", json!(false)).await;

    // A reset account starts over.
    let (s, v) = post(
        &app,
        &format!("/users/{id}/reset"),
        ADMIN,
        json!({"password": PW}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(password_step(&app, "ana").await["skip_remembered"], false);
}
