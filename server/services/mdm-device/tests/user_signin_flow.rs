// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! User sign-in on enrolled devices (PLAN.md, "User sign-in on enrolled devices and kiosk
//! hardening"): a device user with a one-time MyDM password signs in on a device whose policy has
//! `desktop.user_signin@1`, picks a new password, becomes the device's user and gets the local
//! account to create; other people, wrong passwords, lockout and the per-device limit; the console
//! sees accounts and attempts; no password reaches the audit log.
//! Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    DEFAULT_TENANT_ID,
};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

struct Lab {
    admin: Router,
    device: Router,
    root: SigningKey,
    root_kid: String,
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    call_h(app, method, uri, bearer, body, None).await
}

async fn call_h(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
    if_none_match: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    if let Some(e) = if_none_match {
        req = req.header(header::IF_NONE_MATCH, e);
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn admin(l: &Lab, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let (s, _, v) = call(&l.admin, method, uri, Some(ADMIN), body).await;
    (s, v)
}

/// The offline ceremony: fetch the draft, sign it with the root, publish.
async fn sign_and_publish_manifest(l: &Lab) -> i64 {
    let (s, draft) = admin(l, Method::GET, "/api/v1/key-manifests/draft", None).await;
    assert_eq!(s, StatusCode::OK, "{draft}");
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &l.root_kid, &l.root, &m).unwrap();
    let (s, v) = admin(
        l,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["version"].as_i64().unwrap()
}

async fn new_online_key(l: &Lab, role: &str) -> String {
    let (s, v) = admin(l, Method::POST, "/api/v1/keys", Some(json!({"role": role}))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["status"], "next");
    v["kid"].as_str().unwrap().to_string()
}

async fn setup(pool: &PgPool) -> Lab {
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let admin_app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(pool))
            .with_kek(kek)
            .with_signin_url("https://mdm.lan/"),
    );
    let root = SigningKey::from_bytes(&[9; 32]);
    let mut l = Lab {
        admin: admin_app,
        device,
        root,
        root_kid: String::new(),
    };
    let pk = mdm_core::envelope::b64(l.root.verifying_key().as_bytes());
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["status"], "active");
    l.root_kid = v["kid"].as_str().unwrap().to_string();

    let pk_kid = new_online_key(&l, "policy").await;
    let ck_kid = new_online_key(&l, "command").await;
    // A key can't be activated before a manifest announces it.
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/keys/{pk_kid}/activate"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(sign_and_publish_manifest(&l).await, 1);
    for kid in [&pk_kid, &ck_kid] {
        let (s, v) = admin(
            &l,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    l
}

async fn signin(l: &Lab, cred: &str, body: Value) -> Value {
    let (s, _, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/user-signin",
        Some(cred),
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

/// A group with a policy holding `desktop.user_signin@1` = `value`, and a device of `platform`
/// enrolled into it. Returns (device credential, device id).
async fn device_with_signin(l: &Lab, platform: &str, value: Value) -> (String, String) {
    let (_, group) = admin(
        l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": format!("G-{platform}")})),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();
    let (_, tok) = admin(
        l,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": platform, "device_group_id": gid})),
    )
    .await;
    let (s, _, e) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": tok["token"], "platform": platform, "serial": format!("S-{platform}"), "hostname": "pc1"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let cred = e["device_credential"].as_str().unwrap().to_string();
    let device_id = e["device_id"].as_str().unwrap().to_string();
    if !value.is_null() {
        let (_, p) = admin(
            l,
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name": format!("Sign-in {platform}")})),
        )
        .await;
        let pid = p["id"].as_str().unwrap().to_string();
        let (s, v) = admin(
            l,
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(json!({"settings": [{"type": "desktop.user_signin@1", "value": value}]})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let (s, v) = admin(
            l,
            Method::PUT,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
        )
        .await;
        assert!(s.is_success(), "{v}");
    }
    (cred, device_id)
}

async fn new_user(l: &Lab, username: &str, password: Option<&str>) -> String {
    let (s, u) = admin(
        l,
        Method::POST,
        "/api/v1/end-users",
        Some(json!({"username": username, "display_name": format!("{username} name")})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let id = u["id"].as_str().unwrap().to_string();
    if let Some(pw) = password {
        let (s, v) = admin(
            l,
            Method::POST,
            &format!("/api/v1/end-users/{id}/password"),
            Some(json!({"password": pw, "must_change": false})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    id
}

#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn user_signs_in_and_gets_an_account(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    // A device whose policy doesn't have sign-in: refused.
    let (other_cred, _) = device_with_signin(&l, "windows", Value::Null).await;
    let (cred, device_id) = device_with_signin(&l, "linux", json!({"who": "assigned_only"})).await;

    let jid = new_user(&l, "Jane.Doe@corp.example", None).await;
    let bid = new_user(&l, "bob", None).await;
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/end-users/{jid}/password"),
        Some(json!({"generate": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let one_time = v["password"].as_str().unwrap().to_string();
    assert!(one_time.len() >= 16 && v["must_change"] == true);
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/end-users/{bid}/password"),
        Some(json!({"password": "short"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/end-users/{bid}/password"),
        Some(json!({"password": "bobs-password-1", "must_change": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, st) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/end-users/{bid}/password"),
        None,
    )
    .await;
    assert_eq!(st["has_password"], true);
    assert_eq!(st["must_change"], false);
    assert!(st.get("password_hash").is_none());

    let r = signin(
        &l,
        &other_cred,
        json!({"username": "bob", "password": "bobs-password-1"}),
    )
    .await;
    assert_eq!(r["result"], "not_allowed");

    // Unknown user and wrong password: the same answer.
    let r = signin(
        &l,
        &cred,
        json!({"username": "nobody", "password": "whatever-123"}),
    )
    .await;
    assert_eq!(r["result"], "bad_credentials");
    let r = signin(
        &l,
        &cred,
        json!({"username": "jane.doe@corp.example", "password": "wrong-password"}),
    )
    .await;
    assert_eq!(r["result"], "bad_credentials");
    assert!(r.get("user").is_none());

    // Right one-time password: must change it first.
    let r = signin(
        &l,
        &cred,
        json!({"username": "JANE.DOE@corp.example", "password": one_time}),
    )
    .await;
    assert_eq!(r["result"], "must_change");
    assert_eq!(r["password_min_length"], 12);
    let r = signin(&l, &cred, json!({"username": "jane.doe@corp.example", "password": one_time, "new_password": "tooshort"})).await;
    assert_eq!(r["result"], "password_rejected");
    let r = signin(&l, &cred, json!({"username": "jane.doe@corp.example", "password": one_time, "new_password": one_time})).await;
    assert_eq!(r["result"], "password_rejected");
    let new_pw = "janes-own-password-42";
    let r = signin(
        &l,
        &cred,
        json!({"username": "jane.doe@corp.example", "password": one_time, "new_password": new_pw}),
    )
    .await;
    assert_eq!(r["result"], "ok", "{r}");
    assert_eq!(r["user"]["id"], jid.as_str());
    assert_eq!(r["user"]["display_name"], "Jane.Doe@corp.example name");
    assert_eq!(r["account"]["name"], "jane-doe");
    assert_eq!(r["account"]["account_type"], "standard");

    // The one-time password is spent; the new one works without a change.
    let r = signin(
        &l,
        &cred,
        json!({"username": "jane.doe@corp.example", "password": one_time}),
    )
    .await;
    assert_eq!(r["result"], "bad_credentials");
    let r = signin(
        &l,
        &cred,
        json!({"username": "jane.doe@corp.example", "password": new_pw}),
    )
    .await;
    assert_eq!(r["result"], "ok");

    // Jane is now the device's user, so bob may not sign in on it.
    let (_, d) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/devices/{device_id}"),
        None,
    )
    .await;
    assert_eq!(d["primary_user_id"], jid.as_str(), "{d}");
    let r = signin(
        &l,
        &cred,
        json!({"username": "bob", "password": "bobs-password-1"}),
    )
    .await;
    assert_eq!(r["result"], "not_allowed");

    // A password changed on the device follows to MyDM.
    let (s, _, r) = call(
        &l.device,
        Method::POST,
        "/device/v1/user-password",
        Some(&cred),
        Some(json!({"username": "jane.doe@corp.example", "old_password": new_pw, "new_password": "changed-on-the-pc-7"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["result"], "ok", "{r}");
    let r = signin(
        &l,
        &cred,
        json!({"username": "jane.doe@corp.example", "password": "changed-on-the-pc-7"}),
    )
    .await;
    assert_eq!(r["result"], "ok");

    // Lockout after 10 wrong passwords: even the right one is refused while it lasts.
    for _ in 0..10 {
        let r = signin(
            &l,
            &cred,
            json!({"username": "jane.doe@corp.example", "password": "not-it-at-all"}),
        )
        .await;
        assert_eq!(r["result"], "bad_credentials");
    }
    let r = signin(
        &l,
        &cred,
        json!({"username": "jane.doe@corp.example", "password": "changed-on-the-pc-7"}),
    )
    .await;
    assert_eq!(r["result"], "locked", "{r}");
    assert!(r["retry_after_secs"].as_u64().unwrap() > 0);
    // An admin setting a new password ends the lockout.
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/end-users/{jid}/password"),
        Some(json!({"password": "reset-by-helpdesk-1", "must_change": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let r = signin(
        &l,
        &cred,
        json!({"username": "jane.doe@corp.example", "password": "reset-by-helpdesk-1"}),
    )
    .await;
    assert_eq!(r["result"], "ok");

    // The console sees the account and the attempts.
    let (s, v) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/devices/{device_id}/user-signin"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(v["accounts"][0]["account_name"], "jane-doe");
    assert!(v["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["result"] == "locked"));

    // Per-device limit: 20 failures an hour (any username), then the device must wait.
    for i in 0..6 {
        signin(
            &l,
            &cred,
            json!({"username": format!("guess{i}"), "password": "x-y-z-123"}),
        )
        .await;
    }
    let r = signin(
        &l,
        &cred,
        json!({"username": "jane.doe@corp.example", "password": "reset-by-helpdesk-1"}),
    )
    .await;
    assert_eq!(r["result"], "locked", "{r}");
    assert_eq!(r["retry_after_secs"], 3600);

    // No password anywhere in the audit log; every step audited.
    let audit: Vec<String> = sqlx::query_scalar("SELECT detail::text FROM audit_log")
        .fetch_all(&pool)
        .await
        .unwrap();
    for pw in [
        one_time.as_str(),
        new_pw,
        "changed-on-the-pc-7",
        "reset-by-helpdesk-1",
        "bobs-password-1",
        "wrong-password",
    ] {
        assert!(
            !audit.iter().any(|a| a.contains(pw)),
            "{pw} in the audit log"
        );
    }
    let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log")
        .fetch_all(&pool)
        .await
        .unwrap();
    for a in [
        "end_user.password_set",
        "device.user_signin",
        "device.user_signin_failed",
        "device.assign_user",
        "end_user.locked",
        "end_user.password_changed",
    ] {
        assert!(actions.iter().any(|x| x == a), "{a} not audited");
    }
}

#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn shared_device_lets_any_user_in(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (cred, device_id) = device_with_signin(
        &l,
        "windows",
        json!({"who": "any_user", "account_type": "administrator", "name_prefix": "u-"}),
    )
    .await;
    for name in ["ann", "ben"] {
        let pw = format!("{name}-password-12");
        new_user(&l, name, Some(&pw)).await;
        let r = signin(&l, &cred, json!({"username": name, "password": pw})).await;
        assert_eq!(r["result"], "ok", "{r}");
        assert_eq!(r["account"]["name"], format!("u-{name}"));
        assert_eq!(r["account"]["account_type"], "administrator");
    }
    // The remote kiosk pause: minutes checked, then a signed command for the device.
    for bad in [
        json!({}),
        json!({"minutes": 2000}),
        json!({"minutes": "30"}),
    ] {
        let (s, v) = admin(
            &l,
            Method::POST,
            &format!("/api/v1/devices/{device_id}/commands"),
            Some(json!({"type": "pause_kiosk", "params": bad})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/devices/{device_id}/commands"),
        Some(json!({"type": "pause_kiosk", "params": {"minutes": 30}})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    // A disabled user can't sign in.
    let (_, list) = admin(&l, Method::GET, "/api/v1/end-users?q=ben", None).await;
    let ben = list["items"][0]["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &l,
        Method::PATCH,
        &format!("/api/v1/end-users/{ben}"),
        Some(json!({"username": "ben", "disabled": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = signin(
        &l,
        &cred,
        json!({"username": "ben", "password": "ben-password-12"}),
    )
    .await;
    assert_eq!(r["result"], "not_allowed");
}

/// A `bind_user` request of the device, approved as if `upn` had signed in at the identity
/// provider; returns the ticket (the broker's own flow is tested in signin_broker_flow.rs).
async fn approved_ticket(l: &Lab, pool: &PgPool, cred: &str, upn: &str) -> String {
    let (s, _, made) = call(
        &l.device,
        Method::POST,
        "/device/v1/signin-requests",
        Some(cred),
        Some(json!({"purpose": "bind_user"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{made}");
    let id: uuid::Uuid = made["id"].as_str().unwrap().parse().unwrap();
    let ticket = mdm_core::secrets::generate_secret("mdmtkt");
    sqlx::query(
        "UPDATE signin_requests SET status = 'approved', idp_subject = $2, display_name = $3,
                upn = $3, email = $3, groups = ARRAY['staff'], decided_at = now(),
                ticket_hash = $4, ticket_expires_at = now() + interval '2 minutes'
          WHERE id = $1",
    )
    .bind(id)
    .bind(format!("sub-{upn}"))
    .bind(upn)
    .bind(mdm_core::secrets::hash_secret(&ticket))
    .execute(pool)
    .await
    .unwrap();
    ticket
}

async fn with_ticket(l: &Lab, cred: &str, ticket: &str) -> (StatusCode, Value) {
    let (s, _, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/user-signin/ticket",
        Some(cred),
        Some(json!({"ticket": ticket})),
    )
    .await;
    (s, v)
}

/// Work account (contract §23.8): a ticket of the device's own approved request names the local
/// account; the same rules as a password sign-in apply; the password is never sent.
#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn work_account_signs_in_with_a_ticket(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;

    // Off by default: the setting without `work_account` refuses tickets.
    let (plain, _) = device_with_signin(&l, "linux", json!({})).await;
    let t = approved_ticket(&l, &pool, &plain, "zoe@example.test").await;
    let (s, v) = with_ticket(&l, &plain, &t).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["result"], "not_allowed");

    let (cred, device_id) = device_with_signin(
        &l,
        "windows",
        json!({"work_account": true, "mydm_password": false, "name_prefix": "u-",
               "account_type": "administrator"}),
    )
    .await;
    // The MyDM password is off on this device.
    let user = new_user(&l, "pat", Some("correct horse 1")).await;
    let v = signin(
        &l,
        &cred,
        json!({"username": "pat", "password": "correct horse 1"}),
    )
    .await;
    assert_eq!(v["result"], "not_allowed", "{v}");
    let _ = user;

    // A made-up ticket and another device's ticket are refused.
    let (s, _) = with_ticket(&l, &cred, "mdmtkt_nope").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let other = approved_ticket(&l, &pool, &plain, "ana@example.test").await;
    let (s, _) = with_ticket(&l, &cred, &other).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "another device's ticket");

    let t = approved_ticket(&l, &pool, &cred, "ana@example.test").await;
    let (s, v) = with_ticket(&l, &cred, &t).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["result"], "ok", "{v}");
    assert_eq!(v["account"]["name"], "u-ana");
    assert_eq!(v["account"]["account_type"], "administrator");
    assert_eq!(v["user"]["username"], "ana@example.test");
    assert!(v["password_min_length"].as_u64().unwrap() >= 8);
    let (s, _) = with_ticket(&l, &cred, &t).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a ticket is used once");

    // Ana is the device's user now; with `assigned_only` someone else is turned away.
    let primary: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT primary_user_id FROM devices WHERE id = $1")
            .bind(device_id.parse::<uuid::Uuid>().unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        primary.map(|p| p.to_string()),
        v["user"]["id"].as_str().map(String::from)
    );
    let t = approved_ticket(&l, &pool, &cred, "bo@example.test").await;
    let (_, v) = with_ticket(&l, &cred, &t).await;
    assert_eq!(v["result"], "not_allowed", "{v}");
    assert!(v["message"].as_str().unwrap().contains("someone else"));

    // Ana again: the same account, no second device user.
    let t = approved_ticket(&l, &pool, &cred, "ana@example.test").await;
    let (_, v) = with_ticket(&l, &cred, &t).await;
    assert_eq!(v["account"]["name"], "u-ana", "{v}");
    let people: i64 =
        sqlx::query_scalar("SELECT count(*) FROM end_users WHERE upn = 'ana@example.test'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(people, 1);
    let methods: Vec<Value> = sqlx::query_scalar(
        "SELECT detail FROM audit_log WHERE action = 'device.user_signin' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(methods.len(), 2);
    assert!(methods.iter().all(|d| d["method"] == "work_account"));
}
