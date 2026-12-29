// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A second admin for changes of roles and accounts (setting `roles.two_admin`;
//! docs/design/role-based-access-control-for-admins.md, "Build spec: a second admin for roles"):
//! off, nothing changes; on, whatever gives somebody more waits for a different Owner and is done
//! once, as asked for; taking rights away never waits; one person has no way around it, and the
//! only Owner there is can always turn it off.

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
type Reply = (StatusCode, Value);

async fn call(app: &Router, m: Method, path: &str, bearer: &str, body: Option<Value>) -> Reply {
    let mut r = Request::builder().method(m).uri(format!("/api/v1{path}"));
    if !bearer.is_empty() {
        r = r.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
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

async fn post(app: &Router, path: &str, who: &str, body: Value) -> Reply {
    call(app, Method::POST, path, who, Some(body)).await
}

async fn patch(app: &Router, path: &str, who: &str, body: Value) -> Reply {
    call(app, Method::PATCH, path, who, Some(body)).await
}

async fn get(app: &Router, path: &str) -> Value {
    let (s, v) = call(app, Method::GET, path, ADMIN, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

async fn set(app: &Router, who: &str, values: Value) -> Reply {
    patch(app, "/settings", who, json!({ "values": values })).await
}

fn ok(r: Reply) -> Value {
    assert!(r.0.is_success() && r.0 != StatusCode::ACCEPTED, "{r:?}");
    r.1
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
    ok(set(&app, ADMIN, json!({"auth.require_second_factor": false})).await);
    (pool, app)
}

async fn login(app: &Router, name: &str, password: &str) -> Reply {
    let body = json!({"username": name, "password": password});
    let (s, l) = post(app, "/auth/login", "", body).await;
    if s != StatusCode::OK {
        return (s, l);
    }
    let body = json!({"challenge": l["challenge"], "kind": "skip", "code": ""});
    post(app, "/auth/login/verify", "", body).await
}

/// An account made before the setting is on, signed in: its ID and session.
async fn account(app: &Router, name: &str, role: &str) -> (String, String) {
    let body = json!({"username": name, "role": role, "password": PW});
    let u = ok(post(app, "/users", ADMIN, body).await);
    let v = ok(login(app, name, PW).await);
    (
        u["id"].as_str().unwrap().into(),
        v["token"].as_str().unwrap().into(),
    )
}

/// Two Owners, `ana` and `ben`, and the setting on.
async fn two_owners(app: &Router) -> [(String, String); 2] {
    let ana = account(app, "ana", "owner").await;
    let ben = account(app, "ben", "owner").await;
    ok(set(app, &ana.1, json!({"roles.two_admin": true})).await);
    [ana, ben]
}

/// A held change: `202`, waiting. Returns the request.
fn held(r: Reply) -> Value {
    assert_eq!(r.0, StatusCode::ACCEPTED, "{}", r.1);
    let q = r.1["request"].clone();
    assert_eq!(q["status"], "pending", "{q}");
    q
}

async fn approve(app: &Router, who: &str, q: &Value) -> Reply {
    let path = format!("/role-requests/{}/approve", q["id"].as_str().unwrap());
    post(app, &path, who, json!({"digest": q["digest"]})).await
}

async fn deny(app: &Router, who: &str, q: &Value) -> StatusCode {
    let path = format!("/role-requests/{}/deny", q["id"].as_str().unwrap());
    post(app, &path, who, json!({})).await.0
}

/// How a request stands now.
async fn standing(app: &Router, q: &Value) -> Value {
    let all = get(app, "/role-requests").await;
    let all = all["items"].as_array().unwrap();
    all.iter().find(|r| r["id"] == q["id"]).unwrap().clone()
}

fn refused(r: &Reply, code: &str) {
    assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.1);
    assert_eq!(r.1["error"]["code"], code, "{}", r.1);
}

async fn role_of(app: &Router, name: &str) -> Option<String> {
    let all = get(app, "/users").await;
    let u = all.as_array().unwrap();
    u.iter()
        .find(|u| u["user"]["username"] == name)
        .map(|u| u["user"]["role"].as_str().unwrap().to_string())
}

async fn audit(app: &Router) -> Vec<Value> {
    let a = get(app, "/audit?limit=200").await;
    assert_eq!(a["chain_ok"], true);
    a["items"].as_array().unwrap().clone()
}

fn entry<'a>(audit: &'a [Value], action: &str) -> &'a Value {
    audit
        .iter()
        .find(|e| e["action"] == action)
        .unwrap_or_else(|| panic!("no {action} in the audit log"))
}

async fn held_left(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM role_requests WHERE held IS NOT NULL")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_role_waits_for_a_second_owner(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (_, app) = server(opts, connect).await;
    let (_, ana) = account(&app, "ana", "owner").await;
    let on = json!({"roles.two_admin": true});
    let (s, e) = set(&app, &ana, on.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "one Owner is not enough: {e}");
    let (ben_id, ben) = account(&app, "ben", "owner").await;

    // Off: as ever.
    let techs = json!({"name": "Techs", "permissions": ["device.view"]});
    let (s, r) = post(&app, "/roles", &ana, techs).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    ok(set(&app, &ana, on).await);

    // On: it waits, nothing has changed, and the same change waits once.
    let more = json!({"permissions": ["device.view", "device.wipe"]});
    let uri = "/roles/custom:techs";
    let q = held(patch(&app, uri, &ana, more.clone()).await);
    assert_eq!(
        (&q["operation"], &q["requested_by"], &q["target"]),
        (
            &json!("update_role"),
            &json!("user:ana"),
            &json!("role:custom:techs")
        )
    );
    let words = q["summary"].as_array().unwrap();
    assert!(words.contains(&json!({"name": "added", "value": ["device.wipe"]})));
    assert_eq!(get(&app, uri).await["version"], 1);
    assert_eq!(
        held(patch(&app, uri, &ana, more.clone()).await)["id"],
        q["id"]
    );
    let home = get(&app, "/dashboard").await;
    let tiles = home["approvals"].as_array().unwrap();
    assert!(
        tiles
            .iter()
            .any(|a| a["kind"] == "roles" && a["waiting"] == 1),
        "{home}"
    );
    // A role saved as it is needs nobody.
    ok(patch(&app, uri, &ana, json!({"name": "Techs"})).await);
    // What can't be done is refused now, not after an approval.
    let (s, _) = patch(&app, uri, &ana, json!({"permissions": ["role.manage"]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Neither the asker, nor the asker with another account's rights, nor a token approves it.
    refused(&approve(&app, &ana, &q).await, "second_admin_required");
    let path = format!("/users/{ben_id}/impersonate");
    let (s, v) = post(&app, &path, &ana, json!({"reason": "test"})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let as_ben = v["token"].as_str().unwrap();
    assert_eq!(approve(&app, as_ben, &q).await.0, StatusCode::FORBIDDEN);
    refused(&approve(&app, ADMIN, &q).await, "session_required");
    let other = json!({"name": "Others", "permissions": ["device.view"]});
    refused(
        &post(&app, "/roles", ADMIN, other).await,
        "session_required",
    );
    // The approval names what the approver looked at.
    let path = format!("/role-requests/{}/approve", q["id"].as_str().unwrap());
    let (s, _) = post(&app, &path, &ben, json!({"digest": "0".repeat(64)})).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(standing(&app, &q).await["status"], "pending");

    // Another Owner does; once.
    let r = ok(approve(&app, &ben, &q).await);
    assert_eq!(
        (&r["status"], &r["decided_by"]),
        (&json!("done"), &json!("user:ben"))
    );
    let now = get(&app, uri).await;
    assert_eq!(now["permissions"], json!(["device.view", "device.wipe"]));
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::CONFLICT);
    let log = audit(&app).await;
    assert_eq!(entry(&log, "role_request.create")["actor"], "user:ana");
    assert_eq!(entry(&log, "role_request.approve")["actor"], "user:ben");
    let made = entry(&log, "role.update");
    assert_eq!(made["actor"], "user:ben");
    assert_eq!(made["detail"]["requested_by"], "user:ana");
    assert_eq!(made["detail"]["request_id"], q["id"]);

    // The role changed since it was asked for: the second request is closed, not applied.
    let a = held(patch(&app, uri, &ana, json!({"permissions": ["device.view"]})).await);
    let b = held(patch(&app, uri, &ben, json!({"name": "Field techs"})).await);
    ok(approve(&app, &ben, &a).await);
    assert_eq!(approve(&app, &ana, &b).await.0, StatusCode::CONFLICT);
    assert_eq!(standing(&app, &b).await["status"], "stale");
    assert_eq!(get(&app, uri).await["name"], "Techs");

    // Denied, withdrawn; deleting and creating wait too.
    let d = held(call(&app, Method::DELETE, uri, &ana, None).await);
    assert_eq!(deny(&app, &ben, &d).await, StatusCode::NO_CONTENT);
    assert_eq!(standing(&app, &d).await["status"], "denied");
    let d = held(call(&app, Method::DELETE, uri, &ana, None).await);
    assert_eq!(deny(&app, &ana, &d).await, StatusCode::NO_CONTENT);
    assert_eq!(standing(&app, &d).await["status"], "withdrawn");
    let d = held(call(&app, Method::DELETE, uri, &ana, None).await);
    ok(approve(&app, &ben, &d).await);
    let new = json!({"name": "New", "permissions": ["device.view"]});
    let c = held(post(&app, "/roles", &ana, new).await);
    ok(approve(&app, &ben, &c).await);
    let all = get(&app, "/roles").await;
    let keys: Vec<&str> = all
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["key"].as_str())
        .collect();
    assert!(keys.contains(&"custom:new") && !keys.contains(&"custom:techs"));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn more_rights_wait_and_fewer_do_not(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    let (cy_id, _) = account(&app, "cy", "helpdesk").await;
    let [(ana_id, ana), (ben_id, ben)] = two_owners(&app).await;

    // A new account can't sign in before the approval; its password is kept only hashed.
    let dee = json!({"username": "dee", "role": "admin", "password": PW});
    let q = held(post(&app, "/users", &ana, dee.clone()).await);
    assert!(!q.to_string().contains(PW) && !q.to_string().contains("a2id"));
    assert_eq!(login(&app, "dee", PW).await.0, StatusCode::FORBIDDEN);
    // Asked again it would have another hash, and only one of them could work.
    let again = post(&app, "/users", &ana, dee).await;
    assert_eq!(again.0, StatusCode::CONFLICT, "{}", again.1);
    ok(approve(&app, &ben, &q).await);
    ok(login(&app, "dee", PW).await);
    assert_eq!(held_left(&pool).await, 0);

    // A stronger role waits; a weaker one, a narrower scope and disabling don't.
    let cy_uri = format!("/users/{cy_id}");
    let q = held(patch(&app, &cy_uri, &ana, json!({"role": "owner"})).await);
    assert_eq!(role_of(&app, "cy").await.unwrap(), "helpdesk");
    let g = ok(post(&app, "/device-groups", &ana, json!({"name": "Site A"})).await);
    ok(patch(&app, &cy_uri, &ana, json!({"device_group_ids": [g["id"]]})).await);
    // The account is not what the approver saw any more.
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::CONFLICT);
    assert_eq!(standing(&app, &q).await["status"], "stale");
    let wider = held(patch(&app, &cy_uri, &ana, json!({"device_group_ids": null})).await);
    ok(approve(&app, &ben, &wider).await);
    // Read-only sees enrollment and sites, which Helpdesk doesn't: a right gained waits.
    let q = held(patch(&app, &cy_uri, &ana, json!({"role": "read_only"})).await);
    assert_eq!(deny(&app, &ben, &q).await, StatusCode::NO_CONTENT);
    let q = held(patch(&app, &cy_uri, &ana, json!({"role": "admin"})).await);
    ok(approve(&app, &ben, &q).await);
    ok(patch(
        &app,
        &cy_uri,
        &ana,
        json!({"role": "helpdesk", "display": "Cy"}),
    )
    .await);
    assert_eq!(role_of(&app, "cy").await.unwrap(), "helpdesk");
    let reset = format!("{cy_uri}/reset");
    ok(post(&app, &reset, &ana, json!({"disabled": true})).await);
    let q = held(post(&app, &reset, &ana, json!({"disabled": false})).await);
    assert_eq!(login(&app, "cy", PW).await.0, StatusCode::FORBIDDEN);
    ok(approve(&app, &ben, &q).await);
    ok(login(&app, "cy", PW).await);
    // A forgotten password of a lesser account is one person's work, another Owner's isn't.
    ok(post(&app, &reset, &ana, json!({"password": PW})).await);
    let ben_reset = format!("/users/{ben_id}/reset");
    let q = held(
        post(
            &app,
            &ben_reset,
            &ana,
            json!({"password": "another long password"}),
        )
        .await,
    );
    assert_eq!(deny(&app, &ben, &q).await, StatusCode::NO_CONTENT);
    ok(login(&app, "ben", PW).await);
    // Somebody without the right doesn't even see the requests.
    let cy = ok(login(&app, "cy", PW).await);
    let cy = cy["token"].as_str().unwrap();
    let (s, _) = call(&app, Method::GET, "/role-requests", cy, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // A token's secret is shown at once and works from the approval on.
    let body = json!({"name": "ci", "role": "auditor"});
    let r = post(&app, "/api-tokens", &ana, body).await;
    let secret = r.1["token"].as_str().unwrap().to_string();
    let q = held(r);
    let me = |t: String| {
        let app = app.clone();
        async move { call(&app, Method::GET, "/me", &t, None).await.0 }
    };
    assert_eq!(me(secret.clone()).await, StatusCode::UNAUTHORIZED);
    ok(approve(&app, &ben, &q).await);
    assert_eq!(me(secret).await, StatusCode::OK);

    // An import shows its first passwords at once; a dry run asks nobody.
    let users =
        json!([{"username": "eve", "role": "auditor"}, {"username": "cy", "role": "auditor"}]);
    let dry = json!({"users": users, "dry_run": true});
    assert_eq!(
        ok(post(&app, "/users/import", &ana, dry).await)["created"],
        1
    );
    let r = post(&app, "/users/import", &ana, json!({"users": users})).await;
    let (row, exists) = (r.1["rows"][0].clone(), r.1["rows"][1].clone());
    assert_eq!(
        (&row["result"], &exists["result"]),
        (&json!("waiting"), &json!("exists"))
    );
    let q = held(r);
    assert_eq!(role_of(&app, "eve").await, None);
    ok(approve(&app, &ben, &q).await);
    ok(login(&app, "eve", row["password"].as_str().unwrap()).await);

    // Whose sign-ins become which role is the identity provider's configuration.
    let idp = json!({"issuer": "https://idp.example", "client_id": "c",
        "client_secret": "very-secret", "redirect_uri": "https://mdm.lan/cb",
        "role_mappings": [{"group": "g", "role": "owner"}]});
    let q = held(call(&app, Method::PUT, "/oidc", &ana, Some(idp)).await);
    assert!(!q.to_string().contains("very-secret"));
    assert_eq!(get(&app, "/oidc").await["provider"], Value::Null);
    ok(approve(&app, &ben, &q).await);
    assert_eq!(get(&app, "/oidc").await["provider"]["client_id"], "c");

    // Whoever asked and is no Owner any more has asked for nothing.
    let q = held(patch(&app, &cy_uri, &ben, json!({"role": "admin"})).await);
    let ben_uri = format!("/users/{ben_id}");
    ok(patch(&app, &ben_uri, &ana, json!({"role": "admin"})).await);
    assert_eq!(approve(&app, &ana, &q).await.0, StatusCode::CONFLICT);
    assert_eq!(standing(&app, &q).await["status"], "stale");
    // Now nobody could approve what ana asks for; the refusal says so.
    let (s, e) = patch(&app, &ben_uri, &ana, json!({"role": "owner"})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    // The last Owner stays one, as without the setting.
    let ana_uri = format!("/users/{ana_id}");
    let (s, _) = patch(&app, &ana_uri, &ana, json!({"role": "admin"})).await;
    assert_eq!(s, StatusCode::CONFLICT);
}

/// A waiting request keeps a new client secret under the key-encryption key of its day. Its digest
/// covers it, so it isn't moved, and the old key counts as needed until the request closes.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_waiting_secret_keeps_its_key(opts: PgPoolOptions, connect: PgConnectOptions) {
    use mdm_signer::Kek;
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let (old, new) = (Kek::generate_spec("kek-1"), Kek::generate_spec("kek-2"));
    let both = format!("{new},{old}");
    let app_with = |spec: &str| {
        let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
        mdm_api::router(st.with_kek(Kek::parse(spec).unwrap()))
    };
    let app = app_with(&old);
    ok(set(&app, ADMIN, json!({"auth.require_second_factor": false})).await);
    let [(_, ana), (_, ben)] = two_owners(&app).await;
    let idp = json!({"issuer": "https://idp.example", "client_id": "c",
        "client_secret": "very-secret", "redirect_uri": "https://mdm.lan/cb",
        "role_mappings": [{"group": "g", "role": "owner"}]});
    let q = held(call(&app, Method::PUT, "/oidc", &ana, Some(idp)).await);

    // Both keys: a round moves what it can, and the old key stays needed.
    let app = app_with(&both);
    let kek = Kek::parse(&both).unwrap();
    let run = || mdm_api::kek_rewrap::run_once(&pool, &kek, DEFAULT_TENANT_ID);
    let round = run().await.unwrap().unwrap();
    assert_eq!(round.failed_total(), 0);
    let v = get(&app, "/key-encryption").await;
    assert_eq!(v["state"], "moving", "{v}");
    assert_eq!(
        (&v["keys"][1]["kid"], &v["keys"][1]["removable"]),
        (&json!("kek-1"), &json!(false))
    );
    let waiting = json!({"kind": "role_requests", "kid": "kek-1", "items": 1, "failed": 0});
    assert!(v["items"].as_array().unwrap().contains(&waiting), "{v}");

    // Approved, the secret belongs to the provider and moves; then the old key can go.
    ok(approve(&app, &ben, &q).await);
    let round = run().await.unwrap().unwrap();
    assert_eq!(round.moved.get("identity_provider"), Some(&1));
    let v = get(&app, "/key-encryption").await;
    assert_eq!(
        (&v["state"], &v["keys"][1]["removable"]),
        (&json!("ok"), &json!(true)),
        "{v}"
    );
    let sealed: String = sqlx::query_scalar("SELECT client_secret_enc FROM identity_providers")
        .fetch_one(&pool)
        .await
        .unwrap();
    let aad = format!("oidc_client_secret:{DEFAULT_TENANT_ID}");
    let plain = Kek::parse(&new).unwrap().open(&aad, &sealed).unwrap();
    assert_eq!(plain, b"very-secret");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn it_ends_by_itself(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    let [(_, ana), (_, ben)] = two_owners(&app).await;
    let body = json!({"name": "ci", "role": "auditor"});
    let q = held(post(&app, "/api-tokens", &ana, body.clone()).await);
    sqlx::query("UPDATE role_requests SET expires_at = now() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(standing(&app, &q).await["status"], "expired");
    assert_eq!(approve(&app, &ben, &q).await.0, StatusCode::CONFLICT);
    let open = get(&app, "/role-requests?open=true").await;
    assert_eq!(open["items"], json!([]));
    // The next request (or the round every minute) closes it for good, with an audit entry.
    assert_eq!(held_left(&pool).await, 1);
    let next = held(post(&app, "/api-tokens", &ana, body).await);
    assert_ne!(next["id"], q["id"]);
    assert_eq!(held_left(&pool).await, 1);
    let log = audit(&app).await;
    let e = entry(&log, "role_request.expired");
    assert_eq!(
        (&e["actor"], &e["detail"]["requested_by"]),
        (&json!("system"), &json!("user:ana"))
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_emergency_account(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (pool, app) = server(opts, connect).await;
    let [(_, ana), (ben_id, _)] = two_owners(&app).await;
    // One person can't make it (or a new password for it) while two are the rule.
    let body =
        json!({"username": "emergency", "second_factor": {"kind": "totp", "code": "000000"}});
    let (s, e) = post(&app, "/break-glass", &ana, body.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    let body = json!({"second_factor": {"kind": "totp", "code": "000000"}});
    let (s, e) = post(&app, "/break-glass/password", &ana, body).await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");

    // Made before the setting was turned on, it brings back a way to sign in, at once and visibly.
    let mut c = pool.acquire().await.unwrap();
    let (t, hash) = (DEFAULT_TENANT_ID, mdm_api::accounts::hash_password(PW));
    let u = mdm_db::break_glass::create(&mut c, t, "emergency", "Emergency", &hash, "test")
        .await
        .unwrap();
    let token = secrets::generate_secret("mdmses");
    mdm_db::oidc::create_session(
        &mut c,
        t,
        &secrets::hash_secret(&token),
        &format!("local:{}", u.id),
        "emergency",
        "owner",
        None,
        chrono::Utc::now() + chrono::Duration::hours(1),
    )
    .await
    .unwrap();
    drop(c);
    let path = format!("/users/{ben_id}/reset");
    let new = "a new long password";
    ok(post(&app, &path, &token, json!({"password": new})).await);
    ok(login(&app, "ben", new).await);
    let all = get(&app, "/role-requests").await;
    assert_eq!(all["items"][0]["status"], "emergency");
    assert_eq!(held_left(&pool).await, 0);
    let log = audit(&app).await;
    entry(&log, "role_request.emergency");
    assert_eq!(
        entry(&log, "user.reset")["detail"]["without_second_admin"],
        true
    );
    // It makes no roles or tokens, approves nothing and can't turn the setting off.
    let role = json!({"name": "X", "permissions": ["device.view"]});
    refused(&post(&app, "/roles", &token, role).await, "break_glass");
    let token_body = json!({"name": "ci", "role": "auditor"});
    let q = held(post(&app, "/api-tokens", &ana, token_body).await);
    refused(&approve(&app, &token, &q).await, "break_glass");
    refused(
        &set(&app, &token, json!({"roles.two_admin": false})).await,
        "break_glass",
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn turning_it_off(opts: PgPoolOptions, connect: PgConnectOptions) {
    let (_, app) = server(opts, connect).await;
    let [(_, ana), (ben_id, ben)] = two_owners(&app).await;
    let off = json!({"roles.two_admin": false});

    // With another Owner there, turning it off waits for them, although settings.two_admin is off;
    // a token can't ask for it or approve it.
    refused(&set(&app, ADMIN, off.clone()).await, "session_required");
    let (s, r) = set(&app, &ana, off.clone()).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{r}");
    let path = format!(
        "/settings/requests/{}/approve",
        r["request"]["id"].as_str().unwrap()
    );
    let own = post(&app, &path, &ana, json!({})).await;
    refused(&own, "second_admin_required");
    let by_token = post(&app, &path, ADMIN, json!({})).await;
    refused(&by_token, "session_required");
    ok(post(&app, &path, &ben, json!({})).await);
    let role = json!({"name": "Techs", "permissions": ["device.view"]});
    ok(post(&app, "/roles", &ana, role).await);

    // The other Owner is gone: the only one left turns it off at once, also with two admins for
    // settings, and can't turn it on again alone.
    let both = json!({"roles.two_admin": true, "settings.two_admin": true});
    ok(set(&app, &ana, both).await);
    let path = format!("/users/{ben_id}/reset");
    ok(post(&app, &path, &ana, json!({"disabled": true})).await);
    ok(set(&app, &ana, off).await);
    let on = set(&app, &ana, json!({"roles.two_admin": true})).await;
    assert_eq!(on.0, StatusCode::CONFLICT, "{}", on.1);
    ok(post(&app, &path, &ana, json!({"disabled": false})).await);
}
