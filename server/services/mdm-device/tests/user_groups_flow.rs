// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! User groups (docs/design/user-groups.md): policies that follow a person to their devices.
//! What a device syncs, what the console says it should hold and who may change it agree for a
//! device in one device group and two user groups. Needs `DATABASE_URL`.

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
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool,
};
use std::time::Duration;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

struct Lab {
    kek: Kek,
    admin: Router,
    device: Router,
}

impl Lab {
    async fn admin(&self, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.admin, method, uri, Some(ADMIN), body).await
    }
}

/// Signing keys in place (trust root, manifest, active policy and command keys).
async fn setup(pool: &PgPool) -> Lab {
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let l = Lab {
        admin: mdm_api::router(
            mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
                .with_kek(kek.clone()),
        ),
        device: mdm_device::router(
            mdm_device::AppState::new(mdm_db::roles::as_device(pool)).with_kek(kek.clone()),
        ),
        kek,
    };
    let root = SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = l
        .admin(
            Method::POST,
            "/api/v1/key-manifests/trust-roots",
            Some(json!({"public_key": pk})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, v) = l
            .admin(Method::POST, "/api/v1/keys", Some(json!({"role": role})))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = l
        .admin(Method::GET, "/api/v1/key-manifests/draft", None)
        .await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = l
        .admin(
            Method::POST,
            "/api/v1/key-manifests",
            Some(json!({"envelope": env})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, v) = l
            .admin(Method::POST, &format!("/api/v1/keys/{kid}/activate"), None)
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    l
}

async fn publish(l: &Lab, pid: &str, settings: Value) -> i64 {
    let (s, v) = l
        .admin(
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(json!({"settings": settings})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["version"].as_i64().unwrap()
}

async fn new_policy(l: &Lab, name: &str) -> String {
    let (s, p) = l
        .admin(
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name": name})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    p["id"].as_str().unwrap().to_string()
}

fn by_type<'a>(list: &'a Value, ty: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|s| s["type"] == ty)
        .unwrap_or_else(|| panic!("no {ty} in {list}"))
}

struct Pc {
    id: String,
    cred: String,
}

async fn enroll(l: &Lab, gid: &str, host: &str, version: &str) -> Pc {
    let (s, tok) = l
        .admin(
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": "windows", "device_group_id": gid})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let (s, e) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": tok["token"], "platform": "windows", "hostname": host,
                    "agent_version": version}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    Pc {
        id: e["device_id"].as_str().unwrap().into(),
        cred: e["device_credential"].as_str().unwrap().into(),
    }
}

/// How many group manifests and policies a full sync gives the device.
async fn synced(l: &Lab, pc: &Pc) -> (usize, usize) {
    let (s, v) = call(
        &l.device,
        Method::GET,
        "/device/v1/sync",
        Some(&pc.cred),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let n = |k: &str| v[k].as_array().map_or(0, Vec::len);
    (n("group_manifests"), n("policies"))
}

async fn min_length(l: &Lab, pc: &Pc) -> (Value, Value) {
    let uri = format!("/api/v1/devices/{}/effective-policy", pc.id);
    let (s, v) = l.admin(Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let pw = by_type(&v["settings"], "desktop.password@1");
    (
        pw["value"]["min_length"].clone(),
        pw["source"]["user_group"]["name"].clone(),
    )
}

async fn make(l: &Lab, path: &str, body: Value) -> String {
    let (s, v) = l
        .admin(Method::POST, &format!("/api/v1/{path}"), Some(body))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["id"].as_str().unwrap().into()
}

async fn put(l: &Lab, path: &str, body: Value) -> (StatusCode, Value) {
    l.admin(Method::PUT, &format!("/api/v1/{path}"), Some(body))
        .await
}

async fn own(l: &Lab, pc: &Pc, user: Value) -> (StatusCode, Value) {
    l.admin(
        Method::PATCH,
        &format!("/api/v1/devices/{}", pc.id),
        Some(json!({"primary_user_id": user})),
    )
    .await
}

async fn set(l: &Lab, key: &str, value: Value) -> (StatusCode, Value) {
    let body = json!({"values": {key: value}, "versions": {key: 0}});
    l.admin(Method::PATCH, "/api/v1/settings", Some(body)).await
}

fn one(policy: &str, version: i64, priority: i64) -> Value {
    json!({"assignments": [{"policy_id": policy, "version": version, "priority": priority}]})
}

fn password(n: u32) -> Value {
    json!([{"type": "desktop.password@1", "value": {"min_length": n}}])
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn policies_follow_the_person(pool: PgPool) {
    let l = setup(&pool).await;
    let gid = make(&l, "device-groups", json!({"name": "Office"})).await;
    let base = new_policy(&l, "Base").await;
    publish(&l, &base, password(8)).await;
    let (s, v) = put(
        &l,
        &format!("device-groups/{gid}/policies"),
        one(&base, 1, 100),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let dana = make(
        &l,
        "end-users",
        json!({"username": "dana", "display_name": "Dana"}),
    )
    .await;
    let lee = make(
        &l,
        "end-users",
        json!({"username": "lee", "display_name": "Lee"}),
    )
    .await;
    let finance = make(&l, "user-groups", json!({"name": "Finance"})).await;
    let trial = make(&l, "user-groups", json!({"name": "Trial"})).await;
    // User groups are not device groups to anything that lists those.
    let (_, v) = l.admin(Method::GET, "/api/v1/device-groups", None).await;
    assert!(!v.to_string().contains("Finance"), "{v}");

    let strict = new_policy(&l, "Strict").await;
    publish(&l, &strict, password(14)).await;
    let low = new_policy(&l, "Low").await;
    publish(&l, &low, password(10)).await;
    let fin = format!("user-groups/{finance}/policies");
    let tri = format!("user-groups/{trial}/policies");
    let (s, v) = put(&l, &fin, one(&strict, 1, 200)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["assignments"].as_array().unwrap().len(), 1, "{v}");
    let (s, v) = put(&l, &tri, one(&low, 1, 50)).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // A policy goes to one kind of group only, and machine settings to device groups only.
    assert_eq!(
        put(&l, &fin, one(&base, 1, 200)).await.0,
        StatusCode::CONFLICT
    );
    let dev = format!("device-groups/{gid}/policies");
    assert_eq!(
        put(&l, &dev, one(&strict, 1, 1)).await.0,
        StatusCode::CONFLICT
    );
    let machine = new_policy(&l, "Machine").await;
    let config = json!([{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 900}}]);
    publish(&l, &machine, config).await;
    let (s, v) = put(&l, &tri, one(&machine, 1, 1)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("mdm.agent_config"), "{v}");

    let new = enroll(&l, &gid, "pc-new", "26.12.17").await;
    let old = enroll(&l, &gid, "pc-old", "26.12.16").await;
    for pc in [&new, &old] {
        assert_eq!(own(&l, pc, json!(dana)).await.0, StatusCode::OK);
        assert_eq!(synced(&l, pc).await.0, 1);
    }

    // A dry run says which devices gain, and changes nothing.
    let members = |g: &str| format!("user-groups/{g}/members");
    let body = json!({"user_ids": [dana], "dry_run": true});
    let (s, v) = put(&l, &members(&finance), body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["devices_gaining"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(synced(&l, &new).await.0, 1);
    for g in [&finance, &trial] {
        let (s, v) = put(&l, &members(g), json!({"user_ids": [dana]})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }

    // Three groups on the new agent; the older one can't let go of policies and gets its own.
    assert_eq!(synced(&l, &new).await, (3, 3));
    assert_eq!(synced(&l, &old).await, (1, 1));
    assert_eq!(min_length(&l, &new).await, (json!(14), json!("Finance")));
    assert_eq!(min_length(&l, &old).await, (json!(8), Value::Null));
    // Priority decides both ways.
    assert_eq!(put(&l, &fin, one(&strict, 1, 20)).await.0, StatusCode::OK);
    assert_eq!(min_length(&l, &new).await, (json!(8), Value::Null));
    assert_eq!(put(&l, &fin, one(&strict, 1, 200)).await.0, StatusCode::OK);

    // One version per policy in all user groups.
    publish(&l, &strict, password(15)).await;
    let both = json!({"assignments": [
        {"policy_id": low, "version": 1, "priority": 50},
        {"policy_id": strict, "version": 2, "priority": 60}]});
    assert_eq!(put(&l, &tri, both).await.0, StatusCode::OK);
    let (_, v) = l.admin(Method::GET, &format!("/api/v1/{fin}"), None).await;
    assert_eq!(v["assignments"][0]["version"], 2, "{v}");
    assert_eq!(v["assignments"][0]["priority"], 200, "{v}");
    assert_eq!(synced(&l, &new).await, (3, 3));
    assert_eq!(min_length(&l, &new).await, (json!(15), json!("Finance")));

    // Deleting waits for the policies; the device changes hands; the person is disabled.
    let del = format!("/api/v1/user-groups/{finance}");
    assert_eq!(
        l.admin(Method::DELETE, &del, None).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(own(&l, &new, json!(lee)).await.0, StatusCode::OK);
    assert_eq!(synced(&l, &new).await.0, 1);
    assert_eq!(own(&l, &new, json!(dana)).await.0, StatusCode::OK);
    assert_eq!(synced(&l, &new).await.0, 3);
    let (s, _) = l
        .admin(
            Method::PATCH,
            &format!("/api/v1/end-users/{dana}"),
            Some(json!({"disabled": true})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(synced(&l, &new).await.0, 1);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn mapped_groups_and_who_may_change_them(pool: PgPool) {
    let l = setup(&pool).await;
    let gid = make(&l, "device-groups", json!({"name": "Office"})).await;
    let dana = make(
        &l,
        "end-users",
        json!({"username": "dana", "display_name": "Dana"}),
    )
    .await;
    let finance = make(&l, "user-groups", json!({"name": "Finance"})).await;
    let strict = new_policy(&l, "Strict").await;
    publish(&l, &strict, password(14)).await;
    let pc = enroll(&l, &gid, "pc-1", "26.12.24").await;

    // The identity provider's groups, as a sign-in ten days ago left them.
    sqlx::query(
        "UPDATE end_users SET idp_groups = ARRAY['grp-fin'], groups_synced_at = now() - interval '10 days'
          WHERE username = 'dana'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let map = format!("user-groups/{finance}/mappings");
    let (s, v) = put(&l, &map, json!({"values": ["grp-fin"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["people_added"], 1, "{v}");
    let pol = format!("user-groups/{finance}/policies");
    assert_eq!(put(&l, &pol, one(&strict, 1, 200)).await.0, StatusCode::OK);

    // Helpdesk may give devices away, but not with another group's policies; a scoped admin
    // can't touch user groups at all.
    let mut tokens = vec![];
    for body in [
        json!({"name": "hd", "role": "helpdesk"}),
        json!({"name": "scoped", "role": "admin", "device_group_ids": [gid]}),
    ] {
        let (s, v) = l
            .admin(Method::POST, "/api/v1/api-tokens", Some(body))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        tokens.push(v["token"].as_str().unwrap().to_string());
    }
    let uri = format!("/api/v1/devices/{}", pc.id);
    let give = || Some(json!({"primary_user_id": dana}));
    let (s, v) = call(&l.admin, Method::PATCH, &uri, Some(&tokens[0]), give()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v.to_string().contains("Finance"), "{v}");
    let (s, _) = call(
        &l.admin,
        Method::GET,
        "/api/v1/user-groups",
        Some(&tokens[1]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = set(&l, "identity.helpdesk_assigns_group_users", json!(true)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(&l.admin, Method::PATCH, &uri, Some(&tokens[0]), give()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Only the user group's: Office has no policies, so nothing signed to send.
    assert_eq!(synced(&l, &pc).await, (1, 1));

    // A limit on their age makes mapped memberships lapse, never those picked by hand.
    let (s, v) = set(&l, "identity.groups_max_age_days", json!(7)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(synced(&l, &pc).await, (0, 0));
    let hand = format!("user-groups/{finance}/members");
    let (s, _) = put(&l, &hand, json!({"user_ids": [dana]})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(synced(&l, &pc).await, (1, 1));
}

/// The console asks for the policies of every group at once. A request that holds a connection
/// while it waits for another stops the API once the pool is empty (26 Dec 2026: the web admin of
/// 26.12.26 stopped answering for up to 30 seconds), so these must do with one connection.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn pages_answer_with_one_connection(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = opts.connect_with(connect.clone()).await.unwrap();
    let l = setup(&pool).await;
    let mut uris = vec![];
    for i in 0..9 {
        let g = make(&l, "device-groups", json!({"name": format!("Group {i}")})).await;
        uris.push(format!("device-groups/{g}/policies"));
    }
    let g = make(&l, "user-groups", json!({"name": "Finance"})).await;
    uris.push(format!("user-groups/{g}"));
    uris.push(format!("user-groups/{g}/policies"));
    let list = json!({"name": "Allowed", "platform": "windows", "kind": "allow"});
    let list = make(&l, "app-lists", list).await;
    uris.push(format!("app-lists/{list}"));
    let policy = make(&l, "policies", json!({"name": "Office"})).await;
    let body = json!({"settings": [{"type": "desktop.password@1", "value": {"min_length": 12}}]});
    let uri = format!("/api/v1/policies/{policy}/versions");
    let (s, v) = call(&l.admin, Method::POST, &uri, Some(ADMIN), Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    uris.push(format!("policies/{policy}/unpublished"));
    for u in ["roles", "roles/admin", "apps"] {
        uris.push(u.into());
    }

    let small = mdm_db::tenant_scope::guard(PgPoolOptions::new())
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(small, DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(l.kek.clone()),
    );
    let mut asked = tokio::task::JoinSet::new();
    for u in uris {
        let admin = admin.clone();
        asked.spawn(async move {
            let uri = format!("/api/v1/{u}");
            let (s, v) = call(&admin, Method::GET, &uri, Some(ADMIN), None).await;
            (u, s, v)
        });
    }
    let mut failed = vec![];
    while let Some(r) = asked.join_next().await {
        let (u, s, v) = r.unwrap();
        if s != StatusCode::OK {
            failed.push(format!("{u}: {s} {v}"));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Many devices that sync at the same moment, more than the device service has connections.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn many_devices_sync_at_once(pool: PgPool) {
    let l = setup(&pool).await;
    let g = make(&l, "device-groups", json!({"name": "Office"})).await;
    let pc = enroll(&l, &g, "pc", "26.12.26").await;
    let mut asked = tokio::task::JoinSet::new();
    for _ in 0..40 {
        let (device, cred) = (l.device.clone(), pc.cred.clone());
        asked.spawn(async move {
            let uri = "/device/v1/sync?st=0";
            call(&device, Method::GET, uri, Some(&cred), None).await
        });
    }
    let started = std::time::Instant::now();
    while let Some(r) = asked.join_next().await {
        let (s, v) = r.unwrap();
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    assert!(started.elapsed() < Duration::from_secs(20));
}
