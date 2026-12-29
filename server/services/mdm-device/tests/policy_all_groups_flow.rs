// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A policy on every device group (docs/design/policies-on-every-device-group.md): which groups
//! get it, also those made later, exceptions, versions and rollback, who may set it, and what
//! devices then sync. Needs `DATABASE_URL`.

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
use sqlx::PgPool;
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

struct Pc {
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

fn one(policy: &str, version: i64, priority: i64) -> Value {
    json!({"assignments": [{"policy_id": policy, "version": version, "priority": priority}]})
}

fn password(n: u32) -> Value {
    json!([{"type": "desktop.password@1", "value": {"min_length": n}}])
}

/// (version, priority) of a policy on a group.
async fn on(l: &Lab, gid: &str, pid: &str) -> Option<(i64, i64)> {
    let uri = format!("/api/v1/device-groups/{gid}/policies");
    let (s, v) = l.admin(Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["policy_id"] == pid)
        .map(|a| {
            (
                a["version"].as_i64().unwrap(),
                a["priority"].as_i64().unwrap(),
            )
        })
}

async fn revision(l: &Lab, gid: &str) -> i64 {
    let uri = format!("/api/v1/device-groups/{gid}/policies");
    let (_, v) = l.admin(Method::GET, &uri, None).await;
    v["revision"].as_i64().unwrap()
}

/// A lab, a policy with one version, and two device groups.
async fn start(pool: &PgPool) -> (Lab, String, String, String) {
    let l = setup(pool).await;
    let pid = new_policy(&l, "Company").await;
    let a = make(&l, "device-groups", json!({"name": "Office"})).await;
    let b = make(&l, "device-groups", json!({"name": "Lab"})).await;
    (l, pid, a, b)
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn every_group_gets_it_also_later_ones(pool: PgPool) {
    let (l, pid, a, b) = start(&pool).await;
    let path = format!("policies/{pid}/all-groups");
    let (s, v) = put(&l, &path, json!({})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "not published yet: {v}");
    publish(&l, &pid, password(8)).await;
    let own = new_policy(&l, "Own").await;
    publish(&l, &own, password(6)).await;
    let own_path = format!("device-groups/{a}/policies");
    let (s, v) = put(&l, &own_path, one(&own, 1, 5)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let pc = enroll(&l, &b, "pc-1", "1.0.0").await;
    assert_eq!(synced(&l, &pc).await.1, 0, "nothing until an admin asks");

    let (s, v) = put(&l, &path, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["enabled"], true, "{v}");
    assert_eq!((&v["version"], &v["priority"]), (&json!(1), &json!(10)));
    assert_eq!(on(&l, &a, &pid).await, Some((1, 10)));
    assert_eq!(on(&l, &b, &pid).await, Some((1, 10)));
    assert_eq!(on(&l, &a, &own).await, Some((1, 5)), "kept");
    assert_eq!(synced(&l, &pc).await.1, 1);

    // Asking for the same again signs nothing.
    let before = revision(&l, &a).await;
    let (s, _) = put(&l, &path, json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(revision(&l, &a).await, before);

    // A group made through the API has it at once, one made past the API within a minute.
    let c = make(&l, "device-groups", json!({"name": "Later"})).await;
    assert_eq!(on(&l, &c, &pid).await, Some((1, 10)));
    let d = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, 'Setup')")
        .bind(d)
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(l.kek.clone());
    mdm_api::all_groups::sync(&st).await.unwrap();
    assert_eq!(on(&l, &d.to_string(), &pid).await, Some((1, 10)));
    let before = revision(&l, &a).await;
    mdm_api::all_groups::sync(&st).await.unwrap();
    assert_eq!(revision(&l, &a).await, before, "nothing missing");

    // A user group never gets it, not by itself and not by hand.
    let u = make(&l, "user-groups", json!({"name": "Finance"})).await;
    mdm_api::all_groups::sync(&st).await.unwrap();
    let uri = format!("/api/v1/user-groups/{u}/policies");
    let (s, v) = l.admin(Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["assignments"], json!([]), "{v}");
    let (s, v) = put(&l, &format!("user-groups/{u}/policies"), one(&pid, 1, 10)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn versions_exceptions_and_the_groups_own_page(pool: PgPool) {
    let (l, pid, a, b) = start(&pool).await;
    let path = format!("policies/{pid}/all-groups");
    publish(&l, &pid, password(8)).await;
    let (s, v) = put(&l, &path, json!({"priority": 20})).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Publishing moves nothing; asking for the version moves every group, back as well.
    publish(&l, &pid, password(12)).await;
    assert_eq!(on(&l, &a, &pid).await, Some((1, 20)));
    for v in [2, 1, 2] {
        let (s, r) = put(&l, &path, json!({"version": v})).await;
        assert_eq!(s, StatusCode::OK, "{r}");
        assert_eq!(on(&l, &a, &pid).await, Some((v, 20)));
        assert_eq!(on(&l, &b, &pid).await, Some((v, 20)));
    }
    for bad in [
        json!({"version": 9}),
        json!({"priority": -1000}),
        json!({"priority": 1_000_000}),
        json!({"exceptions": [uuid::Uuid::new_v4()]}),
    ] {
        let (s, r) = put(&l, &path, bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {r}");
    }

    // The group's own page can't change it, and leaving it out keeps it.
    let page = format!("device-groups/{a}/policies");
    for bad in [one(&pid, 1, 20), one(&pid, 2, 30)] {
        let (s, r) = put(&l, &page, bad).await;
        assert_eq!(s, StatusCode::CONFLICT, "{r}");
    }
    let (s, r) = put(&l, &page, json!({"assignments": []})).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(on(&l, &a, &pid).await, Some((2, 20)));
    let (_, r) = l.admin(Method::GET, &format!("/api/v1/{page}"), None).await;
    assert_eq!(r["all_groups"][0]["policy_id"], json!(pid), "{r}");
    assert_eq!(r["all_groups"][0]["excepted"], false, "{r}");

    // An exception loses it and may then have its own version and priority, which stay.
    let (s, r) = put(&l, &path, json!({"exceptions": [a]})).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(on(&l, &a, &pid).await, None);
    assert_eq!(on(&l, &b, &pid).await, Some((2, 20)));
    let (s, r) = put(&l, &page, one(&pid, 1, 30)).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let (s, r) = put(&l, &path, json!({"priority": 25})).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["exceptions"][0]["version"], 1, "{r}");
    assert_eq!(on(&l, &a, &pid).await, Some((1, 30)));
    assert_eq!(on(&l, &b, &pid).await, Some((2, 25)));

    // No exception any more: like all others.
    let (s, r) = put(&l, &path, json!({"exceptions": []})).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(on(&l, &a, &pid).await, Some((2, 25)));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn who_may_set_it_and_how_it_ends(pool: PgPool) {
    let (l, pid, a, b) = start(&pool).await;
    let path = format!("policies/{pid}/all-groups");
    let uri = format!("/api/v1/{path}");
    publish(&l, &pid, password(8)).await;

    // An admin limited to one group can't reach the others this way.
    let (s, tok) = l
        .admin(
            Method::POST,
            "/api/v1/api-tokens",
            Some(json!({"name": "office", "role": "admin", "device_group_ids": [a]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let scoped = tok["token"].as_str();
    let (s, v) = call(&l.admin, Method::PUT, &uri, scoped, Some(json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _) = l.admin(Method::DELETE, &uri, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "not on every group");
    let (s, v) = put(&l, &path, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(&l.admin, Method::DELETE, &uri, scoped, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");

    // It can't be deleted while it is on every group.
    let policy = format!("/api/v1/policies/{pid}");
    let (s, v) = l.admin(Method::DELETE, &policy, None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // Ending it leaves the assignments; new groups no longer get it.
    let (s, v) = l.admin(Method::DELETE, &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["unassigned"], 0);
    assert_eq!(on(&l, &a, &pid).await, Some((1, 10)));
    let c = make(&l, "device-groups", json!({"name": "Later"})).await;
    assert_eq!(on(&l, &c, &pid).await, None);
    let page = format!("device-groups/{a}/policies");
    let (s, v) = put(&l, &page, json!({"assignments": []})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(on(&l, &a, &pid).await, None, "ordinary again");

    // Or it takes the policy off every group that had it this way.
    let (s, v) = put(&l, &path, json!({"exceptions": [b]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(on(&l, &b, &pid).await, Some((1, 10)), "had it before");
    let (s, v) = l
        .admin(Method::DELETE, &format!("{uri}?unassign=true"), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["unassigned"], 2, "Office and Later: {v}");
    assert_eq!(on(&l, &a, &pid).await, None);
    assert_eq!(on(&l, &b, &pid).await, Some((1, 10)));

    let audited: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE tenant_id = $1 AND action LIKE 'policy.all_groups%' ORDER BY id",
    )
    .bind(DEFAULT_TENANT_ID)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        audited,
        [
            "policy.all_groups",
            "policy.all_groups_ended",
            "policy.all_groups",
            "policy.all_groups_ended"
        ]
    );
}

/// Rollouts move groups one after the other: they keep working, and a new group starts on the
/// version the others are known to run.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_rollout_moves_it_group_by_group(pool: PgPool) {
    let (l, pid, a, b) = start(&pool).await;
    let path = format!("policies/{pid}/all-groups");
    publish(&l, &pid, password(8)).await;
    let (s, v) = put(&l, &path, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    publish(&l, &pid, password(12)).await;
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(l.kek.clone());
    let policy = uuid::Uuid::parse_str(&pid).unwrap();
    for (i, g) in [&a, &b].into_iter().enumerate() {
        let mut tx = pool.begin().await.unwrap();
        let group = uuid::Uuid::parse_str(g).unwrap();
        mdm_api::policy::sign_group_assignments(&st, &mut tx, group, &[(policy, 2, 10)], "test")
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(on(&l, g, &pid).await, Some((2, 10)));
        let new = make(&l, "device-groups", json!({"name": format!("New {i}")})).await;
        // While a group is still on version 1, that is what a new one gets.
        assert_eq!(on(&l, &new, &pid).await, Some((1, 10)));
    }
}
