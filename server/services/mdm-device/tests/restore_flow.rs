// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A server restored from a backup (docs/design/backup-upgrade-and-rollback.md, "Numbers after a
//! restore"): devices that hold newer numbers than the backup take the restored state, lost
//! version numbers are never given out again, and the key manifest is asked for. A restore is
//! simulated by deleting what was written after the backup and by the traces another copy of the
//! database leaves. Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    api::{EnrollResponse, SyncResponse},
    envelope::{Envelope, KeyManifest, TrustStore},
    keys::PayloadType,
    policy::{GroupManifest, PolicyVersion},
    DEFAULT_TENANT_ID,
};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

struct Lab {
    state: mdm_api::AppState,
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
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone());
    let admin_app = mdm_api::router(state.clone());
    let device =
        mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(pool)).with_kek(kek));
    let root = SigningKey::from_bytes(&[9; 32]);
    let mut l = Lab {
        admin: admin_app,
        state,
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

struct Agent {
    credential: String,
    trust: TrustStore,
}

async fn enroll_android(l: &Lab) -> Agent {
    let (_, group) = admin(
        l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Phones"})),
    )
    .await;
    let (s, tok) = admin(
        l,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "android", "device_group_id": group["id"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": tok["token"], "platform": "android", "management_mode": "fully_managed"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let e: EnrollResponse = serde_json::from_value(v).unwrap();
    // The agent checks the manifest against the roots before storing anything.
    let mut trust = TrustStore::new(e.tenant_id, e.trust_roots.clone());
    assert!(trust
        .accept_manifest(e.key_manifest.as_ref().unwrap())
        .unwrap());
    assert_eq!(trust.manifest_version(), 1);
    Agent {
        credential: e.device_credential,
        trust,
    }
}

async fn sync(l: &Lab, a: &mut Agent) -> SyncResponse {
    let uri = format!("/device/v1/sync?km={}", a.trust.manifest_version());
    let (s, _, v) = call(&l.device, Method::GET, &uri, Some(&a.credential), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r: SyncResponse = serde_json::from_value(v).unwrap();
    for m in &r.key_manifests {
        a.trust.accept_manifest(m).unwrap();
    }
    r
}

async fn pool(opts: PgPoolOptions, connect: PgConnectOptions) -> PgPool {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap()
}

async fn sql(pool: &PgPool, q: &str) {
    sqlx::query(q).execute(pool).await.unwrap();
}

/// What `pg_restore` leaves: the row was written by another transaction than the one it names.
async fn another_copy(pool: &PgPool) {
    sql(
        pool,
        "UPDATE setup_steps SET outcome = '1/1/-' WHERE step = 'database_identity'",
    )
    .await;
}

async fn publish(l: &Lab, pid: &str, min: u32) -> i64 {
    let (s, v) = admin(
        l,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [
            {"type": "android.password@1", "value": {"passwordMinimumLength": min}}
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["version"].as_i64().unwrap()
}

async fn new_policy(l: &Lab, name: &str) -> String {
    let (s, p) = admin(
        l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({ "name": name })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    p["id"].as_str().unwrap().to_string()
}

async fn assign(l: &Lab, gid: &str, pid: &str, version: i64) -> i64 {
    let (s, v) = admin(
        l,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": version, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["revision"].as_i64().unwrap()
}

/// The group manifest and the policy it names, verified as an agent does.
async fn held(l: &Lab, a: &mut Agent) -> (GroupManifest, PolicyVersion) {
    let r = sync(l, a).await;
    assert_eq!(r.group_manifests.len(), 1);
    let gm: GroupManifest = a.trust.open(&r.group_manifests[0], Utc::now()).unwrap();
    assert_eq!(
        r.policies[0].payload_sha256().unwrap(),
        gm.policies[0].sha256
    );
    let p: PolicyVersion = a.trust.open(&r.policies[0], Utc::now()).unwrap();
    assert_eq!(p.version, gm.policies[0].version);
    (gm, p)
}

async fn count(pool: &PgPool, q: &str) -> i64 {
    sqlx::query_scalar(q).fetch_one(pool).await.unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn devices_follow_a_restored_server(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool(opts, connect).await;
    let l = setup(&pool).await;
    let mut a = enroll_android(&l).await;
    let groups = admin(&l, Method::GET, "/api/v1/device-groups", None)
        .await
        .1;
    let gid = groups[0]["id"].as_str().unwrap().to_string();
    let pid = new_policy(&l, "Front desk").await;
    assert_eq!(publish(&l, &pid, 6).await, 1);
    let backed_up = assign(&l, &gid, &pid, 1).await;

    // A server that was never restored only writes down which copy it is.
    for _ in 0..2 {
        assert_eq!(mdm_api::restored::run(&l.state).await.unwrap(), 0);
    }
    let manifests = "SELECT count(*) FROM group_manifests";
    assert_eq!(count(&pool, manifests).await, 1);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM setup_steps WHERE step = 'database_restored'"
        )
        .await,
        0
    );
    // An older backup's row for a staging machine.
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/staging-machines",
        Some(json!({"name": "dmz"})),
    )
    .await;
    assert!(s.is_success(), "{v}");

    // After the backup: a new version, which the device takes.
    assert_eq!(publish(&l, &pid, 8).await, 2);
    let lost = assign(&l, &gid, &pid, 2).await;
    assert!(lost > backed_up);
    let (gm, _) = held(&l, &mut a).await;
    assert_eq!((gm.revision, gm.policies[0].version), (lost, 2));

    // The backup comes back: version 2 and its manifest are gone.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    sql(&pool, "UPDATE group_policy_assignments SET version = 1").await;
    sql(&pool, "DELETE FROM policy_versions WHERE version = 2").await;
    sql(
        &pool,
        &format!("DELETE FROM group_manifests WHERE revision = {lost}"),
    )
    .await;
    another_copy(&pool).await;
    let (gm, _) = held(&l, &mut a).await;
    assert!(gm.revision < lost, "the device would refuse this one");

    // The next start signs the group again, once, above what the device holds.
    assert_eq!(mdm_api::restored::run(&l.state).await.unwrap(), 1);
    let (gm, p) = held(&l, &mut a).await;
    assert!(gm.revision > lost, "{} after {lost}", gm.revision);
    assert_eq!(p.version, 1);
    let again = gm.revision;
    assert_eq!(mdm_api::restored::run(&l.state).await.unwrap(), 0);
    assert_eq!(count(&pool, manifests).await, 2);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM audit_log WHERE action = 'server.restored'"
        )
        .await,
        1
    );

    // The lost version 2 had other content, so its number is not given out again.
    let next = publish(&l, &pid, 10).await;
    assert!(next > 2_600_000_000, "{next}");
    assert_eq!(publish(&l, &pid, 11).await, next + 1);
    assert!(assign(&l, &gid, &pid, next).await > again);
    let (gm, p) = held(&l, &mut a).await;
    assert_eq!((gm.policies[0].version, p.version), (next, next));
    // A policy made after the restore has no lost versions.
    let fresh = new_policy(&l, "New").await;
    assert_eq!(publish(&l, &fresh, 6).await, 1);

    // Work bundles count on above the ones the staging machine has taken in.
    let work = count(&pool, "SELECT last_work_number FROM staging_machines").await;
    assert!(work > 2_600_000_000, "{work}");

    // Marked by hand (`mdm-supervisor mark-restored`), for copies that can't be told.
    let mut c = pool.acquire().await.unwrap();
    mdm_db::restored::mark(&mut c, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    drop(c);
    assert_eq!(mdm_api::restored::run(&l.state).await.unwrap(), 1);
    assert_eq!(mdm_api::restored::run(&l.state).await.unwrap(), 0);
    assert_eq!(
        mdm_db::audit::verify_chain(&pool, DEFAULT_TENANT_ID)
            .await
            .unwrap(),
        None
    );
}

async fn manifest_check(l: &Lab) -> Value {
    let (s, u) = admin(l, Method::GET, "/api/v1/upgrade", None).await;
    assert_eq!(s, StatusCode::OK, "{u}");
    u["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "restored_key_manifest")
        .unwrap()["state"]
        .clone()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_restored_server_asks_for_a_key_manifest(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool(opts, connect).await;
    let l = setup(&pool).await;
    mdm_api::upgrade::record_start(&l.state).await.unwrap();
    let mut a = enroll_android(&l).await;
    mdm_api::restored::run(&l.state).await.unwrap();
    assert_eq!(manifest_check(&l).await, "not_applicable");

    // Manifest 2 was signed after the backup, and the device holds it.
    assert_eq!(sign_and_publish_manifest(&l).await, 2);
    sync(&l, &mut a).await;
    assert_eq!(a.trust.manifest_version(), 2);
    sql(&pool, "DELETE FROM key_manifests WHERE version = 2").await;
    another_copy(&pool).await;
    mdm_api::restored::run(&l.state).await.unwrap();
    assert_eq!(manifest_check(&l).await, "needs_attention");

    // The next one is above it: a second, different manifest 2 would be refused by the device.
    let version = sign_and_publish_manifest(&l).await;
    assert!(version > 2_600_000_000, "{version}");
    sync(&l, &mut a).await;
    assert_eq!(a.trust.manifest_version(), version);
    assert_eq!(manifest_check(&l).await, "ok");
    assert_eq!(sign_and_publish_manifest(&l).await, version + 1);
}
