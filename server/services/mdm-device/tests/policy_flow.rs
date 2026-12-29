// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! End-to-end: offline trust root → key manifest → signed policy and group
//! manifest → device sync and verification → commands and acks → offline
//! unlock → key rotation and revocation (docs/contracts/v1.md).
//! Needs `DATABASE_URL`; each test gets a fresh database.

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
    envelope::{unb64, Envelope, KeyManifest, TrustStore, VerifyError},
    keys::PayloadType,
    policy::{merge, Command, CommandType, GroupManifest, PolicyVersion},
    unlock, Platform, DEFAULT_TENANT_ID,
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
    device_id: String,
    trust: TrustStore,
    offline_secret: Vec<u8>,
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
        device_id: e.device_id.to_string(),
        trust,
        offline_secret: unb64(e.offline_secret.as_deref().unwrap()).unwrap(),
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

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn policy_reaches_device_signed(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let mut a = enroll_android(&l).await;
    let groups: Value = admin(&l, Method::GET, "/api/v1/device-groups", None)
        .await
        .1;
    let group_id = groups[0]["id"].as_str().unwrap().to_string();

    let (s, p) = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Front desk"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let pid = p["id"].as_str().unwrap().to_string();

    // Schema validation: wrong type and unknown setting type are refused.
    for bad in [
        json!({"type": "android.password@1", "value": {"passwordMinimumLength": "six"}}),
        json!({"type": "android.teleport@1", "value": {}}),
        json!({"type": "android.password", "value": {}}),
    ] {
        let (s, v) = admin(
            &l,
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(json!({"settings": [bad]})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let settings = json!([
        {"type": "android.password@1", "value": {"passwordMinimumLength": 6, "passwordQuality": "NUMERIC_COMPLEX"}},
        {"type": "android.screen_lock@1", "value": {"maximumTimeToLock": "60000"}},
        {"type": "android.restrictions@1", "value": {"cameraDisabled": true, "factoryResetDisabled": true}}
    ]);
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": settings})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["version"], 1);

    // Nothing assigned yet.
    let r = sync(&l, &mut a).await;
    assert!(r.group_manifests.is_empty() && r.policies.is_empty());

    let (s, v) = admin(
        &l,
        Method::PUT,
        &format!("/api/v1/device-groups/{group_id}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Revisions follow the clock (seconds since 1970), so a restored server never counts on below
    // what devices hold.
    let first = v["revision"].as_i64().unwrap();
    assert!(first > 1_700_000_000, "{first}");

    let r = sync(&l, &mut a).await;
    let now = Utc::now();
    let gm: GroupManifest = a.trust.open(&r.group_manifests[0], now).unwrap();
    assert_eq!(gm.revision, first);
    let policies: Vec<PolicyVersion> = r
        .policies
        .iter()
        .map(|e| {
            let p: PolicyVersion = a.trust.open(e, now).unwrap();
            let want = gm
                .policies
                .iter()
                .find(|x| x.policy_id == p.policy_id)
                .unwrap();
            assert_eq!(
                e.payload_sha256().unwrap(),
                want.sha256,
                "policy bytes match the manifest hash"
            );
            p
        })
        .collect();
    let merged = merge(&gm.policies, &policies, Platform::Android);
    assert_eq!(merged.settings.len(), 3);
    assert_eq!(
        merged.settings[0].setting.setting_type,
        "android.password@1"
    );

    // ETag: nothing changed → 304.
    let uri = format!("/device/v1/sync?km={}", a.trust.manifest_version());
    let (_, h, _) = call(&l.device, Method::GET, &uri, Some(&a.credential), None).await;
    let etag = h.get(header::ETAG).unwrap().to_str().unwrap().to_string();
    let (s, _, _) = call_h(
        &l.device,
        Method::GET,
        &uri,
        Some(&a.credential),
        None,
        Some(&etag),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_MODIFIED);

    // Report the merged hash; the admin sees it.
    let (s, _, v) = call(&l.device, Method::POST, "/device/v1/reports", Some(&a.credential), Some(json!({
        "merged_policy_sha256": merged.sha256().unwrap(),
        "settings": [{"type": "android.password@1", "state": "compliant"},
                     {"type": "android.restrictions@1", "state": "unsupported", "detail": "t\u{0}e\u{0}s\u{0}t\u{0}"}],
        "events": [{"type": "offline_unlock.failed", "at": now, "data": {"action": "exit_kiosk\u{0}"}}]
    }))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, reports) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/devices/{}/reports", a.device_id),
        None,
    )
    .await;
    assert_eq!(reports[0]["merged_policy_sha256"], merged.sha256().unwrap());
    // Older agents read UTF-16 output as UTF-8: PostgreSQL refuses the NULs, the server drops them.
    assert_eq!(reports[0]["settings"][1]["detail"], "test");
    let (_, dev) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/devices/{}", a.device_id),
        None,
    )
    .await;
    assert_eq!(dev["compliance"], "compliant");
    assert_eq!(dev["management_mode"], "fully_managed");

    // Rollback = assign an older version again: a new manifest revision.
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": []})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let mut last = first;
    for v in [2, 1] {
        let (_, out) = admin(
            &l,
            Method::PUT,
            &format!("/api/v1/device-groups/{group_id}/policies"),
            Some(json!({"assignments": [{"policy_id": pid, "version": v, "priority": 10}]})),
        )
        .await;
        let rev = out["revision"].as_i64().unwrap();
        assert!(rev > last, "{rev} after {last}");
        last = rev;
    }
    let r = sync(&l, &mut a).await;
    let gm: GroupManifest = a.trust.open(&r.group_manifests[0], Utc::now()).unwrap();
    assert_eq!((gm.revision, gm.policies[0].version), (last, 1));

    // The audit chain is intact after all of that.
    assert_eq!(
        mdm_db::audit::verify_chain(&pool, DEFAULT_TENANT_ID)
            .await
            .unwrap(),
        None
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn commands_are_signed_and_acknowledged(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let mut a = enroll_android(&l).await;
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", a.device_id),
        Some(json!({"type": "teleport"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, cmd) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", a.device_id),
        Some(json!({"type": "lock"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{cmd}");

    // Delivered on every sync until acknowledged.
    for _ in 0..2 {
        let r = sync(&l, &mut a).await;
        assert_eq!(r.commands.len(), 1);
        let c: Command = a.trust.open(&r.commands[0], Utc::now()).unwrap();
        assert_eq!(c.command_type, CommandType::Lock);
        assert_eq!(c.device_id.to_string(), a.device_id);
        assert_eq!(c.command_id.to_string(), cmd["id"].as_str().unwrap());
    }
    // A command envelope can't be passed off as a policy.
    let r = sync(&l, &mut a).await;
    let mut forged = r.commands[0].clone();
    forged.payload_type = PayloadType::PolicyVersion;
    assert!(a.trust.verify(&forged, Utc::now()).is_err());

    let ack = json!({"results": [{"command_id": cmd["id"], "status": "done"}]});
    let (_, _, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/acks",
        Some(&a.credential),
        Some(ack.clone()),
    )
    .await;
    assert_eq!(v["accepted"], 1);
    let (_, _, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/acks",
        Some(&a.credential),
        Some(ack),
    )
    .await;
    assert_eq!(v["accepted"], 0, "repeating an ack changes nothing");
    assert!(sync(&l, &mut a).await.commands.is_empty());
    let (_, list) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/devices/{}/commands", a.device_id),
        None,
    )
    .await;
    assert_eq!(list[0]["status"], "done");

    // Another device can't acknowledge this device's command.
    let (s, cmd2) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", a.device_id),
        Some(json!({"type": "sync"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let other = enroll_second(&l).await;
    let (_, _, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/acks",
        Some(&other),
        Some(json!({"results": [{"command_id": cmd2["id"], "status": "done"}]})),
    )
    .await;
    assert_eq!(v["accepted"], 0);
}

async fn enroll_second(l: &Lab) -> String {
    let (_, tok) = admin(
        l,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux"})),
    )
    .await;
    let (_, _, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": tok["token"], "platform": "linux"})),
    )
    .await;
    v["device_credential"].as_str().unwrap().to_string()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn offline_unlock_code_matches_device(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let a = enroll_android(&l).await;
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/devices/{}/unlock-codes", a.device_id),
        Some(json!({"action": "exit_kiosk", "challenge": "48151623"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let code = v["code"].as_str().unwrap();
    assert!(unlock::verify_code(
        &a.offline_secret,
        &a.device_id,
        "exit_kiosk",
        "48151623",
        code
    ));
    assert!(!unlock::verify_code(
        &a.offline_secret,
        &a.device_id,
        "unenroll",
        "48151623",
        code
    ));
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/devices/{}/unlock-codes", a.device_id),
        Some(json!({"action": "exit_kiosk", "challenge": "12ab"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Audited without the code itself.
    let entries = mdm_db::audit::list(&pool, DEFAULT_TENANT_ID).await.unwrap();
    let e = entries
        .iter()
        .find(|e| e.action == "device.offline_unlock_code")
        .unwrap();
    assert!(!e.detail.to_string().contains(code));

    // After a code is used the device rotates its secret; the console then computes with the new one.
    let (s, _, r) = call(
        &l.device,
        Method::POST,
        "/device/v1/offline-secret/rotate",
        Some(&a.credential),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let fresh = unb64(r["offline_secret"].as_str().unwrap()).unwrap();
    assert_ne!(fresh, a.offline_secret);
    let (_, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/devices/{}/unlock-codes", a.device_id),
        Some(json!({"action": "unenroll", "challenge": "27182818"})),
    )
    .await;
    let code2 = v["code"].as_str().unwrap();
    assert!(unlock::verify_code(
        &fresh,
        &a.device_id,
        "unenroll",
        "27182818",
        code2
    ));
    assert!(!unlock::verify_code(
        &a.offline_secret,
        &a.device_id,
        "unenroll",
        "27182818",
        code2
    ));
    let entries = mdm_db::audit::list(&pool, DEFAULT_TENANT_ID).await.unwrap();
    assert!(entries
        .iter()
        .any(|e| e.action == "device.offline_secret_rotate"));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn policy_key_rolls_and_revokes_while_devices_verify(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let mut a = enroll_android(&l).await;
    let groups: Value = admin(&l, Method::GET, "/api/v1/device-groups", None)
        .await
        .1;
    let group_id = groups[0]["id"].as_str().unwrap().to_string();
    let (_, p) = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "P"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let publish = |n: i64| json!({"settings": [{"type": "android.screen_lock@1", "value": {"maximumTimeToLock": n.to_string()}}]});
    admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(publish(1000)),
    )
    .await;
    admin(
        &l,
        Method::PUT,
        &format!("/api/v1/device-groups/{group_id}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
    )
    .await;
    let r1 = sync(&l, &mut a).await;
    let old_policy_env = r1.policies[0].clone();

    // Routine roll: announce, publish manifest v2, switch.
    let new_kid = new_online_key(&l, "policy").await;
    assert_eq!(sign_and_publish_manifest(&l).await, 2);
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/keys/{new_kid}/activate"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(publish(2000)),
    )
    .await;
    admin(
        &l,
        Method::PUT,
        &format!("/api/v1/device-groups/{group_id}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 2}]})),
    )
    .await;
    let r2 = sync(&l, &mut a).await;
    assert_eq!(
        a.trust.manifest_version(),
        2,
        "device picked up the manifest from sync"
    );
    let p2: PolicyVersion = a.trust.open(&r2.policies[0], Utc::now()).unwrap();
    assert_eq!(p2.version, 2);
    assert_eq!(r2.policies[0].kid, new_kid);
    // The old key is retiring and still verifies during the overlap.
    assert!(a.trust.verify(&old_policy_env, Utc::now()).is_ok());

    // Emergency: revoke the old key; manifest v3 reaches the device.
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/keys/{}/revoke", old_policy_env.kid),
        Some(json!({"reason": "drill"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(sign_and_publish_manifest(&l).await, 3);
    sync(&l, &mut a).await;
    assert_eq!(a.trust.manifest_version(), 3);
    assert!(matches!(
        a.trust.verify(&old_policy_env, Utc::now()),
        Err(VerifyError::Revoked(_))
    ));

    // A manifest signed by anything but the trust root is refused by the server.
    let (_, draft) = admin(&l, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let rogue = SigningKey::from_bytes(&[42; 32]);
    let env = Envelope::sign(PayloadType::KeyManifest, &l.root_kid, &rogue, &m).unwrap();
    let (s, _) = admin(
        &l,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // And an older version is refused (downgrade).
    let mut old = m.clone();
    old.version = 2;
    let env = Envelope::sign(PayloadType::KeyManifest, &l.root_kid, &l.root, &old).unwrap();
    let (s, _) = admin(
        &l,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn signing_is_unavailable_without_kek(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin_app = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let (s, _, _) = call(
        &admin_app,
        Method::POST,
        "/api/v1/keys",
        Some(ADMIN),
        Some(json!({"role": "policy"})),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    // Trust roots are offline keys: the server never generates one.
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let admin_app = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    let (s, _, _) = call(
        &admin_app,
        Method::POST,
        "/api/v1/keys",
        Some(ADMIN),
        Some(json!({"role": "trust_root"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// Device-side settings and group levels (PLAN.md): the Settings page's agent timing reaches the
/// device in a signed `mdm.agent_config@1`, a group override keeps the tenant's other values, an
/// admin's own agent_config policy wins as a whole, and the Settings policy stays read-only.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn agent_timing_reaches_device_through_settings(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let mut a = enroll_android(&l).await;
    let group_id = admin(&l, Method::GET, "/api/v1/device-groups", None)
        .await
        .1[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let agent_config = |r: &SyncResponse, a: &Agent| -> Option<Value> {
        let now = Utc::now();
        let gm: GroupManifest = a.trust.open(r.group_manifests.last()?, now).ok()?;
        let ps: Vec<PolicyVersion> = r
            .policies
            .iter()
            .map(|e| a.trust.open(e, now).unwrap())
            .collect();
        merge(&gm.policies, &ps, Platform::Android)
            .settings
            .into_iter()
            .find(|s| s.setting.type_name() == "mdm.agent_config")
            .map(|s| s.setting.value)
    };

    // Defaults only: nothing new for the group.
    let r = sync(&l, &mut a).await;
    assert!(r.group_manifests.is_empty());

    // Tenant value: the group gets a signed Settings policy at priority 0.
    let (s, v) = admin(
        &l,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"agent.poll_interval_secs": 120}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = sync(&l, &mut a).await;
    let cfg = agent_config(&r, &a).expect("agent_config delivered");
    assert_eq!(cfg["poll_interval_secs"], 120);
    assert_eq!(cfg["drift_check_secs"], 900);
    assert_eq!(cfg["mqtt_port"], 8883, "push port default delivered");
    assert_eq!(
        cfg["dns_memory_minutes"], 60,
        "DNS memory default delivered"
    );
    let (_, asg) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/device-groups/{group_id}/policies"),
        None,
    )
    .await;
    let managed = asg["assignments"][0].clone();
    assert_eq!(managed["priority"], 0);
    let mid = managed["policy_id"].as_str().unwrap().to_string();
    let (_, pol) = admin(&l, Method::GET, &format!("/api/v1/policies/{mid}"), None).await;
    assert_eq!(pol["name"], "Settings: Phones");
    assert_eq!(pol["managed_group_id"].as_str(), Some(group_id.as_str()));

    // Group override keeps the tenant's other values; the tenant value changing later still applies.
    let (s, g) = admin(
        &l,
        Method::PATCH,
        &format!("/api/v1/settings/groups/{group_id}"),
        Some(json!({"values": {"agent.drift_check_secs": 600}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{g}");
    let lvl = |g: &Value, k: &str| {
        g["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["key"] == k)
            .unwrap()
            .clone()
    };
    assert_eq!(
        (
            lvl(&g, "agent.drift_check_secs")["level"].clone(),
            lvl(&g, "agent.poll_interval_secs")["level"].clone()
        ),
        (json!("group"), json!("tenant"))
    );
    let (s, _) = admin(
        &l,
        Method::PATCH,
        &format!("/api/v1/settings/groups/{group_id}"),
        Some(json!({"values": {"agent.drift_check_secs": 10}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "out of range");
    let (s, _) = admin(
        &l,
        Method::PATCH,
        &format!("/api/v1/settings/groups/{group_id}"),
        Some(json!({"values": {"auth.session_hours": 4}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "not device-side");
    let (s, _) = admin(
        &l,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"agent.poll_interval_secs": 180}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let r = sync(&l, &mut a).await;
    let cfg = agent_config(&r, &a).unwrap();
    assert_eq!(
        (
            cfg["poll_interval_secs"].clone(),
            cfg["drift_check_secs"].clone()
        ),
        (json!(180), json!(600))
    );

    // The device view says where each value comes from.
    let (s, d) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/settings/devices/{}", a.device_id),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(lvl(&d, "agent.drift_check_secs")["effective"], 600);
    assert_eq!(lvl(&d, "agent.backoff_start_secs")["level"], "default");

    // The Settings policy is read-only and can't be dropped from the group.
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{mid}/versions"),
        Some(json!({"settings": []})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, p) = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Kiosk timing"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, _) = admin(&l, Method::POST, &format!("/api/v1/policies/{pid}/versions"), Some(json!({"settings": [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}}]}))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, v) = admin(
        &l,
        Method::PUT,
        &format!("/api/v1/device-groups/{group_id}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["assignments"].as_array().unwrap().len(),
        2,
        "Settings policy kept"
    );

    // An admin's own agent_config wins as a whole.
    let r = sync(&l, &mut a).await;
    let cfg = agent_config(&r, &a).unwrap();
    assert_eq!(cfg, json!({"poll_interval_secs": 60}));
    let (_, g) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/settings/groups/{group_id}"),
        None,
    )
    .await;
    assert_eq!(g["set_by_policy"]["name"], "Kiosk timing");
    assert_eq!(lvl(&g, "agent.poll_interval_secs")["level"], "policy");

    // A new group gets the tenant values at once.
    let (s, g2) = admin(
        &l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Laptops"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, asg) = admin(
        &l,
        Method::GET,
        &format!(
            "/api/v1/device-groups/{}/policies",
            g2["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(asg["assignments"].as_array().unwrap().len(), 1);

    let (_, audit) = admin(&l, Method::GET, "/api/v1/audit?limit=200", None).await;
    assert_eq!(audit["chain_ok"], true);
    assert!(audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["action"] == "setting.override_changed"));
}

/// The signing key guard: the active key of a role can't be revoked without a replacement,
/// and the replacement must be a next key the latest manifest lists.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn active_key_is_only_revoked_with_a_replacement(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (_, keys) = admin(&l, Method::GET, "/api/v1/keys", None).await;
    let active = keys
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["role"] == "policy" && k["status"] == "active")
        .unwrap()["kid"]
        .as_str()
        .unwrap()
        .to_string();
    let path = format!("/api/v1/keys/{active}/revoke");
    let revoke = |body: Value| admin(&l, Method::POST, &path, Some(body));
    let (s, v) = revoke(json!({"reason": "drill"})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let next = new_online_key(&l, "policy").await;
    let (s, v) = revoke(json!({"reason": "drill", "replacement_kid": next})).await;
    assert_eq!(s, StatusCode::CONFLICT, "not in a manifest yet: {v}");
    let command_kid = keys
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["role"] == "command")
        .unwrap()["kid"]
        .clone();
    let (s, _) = revoke(json!({"reason": "drill", "replacement_kid": command_kid})).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a key of another role is no replacement"
    );
    sign_and_publish_manifest(&l).await;
    let (s, v) = revoke(json!({"reason": "drill", "replacement_kid": next})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "revoked");
    let (_, keys) = admin(&l, Method::GET, "/api/v1/keys", None).await;
    let now_active: Vec<&Value> = keys
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["role"] == "policy" && k["status"] == "active")
        .collect();
    assert_eq!(now_active.len(), 1);
    assert_eq!(now_active[0]["kid"], json!(next));
    // The last trust root can't be revoked either.
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/keys/{}/revoke", l.root_kid),
        Some(json!({"reason": "drill"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
}

/// Deleting unused policies (TODO "Test runs clean up after themselves"): refused while a group
/// has the policy assigned; afterwards it is gone from the list, its name free, its versions
/// still readable, and it can't be published or assigned again.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn unused_policies_are_deleted(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (_, g) = admin(
        &l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "e2e-7"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (s, p) = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "e2e-policy"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let pid = p["id"].as_str().unwrap().to_string();
    let settings =
        json!([{"type": "android.screen_lock@1", "value": {"maximumTimeToLock": "60000"}}]);
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": settings})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let assign = json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]});
    let (s, v) = admin(
        &l,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(assign.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Assigned: refused, naming the group.
    let (s, v) = admin(&l, Method::DELETE, &format!("/api/v1/policies/{pid}"), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v.to_string().contains("e2e-7"), "{v}");

    // Unassigned: deleted.
    let (s, v) = admin(
        &l,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": []})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = admin(&l, Method::DELETE, &format!("/api/v1/policies/{pid}"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["name"], "e2e-policy");
    assert_eq!(v["versions_kept"], 1);

    // Gone from the list; still readable with its versions; the name is free.
    let (_, list) = admin(&l, Method::GET, "/api/v1/policies", None).await;
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .all(|p| p["id"] != json!(pid)),
        "{list}"
    );
    let (s, v) = admin(&l, Method::GET, &format!("/api/v1/policies/{pid}"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["deleted_at"].is_string(), "{v}");
    let (s, _) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/1"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "e2e-policy"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // No new versions, no renames, no assignment, no second delete.
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": settings})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = admin(
        &l,
        Method::PATCH,
        &format!("/api/v1/policies/{pid}"),
        Some(json!({"name": "back"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = admin(
        &l,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(assign),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _) = admin(&l, Method::DELETE, &format!("/api/v1/policies/{pid}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'policy.delete'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 1);
}

/// Windows service hardening (contract §26): publish checks (critical services refused, warned
/// ones only with `confirm_warnings`, both audited), the `services` inventory section and the
/// fleet views over it; a device that doesn't send the section is simply not counted (rule 5).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn windows_services_are_checked_at_publish_and_seen_across_the_fleet(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (_, p) = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Services"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let publish = |settings: Value, confirm: bool| {
        let l = &l;
        let pid = pid.clone();
        async move {
            admin(
                l,
                Method::POST,
                &format!("/api/v1/policies/{pid}/versions"),
                Some(json!({"settings": settings, "confirm_warnings": confirm})),
            )
            .await
        }
    };
    // Critical: refused even when confirmed.
    let (s, v) = publish(
        json!([{"type": "windows.service@1", "id": "dnscache", "value": {"name": "Dnscache", "startup": "disabled"}}]),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("can't be stopped"), "{v}");
    // The id must be the service name in lower case.
    let (s, _) = publish(
        json!([{"type": "windows.service@1", "id": "print", "value": {"name": "Spooler", "startup": "disabled"}}]),
        false,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // A warned service needs the confirmation.
    let settings = json!([
        {"type": "windows.service@1", "id": "spooler", "value": {"name": "Spooler", "startup": "disabled", "state": "stopped"}},
        {"type": "windows.service@1", "id": "windefend", "value": {"name": "WinDefend", "startup": "disabled"}},
        {"type": "mdm.agent_protection@1", "id": "default", "value": {"service_lock": true}}
    ]);
    let (s, v) = publish(settings.clone(), false).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("confirm_warnings"), "{v}");
    let (s, v) = publish(settings, true).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for action in [
        "policy.service_warnings_confirmed",
        "policy.agent_protection_lowered",
    ] {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
            .bind(action)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1, "{action}");
    }

    // Inventory: a Windows device with the section, a Linux device without it.
    let (_, group) = admin(
        &l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "PCs"})),
    )
    .await;
    let mut creds = vec![];
    for platform in ["windows", "linux"] {
        let (_, tok) = admin(
            &l,
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(json!({"platform": platform, "device_group_id": group["id"]})),
        )
        .await;
        let (s, _, e) = call(
            &l.device,
            Method::POST,
            "/device/v1/enroll",
            None,
            Some(json!({"token": tok["token"], "platform": platform, "hostname": format!("{platform}-1")})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
        creds.push(e["device_credential"].as_str().unwrap().to_string());
    }
    let (s, _, rep) = call(
        &l.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&creds[0]),
        Some(json!({"sections": {
            "services": {"items": [
                {"name": "Spooler", "display_name": "Print Spooler", "kind": "own_process",
                 "startup": "disabled", "state": "stopped", "future_field": 1},
                {"name": "VendorSvc", "display_name": "Vendor", "kind": "own_process",
                 "startup": "automatic", "state": "running",
                 "binary_path": r"C:\Program Files\Vendor App\svc.exe",
                 "findings": ["unquoted_path", "writable_folder"]}
            ]},
            "agent_protection": {"recovery": "on", "service_sid": "on", "folder_acls": "on",
                                 "service_lock": "on", "watchdog": "off"}
        }})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{rep}");
    assert!(
        rep["ignored"].as_array().is_none_or(|a| a.is_empty()),
        "{rep}"
    );
    let (s, _, _) = call(
        &l.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&creds[1]),
        Some(json!({"sections": {"os": {"version": "24.04"}}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let (s, f) = admin(&l, Method::GET, "/api/v1/services", None).await;
    assert_eq!(s, StatusCode::OK, "{f}");
    assert_eq!(f["total"], 2, "{f}");
    let spooler = &f["items"][0];
    assert_eq!(
        (spooler["name"].as_str(), spooler["devices"].as_i64()),
        (Some("Spooler"), Some(1))
    );
    assert_eq!(spooler["disabled"], 1);
    // The groups whose devices have it, for the console's links.
    assert_eq!(
        spooler["groups"],
        json!([{"id": group["id"], "name": "PCs", "devices": 1}])
    );
    let (_, f) = admin(
        &l,
        Method::GET,
        "/api/v1/services?finding=unquoted_path",
        None,
    )
    .await;
    assert_eq!(f["total"], 1, "{f}");
    assert_eq!(f["items"][0]["writable"], 1);
    let (_, f) = admin(&l, Method::GET, "/api/v1/services?q=print", None).await;
    assert_eq!(f["total"], 1, "{f}");
    let (s, d) = admin(&l, Method::GET, "/api/v1/services/spooler/devices", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(d.as_array().unwrap().len(), 1, "{d}");
    assert_eq!(d[0]["hostname"], "windows-1");
    assert_eq!(d[0]["group_id"], group["id"]);
    assert_eq!(d[0]["group_name"], "PCs");
    let (s, _) = admin(&l, Method::GET, "/api/v1/services?finding=nonsense", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, c) = admin(&l, Method::GET, "/api/v1/service-catalog", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(c["services"].as_array().unwrap().len() > 50);
}

/// Linux services (contract §52): the checks at publish, the `systemd_units` section and its
/// changes, and the fleet views with `platform=linux` beside the Windows ones.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn linux_services_are_checked_at_publish_and_seen_across_the_fleet(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let get = |path: &'static str| admin(&l, Method::GET, path, None);
    let (_, p) = admin(
        &l,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Linux services"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let publish = |value: Value, confirm: bool| {
        let l = &l;
        let path = format!("/api/v1/policies/{pid}/versions");
        async move {
            let settings =
                json!([{"type": "linux.systemd_unit@1", "id": value["name"], "value": value}]);
            admin(
                l,
                Method::POST,
                &path,
                Some(json!({"settings": settings, "confirm_warnings": confirm})),
            )
            .await
        }
    };
    for refused in [
        json!({"name": "dbus.service", "startup": "masked"}),
        json!({"name": "mydm-agent.service", "state": "running"}),
        json!({"name": "cups.service", "startup": "masked", "state": "running"}),
        json!({"name": "getty@.service", "startup": "enabled"}),
        json!({"name": "../x.service", "startup": "enabled"}),
        json!({"name": "cups.service", "startup": "automatic"}),
    ] {
        let (s, v) = publish(refused, true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let ssh = json!({"name": "sshd.service", "startup": "disabled", "state": "stopped"});
    let (s, v) = publish(ssh.clone(), false).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("confirm_warnings"), "{v}");
    let (s, v) = publish(ssh, true).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = publish(
        json!({"name": "cups.service", "startup": "masked", "state": "stopped"}),
        false,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    let (_, group) = admin(
        &l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Servers"})),
    )
    .await;
    let (s, v) = admin(
        &l,
        Method::PUT,
        &format!(
            "/api/v1/device-groups/{}/policies",
            group["id"].as_str().unwrap()
        ),
        Some(json!({"assignments": [{"policy_id": pid, "version": v["version"], "priority": 10}]})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (_, tok) = admin(
        &l,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": group["id"]})),
    )
    .await;
    let (s, _, e) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": tok["token"], "platform": "linux", "hostname": "web-1"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let cred = e["device_credential"].as_str().unwrap().to_string();
    let report = |cups: Value| {
        let (l, cred) = (&l, cred.clone());
        async move {
            let (s, _, rep) = call(
                &l.device,
                Method::POST,
                "/device/v1/inventory",
                Some(&cred),
                Some(json!({"sections": {"systemd_units": {"items": [
                    cups,
                    {"name": "vendor.service", "description": "Vendor", "type": "simple",
                     "startup": "static", "state": "failed", "user": "root",
                     "findings": ["failed", "writable_program"]}
                ]}}})),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{rep}");
            assert!(
                rep["ignored"].as_array().is_none_or(|a| a.is_empty()),
                "{rep}"
            );
        }
    };
    let cups = json!({"name": "cups.service", "description": "CUPS Scheduler", "type": "notify",
        "startup": "enabled", "state": "running", "user": "root",
        "triggered_by": ["cups.socket"], "future_field": 1});
    report(cups.clone()).await;
    let mut off = cups;
    (off["startup"], off["state"]) = (json!("masked"), json!("stopped"));
    report(off).await;
    // One change, of the one unit that changed.
    let changed: Vec<String> = sqlx::query_scalar(
        "SELECT item FROM inventory_changes WHERE section = 'systemd_units' AND change = 'changed'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(changed, ["cups.service"]);

    let (s, f) = get("/api/v1/services?platform=linux").await;
    assert_eq!(s, StatusCode::OK, "{f}");
    assert_eq!(f["total"], 2, "{f}");
    let cups = &f["items"][0];
    assert_eq!(cups["name"], "cups.service");
    assert_eq!(cups["display_name"], "CUPS Scheduler");
    assert_eq!((&cups["masked"], &cups["stopped"]), (&json!(1), &json!(1)));
    assert_eq!(cups["startup"]["masked"], 1);
    assert_eq!(cups["managed_by"][0]["name"], "Linux services", "{cups}");
    let vendor = &f["items"][1];
    assert_eq!(vendor["state"]["failed"], 1);
    assert_eq!(vendor["writable"], 1);
    assert_eq!(vendor["other_startup"], 1);
    assert_eq!(f["summary"]["devices_reporting"], 1);
    assert_eq!(f["summary"]["devices_with_findings"], 1);
    let (_, f) = get("/api/v1/services?platform=linux&finding=writable_program").await;
    assert_eq!(f["total"], 1, "{f}");
    let (_, d) = get("/api/v1/services/cups.service/devices?platform=linux&startup=masked").await;
    assert_eq!(d[0]["hostname"], "web-1", "{d}");
    assert_eq!(d[0]["account"], "root");
    // The Windows view, the default, doesn't see any of it.
    let (_, f) = get("/api/v1/services").await;
    assert_eq!(f["total"], 0, "{f}");
    for bad in [
        "/api/v1/services?platform=android",
        "/api/v1/services?platform=linux&finding=unquoted_path",
        "/api/v1/services?finding=writable_unit",
    ] {
        assert_eq!(get(bad).await.0, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (_, c) = get("/api/v1/service-catalog?platform=linux").await;
    assert!(c["services"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["name"] == "ssh.service" && e["also"][0] == "sshd.service"));
}

/// Windows Update server chosen on the Settings page (`windows_update.*`): every group's managed
/// policy points Windows PCs at it, one shot per change, and choosing nothing takes it away.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn windows_update_server_reaches_groups(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (s, g) = admin(
        &l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "PCs"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let pcs = g["id"].as_str().unwrap().to_string();
    let set = |v: Value| {
        let l = &l;
        async move {
            admin(
                l,
                Method::PATCH,
                "/api/v1/settings",
                Some(json!({ "values": v })),
            )
            .await
        }
    };
    // The group's update source and the version that carries it.
    let source = |group: String| {
        let l = &l;
        async move {
            let (_, a) = admin(
                l,
                Method::GET,
                &format!("/api/v1/device-groups/{group}/policies"),
                None,
            )
            .await;
            let Some(a) = a["assignments"].as_array().and_then(|a| a.first()).cloned() else {
                return (0, Value::Null);
            };
            let (pid, v) = (a["policy_id"].as_str().unwrap(), a["version"].clone());
            let (_, p) = admin(
                l,
                Method::GET,
                &format!("/api/v1/policies/{pid}/versions/{v}"),
                None,
            )
            .await;
            let settings = p["policy"]["settings"].as_array().unwrap();
            assert!(settings.iter().any(|s| s["type"] == "mdm.agent_config@1"));
            let found = settings
                .iter()
                .find(|s| s["type"] == "windows.update_source@1")
                .cloned()
                .unwrap_or(Value::Null);
            (v.as_i64().unwrap(), found)
        }
    };
    assert_eq!(source(pcs.clone()).await, (0, Value::Null));

    // A server without an address is refused, and nothing is stored.
    for choice in ["mydm", "wsus"] {
        let (s, v) = set(json!({"windows_update.source": choice})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let (s, _) = set(json!({"windows_update.source": "sccm"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(source(pcs.clone()).await.0, 0);

    // The organization's own WSUS server.
    let (s, v) = set(json!({
        "windows_update.source": "wsus",
        "windows_update.wsus_url": "http://wsus.corp.lan:8530/",
    }))
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (v1, u) = source(pcs.clone()).await;
    assert_eq!(u["value"]["server_url"], "http://wsus.corp.lan:8530");
    assert_eq!(u["value"]["block_internet"], false);
    assert_eq!(u["platforms"], json!(["windows"]));
    let (s, _) = set(json!({"windows_update.wsus_url": null})).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "the address is needed while chosen"
    );

    // MyDM now takes in no update catalog and approves no Windows updates or drivers.
    let (s, sync) = admin(&l, Method::GET, "/api/v1/os-updates/catalog-sync", None).await;
    assert_eq!((s, &sync["own_wsus"]), (StatusCode::OK, &json!(true)));
    assert_eq!(sync["next_run"], Value::Null);
    for (uri, body) in [
        ("/api/v1/os-updates/catalog-sync", json!({})),
        ("/api/v1/os-updates/file-downloads", json!({})),
        (
            "/api/v1/os-updates/import",
            json!({"catalog_sha256": "a".repeat(64)}),
        ),
        (
            "/api/v1/update-approvals",
            json!({"item_kind": "os_update", "item_id": "00000000-0000-0000-0000-000000000001", "action": "install"}),
        ),
        (
            "/api/v1/drivers/00000000-0000-0000-0000-000000000001/approve",
            json!({"action": "install"}),
        ),
    ] {
        let (s, v) = admin(&l, Method::POST, uri, Some(body)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{uri}: {v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("own WSUS server"),
            "{v}"
        );
    }
    let (s, d) = admin(&l, Method::GET, "/api/v1/drivers", None).await;
    assert_eq!(
        (s, &d["own_wsus"], &d["lookups"]["discovery"]),
        (StatusCode::OK, &json!(true), &json!(false))
    );

    // Agent timing keeps it, and an unrelated change publishes nothing.
    let (s, _) = set(json!({"agent.poll_interval_secs": 120})).await;
    assert_eq!(s, StatusCode::OK);
    let (v2, u) = source(pcs.clone()).await;
    assert!(v2 > v1);
    assert_eq!(u["value"]["server_url"], "http://wsus.corp.lan:8530");
    set(json!({"branding.organization": "Example"})).await;
    assert_eq!(source(pcs.clone()).await.0, v2);

    // MyDM's own function, at an address given for it; a new group gets it too.
    let (s, v) = set(json!({
        "windows_update.source": "mydm",
        "windows_update.mydm_url": "https://mdm.example:8443",
        "windows_update.install": "notify",
    }))
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, u) = source(pcs.clone()).await;
    assert_eq!(u["value"]["server_url"], "https://mdm.example:8443");
    assert_eq!(u["value"]["install"], "notify");

    // Groups made outside the API (first-run wizard) are caught up by the round, once.
    let mut tx = pool.begin().await.unwrap();
    let late = mdm_db::groups::create(&mut tx, DEFAULT_TENANT_ID, "Late")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(mdm_api::windows_update::round(&l.state).await.unwrap(), 1);
    assert_eq!(mdm_api::windows_update::round(&l.state).await.unwrap(), 0);
    let (_, u) = source(late.id.to_string()).await;
    assert_eq!(u["value"]["server_url"], "https://mdm.example:8443");

    // A server that handed out the agents' name before an upgrade: the round publishes the
    // console's address to every group, once, with nothing done by hand.
    let (s, _) = set(json!({"windows_update.mydm_url": "https://mydm-device.mdm.example"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "nothing Windows can reach");
    let mut upgraded = l.state.clone();
    upgraded.windows_update_url = mdm_api::windows_update::own_address(
        "https://mydm-device.mdm.example",
        Some("https://mdm.example"),
        true,
    );
    let mut conn = pool.acquire().await.unwrap();
    sqlx::query("UPDATE server_settings SET value = to_jsonb($1::text) WHERE key = 'windows_update.mydm_url'")
        .bind("https://mydm-device.mdm.example")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(mdm_api::windows_update::round(&upgraded).await.unwrap(), 2);
    assert_eq!(mdm_api::windows_update::round(&upgraded).await.unwrap(), 0);
    for g in [pcs.clone(), late.id.to_string()] {
        let (_, u) = source(g).await;
        assert_eq!(u["value"]["server_url"], "https://mdm.example");
    }

    // Not managed: taken out, so agents put the PCs' previous settings back.
    let (s, _) = set(json!({"windows_update.source": "unmanaged"})).await;
    assert_eq!(s, StatusCode::OK);
    let (v, u) = source(pcs.clone()).await;
    assert!(v > v2);
    assert_eq!(u, Value::Null);
    assert_eq!(mdm_api::windows_update::round(&l.state).await.unwrap(), 0);
}
