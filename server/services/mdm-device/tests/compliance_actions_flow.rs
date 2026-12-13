// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance actions (docs/design/compliance-configuration.md, "Actions when a device isn't
//! compliant"): a group's plan tells the user at once, quarantines after its wait and locks
//! later; a RADIUS server or NAC sees the quarantine by MAC, certificate or serial; a device
//! compliant again is released; a manual quarantine stays until released by hand; a device
//! that reports nothing is never acted on (rule 5); work apps on Android are paused and
//! resumed once compliant, even when the plan is gone by then.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    let body = match body {
        Some(b) => {
            r = r.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(r.body(body).unwrap()).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[9; 32]);
    let (_, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (_, k) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(k["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
    }
}

async fn device(
    pool: &PgPool,
    group: Uuid,
    name: &str,
    mac: &str,
    compliance: Option<&str>,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO devices (id, tenant_id, platform, hostname, serial, device_group_id, compliance)
         VALUES ($1, $2, 'windows', $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(DEFAULT_TENANT_ID)
    .bind(name)
    .bind(format!("SN-{name}"))
    .bind(group)
    .bind(compliance)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
         VALUES ($1, 'network', $2, 'x', now())",
    )
    .bind(id)
    .bind(json!({"interfaces": [{"name": "Ethernet", "mac": mac, "addresses": []}]}))
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn commands(pool: &PgPool, device: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT type FROM device_commands WHERE device_id = $1 ORDER BY id")
        .bind(device)
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn set(pool: &PgPool, device: Uuid, compliance: &str) {
    sqlx::query("UPDATE devices SET compliance = $2 WHERE id = $1")
        .bind(device)
        .bind(compliance)
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn plan_notifies_quarantines_locks_and_releases(pool: PgPool) {
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Office"})),
    )
    .await;
    let group: Uuid = g["id"].as_str().unwrap().parse().unwrap();
    let plan_url = format!("/api/v1/device-groups/{group}/compliance-actions");

    // Bad plans are refused.
    for bad in [
        json!({"steps": []}),
        json!({"steps": [{"after_hours": 0, "action": "wipe"}]}),
        json!({"steps": [{"after_hours": 0, "action": "quarantine", "vlan": "no spaces"}]}),
    ] {
        let (s, v) = admin(&api, Method::PUT, &plan_url, Some(bad.clone())).await;
        assert!(s.is_client_error(), "{bad}: {s} {v}");
    }
    let (s, p) = admin(
        &api,
        Method::PUT,
        &plan_url,
        Some(json!({"steps": [
            {"after_hours": 24, "action": "lock"},
            {"after_hours": 0, "action": "notify", "message": "Install the latest updates."},
            {"after_hours": 0, "action": "quarantine", "vlan": "quarantine-99"},
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(p["steps"][0]["action"], "notify", "sorted by wait: {p}");

    let bad = device(
        &pool,
        group,
        "pc-bad",
        "00:1A:2B:3C:4D:5E",
        Some("non_compliant"),
    )
    .await;
    let good = device(
        &pool,
        group,
        "pc-good",
        "00:1A:2B:3C:4D:5F",
        Some("compliant"),
    )
    .await;
    let silent = device(&pool, group, "pc-old-agent", "00:1A:2B:3C:4D:60", None).await;

    let (s, r) = admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(
        r,
        json!({"notified": 1, "quarantined": 1, "apps_paused": 0, "apps_resumed": 0, "locked": 0, "released": 0, "failed": 0})
    );
    assert_eq!(commands(&pool, bad).await, ["message"]);
    assert!(commands(&pool, good).await.is_empty());
    assert!(
        commands(&pool, silent).await.is_empty(),
        "rule 5: nothing reported, nothing done"
    );

    // The NAC sees it by MAC (any notation), serial or certificate; others are allowed.
    let (_, l) = admin(
        &api,
        Method::GET,
        "/api/v1/nac/lookup?mac=001a.2b3c.4d5e",
        None,
    )
    .await;
    assert_eq!(l["access"], "quarantine", "{l}");
    assert_eq!(l["vlan"], "quarantine-99");
    assert_eq!(l["device_id"], json!(bad));
    let (_, l) = admin(
        &api,
        Method::GET,
        "/api/v1/nac/lookup?serial=SN-pc-good",
        None,
    )
    .await;
    assert_eq!(l["access"], "allow", "{l}");
    let (_, l) = admin(
        &api,
        Method::GET,
        "/api/v1/nac/lookup?mac=00-1a-2b-3c-4d-60",
        None,
    )
    .await;
    assert_eq!(
        (l["access"].as_str(), l["compliance"].as_str()),
        (Some("allow"), Some("unknown"))
    );
    let (_, l) = admin(
        &api,
        Method::GET,
        "/api/v1/nac/lookup?mac=02:00:00:00:00:01",
        None,
    )
    .await;
    assert_eq!(l, json!({"found": false, "access": "unknown"}));
    let (s, _) = admin(&api, Method::GET, "/api/v1/nac/lookup?mac=nope", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, q) = admin(&api, Method::GET, "/api/v1/nac/quarantined", None).await;
    assert_eq!(q["items"][0]["macs"], json!(["00:1a:2b:3c:4d:5e"]), "{q}");

    // Nothing new in the next round; a day later the lock follows.
    let (_, r) = admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    assert_eq!(r["notified"], 0);
    sqlx::query(
        "UPDATE device_noncompliance SET since = since - interval '25 hours' WHERE device_id = $1",
    )
    .bind(bad)
    .execute(&pool)
    .await
    .unwrap();
    let (_, r) = admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    assert_eq!(r["locked"], 1, "{r}");
    assert_eq!(commands(&pool, bad).await, ["message", "lock"]);

    // Compliant again: released.
    set(&pool, bad, "compliant").await;
    let (_, r) = admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    assert_eq!(r["released"], 1, "{r}");
    let (_, l) = admin(
        &api,
        Method::GET,
        "/api/v1/nac/lookup?mac=00:1a:2b:3c:4d:5e",
        None,
    )
    .await;
    assert_eq!(l["access"], "allow", "{l}");

    // A manual quarantine stays while the device is compliant, until released by hand.
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{good}/quarantine"),
        Some(json!({"reason": "lost and found", "vlan": "v900"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    let (_, l) = admin(
        &api,
        Method::GET,
        "/api/v1/nac/lookup?serial=SN-pc-good",
        None,
    )
    .await;
    assert_eq!(
        (l["access"].as_str(), l["vlan"].as_str()),
        (Some("quarantine"), Some("v900"))
    );
    let (s, _) = admin(
        &api,
        Method::DELETE,
        &format!("/api/v1/devices/{good}/quarantine"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, l) = admin(
        &api,
        Method::GET,
        "/api/v1/nac/lookup?serial=SN-pc-good",
        None,
    )
    .await;
    assert_eq!(l["access"], "allow");

    // Without a plan, non-compliance is only counted.
    let (s, _) = admin(&api, Method::DELETE, &plan_url, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    set(&pool, good, "non_compliant").await;
    let (_, r) = admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    assert_eq!(
        r,
        json!({"notified": 0, "quarantined": 0, "apps_paused": 0, "apps_resumed": 0, "locked": 0, "released": 0, "failed": 0})
    );
    let (_, list) = admin(&api, Method::GET, "/api/v1/compliance/actions", None).await;
    assert_eq!(list["plans"], json!([]));
    assert_eq!(list["devices"][0]["device_id"], json!(good), "{list}");

    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'compliance.action'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 3);
}

async fn platform(pool: &PgPool, device: Uuid, platform: &str) {
    sqlx::query("UPDATE devices SET platform = $2 WHERE id = $1")
        .bind(device)
        .bind(platform)
        .execute(pool)
        .await
        .unwrap();
}

async fn params(pool: &PgPool, device: Uuid) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT params FROM device_commands WHERE device_id = $1 AND type = 'pause_work_apps' ORDER BY id",
    )
    .bind(device)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn plan_pauses_work_apps_on_android_and_resumes_them(pool: PgPool) {
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Phones"})),
    )
    .await;
    let group: Uuid = g["id"].as_str().unwrap().parse().unwrap();
    let plan_url = format!("/api/v1/device-groups/{group}/compliance-actions");
    let (s, p) = admin(
        &api,
        Method::PUT,
        &plan_url,
        Some(json!({"steps": [{"after_hours": 4, "action": "pause_work_apps"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let phone = device(
        &pool,
        group,
        "phone",
        "02:00:00:00:10:01",
        Some("non_compliant"),
    )
    .await;
    platform(&pool, phone, "android").await;
    let pc = device(
        &pool,
        group,
        "pc",
        "02:00:00:00:10:02",
        Some("non_compliant"),
    )
    .await;
    let old = device(&pool, group, "old-phone", "02:00:00:00:10:03", None).await;
    platform(&pool, old, "android").await;

    // Not before the wait.
    let (_, r) = admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    assert_eq!(r["apps_paused"], 0, "{r}");
    sqlx::query("UPDATE device_noncompliance SET since = since - interval '5 hours'")
        .execute(&pool)
        .await
        .unwrap();
    let (_, r) = admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    assert_eq!(r["apps_paused"], 1, "{r}");
    assert_eq!(params(&pool, phone).await, [json!({"paused": true})]);
    assert!(
        commands(&pool, pc).await.is_empty(),
        "Android only: skipped on a PC"
    );
    assert!(
        commands(&pool, old).await.is_empty(),
        "rule 5: nothing reported, nothing done"
    );
    let skipped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'compliance.action' AND detail ? 'skipped'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(skipped, 1);
    // Once only.
    let (_, r) = admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    assert_eq!(r["apps_paused"], 0, "{r}");

    // The plan goes away, then the phone is compliant again: its apps are still resumed.
    let (s, _) = admin(&api, Method::DELETE, &plan_url, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    set(&pool, phone, "compliant").await;
    set(&pool, pc, "compliant").await;
    let (_, r) = admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    assert_eq!(r["apps_resumed"], 1, "{r}");
    assert_eq!(
        params(&pool, phone).await,
        [json!({"paused": true}), json!({"paused": false})]
    );
    assert!(commands(&pool, pc).await.is_empty());
    let (_, r) = admin(&api, Method::POST, "/api/v1/compliance/actions/run", None).await;
    assert_eq!(r["apps_resumed"], 0, "{r}");
}
