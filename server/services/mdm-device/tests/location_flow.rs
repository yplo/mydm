// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Location and lost mode (docs/contracts/v1.md §42.6): reports accepted and idempotent; sites
//! matched by BSSID, SSID and subnet; `not_allowed` for a work profile outside lost mode and for
//! personal phones; retention prune; a device that never reports stays "not reported"; RBAC and
//! audited reads; lost-mode commands signed, checked and acknowledged; `locate` acknowledged
//! `unsupported` by an older agent.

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
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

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
    let r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(app, m, uri, Some(ADMIN), body).await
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

struct Lab {
    pool: PgPool,
    api: Router,
    dev: Router,
}

async fn lab(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let dev = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    signing(&api).await;
    Lab { pool, api, dev }
}

async fn enroll(l: &Lab, serial: &str) -> (String, String) {
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux"})),
    )
    .await;
    let (s, e) = call(
        &l.dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": t["token"], "platform": "linux", "serial": serial})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().to_string(),
        e["device_credential"].as_str().unwrap().to_string(),
    )
}

async fn report(l: &Lab, cred: &str, locations: Value) -> (StatusCode, Value) {
    call(
        &l.dev,
        Method::POST,
        "/device/v1/locations",
        Some(cred),
        Some(json!({ "locations": locations })),
    )
    .await
}

async fn set_mode(pool: &PgPool, device: &str, mode: &str) {
    sqlx::query("UPDATE devices SET management_mode = $2 WHERE id = $1")
        .bind(Uuid::parse_str(device).unwrap())
        .bind(mode)
        .execute(pool)
        .await
        .unwrap();
}

async fn ack(l: &Lab, cred: &str, device: &str, ty: &str, status: &str) {
    let cmd: Uuid = sqlx::query_scalar(
        "SELECT id FROM device_commands WHERE device_id = $1 AND type = $2 ORDER BY id DESC LIMIT 1",
    )
    .bind(Uuid::parse_str(device).unwrap())
    .bind(ty)
    .fetch_one(&l.pool)
    .await
    .unwrap();
    let (s, v) = call(
        &l.dev,
        Method::POST,
        "/device/v1/acks",
        Some(cred),
        Some(json!({"results": [{"command_id": cmd, "status": status}]})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
}

async fn audit_count(pool: &PgPool, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
        .bind(action)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn command_status(pool: &PgPool, device: &str, ty: &str) -> String {
    sqlx::query_scalar(
        "SELECT status FROM device_commands WHERE device_id = $1 AND type = $2 ORDER BY id DESC LIMIT 1",
    )
    .bind(Uuid::parse_str(device).unwrap())
    .bind(ty)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn reports_sites_and_reads(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (dev, cred) = enroll(&l, "SN-LOC-0001").await;
    let (quiet, _) = enroll(&l, "SN-LOC-0002").await;

    // Sites by BSSID, SSID and subnet.
    for site in [
        json!({"name": "Warehouse", "lat": 1.30, "lon": 103.80, "bssids": ["AA:BB:CC:DD:EE:01"]}),
        json!({"name": "Office", "lat": 1.28, "lon": 103.85, "ssids": ["Office-WiFi"]}),
        json!({"name": "Depot", "building": "B2", "subnets": ["10.20.0.0/16"]}),
    ] {
        let (s, v) = admin(&l.api, Method::POST, "/api/v1/location-sites", Some(site)).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
    }
    let (s, _) = admin(
        &l.api,
        Method::POST,
        "/api/v1/location-sites",
        Some(json!({"name": "bad", "bssids": ["nope"]})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = admin(
        &l.api,
        Method::POST,
        "/api/v1/location-sites",
        Some(json!({"name": "office"})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "names are unique regardless of case"
    );

    let batch = json!([
        {"at": "2026-12-03T09:00:00Z", "trigger": "scheduled", "lat": 1.3521, "lon": 103.8198, "accuracy_m": 12.5, "source": "gps", "battery_percent": 80},
        {"at": "2026-12-03T09:15:00Z", "trigger": "scheduled", "wifi": {"bssid": "aa:bb:cc:dd:ee:01", "ssid": "Office-WiFi"}},
        {"at": "2026-12-03T09:30:00Z", "trigger": "network_change", "wifi": {"ssid": "Office-WiFi"}},
        {"at": "2026-12-03T09:45:00Z", "trigger": "shutdown", "source": "cached"},
    ]);
    let (s, v) = report(&l, &cred, batch.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["accepted"], 4);
    let (_, v) = report(&l, &cred, batch).await;
    assert_eq!(
        v["accepted"], 0,
        "the same reports again are not stored twice"
    );
    let (s, _) = report(
        &l,
        &cred,
        json!([{"at": "2026-12-03T10:00:00Z", "trigger": "scheduled", "lat": 99.0, "lon": 1.0}]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Subnet: from the device's network inventory.
    sqlx::query(
        "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
         VALUES ($1, 'network', $2, 'x', now())",
    )
    .bind(Uuid::parse_str(&dev).unwrap())
    .bind(json!({"interfaces": [{"name": "wlan0", "mac": "02:00:00:00:00:01", "addresses": ["10.20.3.4/16", "fe80::1/64", "garbage"]}]}))
    .execute(&l.pool)
    .await
    .unwrap();
    let (_, v) = report(
        &l,
        &cred,
        json!([{"at": "2026-12-03T10:00:00Z", "trigger": "boot"}]),
    )
    .await;
    assert_eq!(v["accepted"], 1);

    let (s, v) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/locations"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["reported"], true);
    let items = v["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 5);
    let at = |t: &str| items.iter().find(|r| r["at"] == t).unwrap().clone();
    assert_eq!(at("2026-12-03T10:00:00Z")["site_name"], "Depot");
    assert_eq!(at("2026-12-03T09:30:00Z")["site_name"], "Office");
    assert_eq!(
        at("2026-12-03T09:30:00Z")["lat"],
        1.28,
        "the site's position stands in"
    );
    assert_eq!(
        at("2026-12-03T09:15:00Z")["site_name"],
        "Warehouse",
        "BSSID wins over SSID"
    );
    assert!(at("2026-12-03T09:45:00Z")["site_name"].is_null());

    // A device that never reported: "not reported", not an unknown place.
    let (_, v) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{quiet}/locations"),
        None,
    )
    .await;
    assert_eq!(v["reported"], false);
    let (_, v) = admin(&l.api, Method::GET, "/api/v1/locations/latest", None).await;
    let latest = v["items"].as_array().unwrap();
    assert_eq!(latest.len(), 1);
    assert_eq!(latest[0]["trigger"], "boot");
    assert_eq!(
        audit_count(&l.pool, "device.location_viewed").await,
        3,
        "every read is audited"
    );

    // RBAC: Helpdesk and Read-only can't see locations, locate or start lost mode.
    for role in ["helpdesk", "read_only"] {
        let (_, t) = admin(
            &l.api,
            Method::POST,
            "/api/v1/api-tokens",
            Some(json!({"name": role, "role": role})),
        )
        .await;
        let tok = t["token"].as_str().unwrap().to_string();
        for (m, uri) in [
            (Method::GET, format!("/api/v1/devices/{dev}/locations")),
            (Method::GET, "/api/v1/locations/latest".to_string()),
            (Method::POST, format!("/api/v1/devices/{dev}/locate")),
            (Method::POST, format!("/api/v1/devices/{dev}/lost-mode")),
            (Method::POST, "/api/v1/location-sites".to_string()),
        ] {
            let (s, _) = call(
                &l.api,
                m,
                &uri,
                Some(&tok),
                Some(json!({"message": "x", "name": "x"})),
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{role} {uri}");
        }
        let (s, _) = call(
            &l.api,
            Method::POST,
            &format!("/api/v1/devices/{dev}/commands"),
            Some(&tok),
            Some(json!({"type": "start_lost_mode", "params": {"message": "x"}})),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "{role} through the commands endpoint"
        );
    }

    // Retention: reports received long ago go.
    sqlx::query(
        "UPDATE device_locations SET received_at = now() - interval '40 days' WHERE trigger = 'scheduled'",
    )
    .execute(&l.pool)
    .await
    .unwrap();
    let pruned = mdm_db::locations::prune(
        &l.pool,
        DEFAULT_TENANT_ID,
        chrono::Utc::now() - chrono::Duration::days(30),
    )
    .await
    .unwrap();
    assert_eq!(pruned, 2);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn modes_lost_mode_and_locate(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (cope, cope_cred) = enroll(&l, "SN-COPE-0001").await;
    let (byod, byod_cred) = enroll(&l, "SN-BYOD-0001").await;
    set_mode(&l.pool, &cope, "cope_work_profile").await;
    set_mode(&l.pool, &byod, "byod_work_profile").await;
    let one =
        json!([{"at": "2026-12-03T09:00:00Z", "trigger": "scheduled", "lat": 1.0, "lon": 1.0}]);

    // A company-owned work profile reports only in lost mode; a personal phone never.
    let (s, v) = report(&l, &cope_cred, one.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], "not_allowed");
    let (s, _) = report(&l, &byod_cred, one).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Lost mode: parameters checked, the command signed and queued.
    let lost = format!("/api/v1/devices/{cope}/lost-mode");
    for bad in [
        json!({}),
        json!({"message": "x", "phone": "call me"}),
        json!({"message": "x", "wipe_after_hours": 9999}),
    ] {
        let (s, _) = admin(&l.api, Method::POST, &lost, Some(bad.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (s, c) = admin(
        &l.api,
        Method::POST,
        &lost,
        Some(json!({"message": "This phone belongs to Acme. Please call us.", "phone": "+65 6123 4567"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{byod}/lost-mode"),
        Some(json!({"message": "x"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "a personal phone has no lost mode");

    // In lost mode it reports; the device acknowledges the start.
    let (s, v) = report(
        &l,
        &cope_cred,
        json!([{"at": "2026-12-03T09:00:00Z", "trigger": "lost_mode", "lat": 1.0, "lon": 1.0}]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    ack(&l, &cope_cred, &cope, "start_lost_mode", "done").await;
    let (_, v) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{cope}/locations"),
        None,
    )
    .await;
    assert_eq!(v["lost_mode"], true);
    assert_eq!(v["items"].as_array().unwrap().len(), 1);

    // Stop: audited; reporting ends again.
    let (s, _) = admin(&l.api, Method::DELETE, &lost, None).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(audit_count(&l.pool, "device.lost_mode_started").await, 1);
    assert_eq!(audit_count(&l.pool, "device.lost_mode_stopped").await, 1);
    let (s, _) = report(
        &l,
        &cope_cred,
        json!([{"at": "2026-12-03T09:10:00Z", "trigger": "scheduled"}]),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // locate: an older agent acknowledges it unsupported.
    let (s, c) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{cope}/locate"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    ack(&l, &cope_cred, &cope, "locate", "unsupported").await;
    assert_eq!(
        command_status(&l.pool, &cope, "locate").await,
        "unsupported"
    );
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{byod}/locate"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
}
