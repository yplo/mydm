// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Devices don't show twice: re-enrolling the same hardware retires the old record, and a completed
//! unenroll retires the device (PLAN.md, Unenrollment; Device registry).

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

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

async fn enroll(admin: &Router, device: &Router, serial: &str) -> (String, String) {
    let (_, t) = call(
        admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "linux"})),
    )
    .await;
    let (s, e) = call(
        device,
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

async fn listed(admin: &Router) -> Vec<String> {
    let (_, v) = call(
        admin,
        Method::GET,
        "/api/v1/devices?hide_retired=true",
        Some(ADMIN),
        None,
    )
    .await;
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap().to_string())
        .collect()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn reenrollment_and_unenroll_retire(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()).with_kek(kek));

    let (first, first_cred) = enroll(&admin, &device, "VMware-56 4d 1a 2b").await;
    let (second, _) = enroll(&admin, &device, "VMware-56 4d 1a 2b").await;
    let (other, _) = enroll(&admin, &device, "None").await; // placeholder serials never match
    let (other2, _) = enroll(&admin, &device, "None").await;
    let ids = listed(&admin).await;
    assert!(
        !ids.contains(&first),
        "old record of the same hardware is retired"
    );
    assert!(ids.contains(&second) && ids.contains(&other) && ids.contains(&other2));
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{first}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(d["status"], "retired");
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/checkin",
        Some(&first_cred),
        Some(json!({})),
    )
    .await;
    assert_ne!(s, StatusCode::OK, "a retired record can't sign in");
    // Without the filter, everything is still listed (unchanged default).
    let (_, all) = call(&admin, Method::GET, "/api/v1/devices", Some(ADMIN), None).await;
    assert_eq!(all["items"].as_array().unwrap().len(), 4);

    // A completed unenroll retires the device. Commands need signing keys; record one directly.
    let cmd = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO device_commands (id, tenant_id, device_id, type, params, envelope, kid, issued_at, expires_at, created_by, status)
         VALUES ($1, $2, $3, 'unenroll', '{}', '{}', 'k', now(), now() + interval '1 day', 'test', 'queued')",
    )
    .bind(cmd)
    .bind(DEFAULT_TENANT_ID)
    .bind(uuid::Uuid::parse_str(&other).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let other_cred = enroll_cred_for(&pool, &other).await;
    let (s, v) = call(
        &device,
        Method::POST,
        "/device/v1/acks",
        Some(&other_cred),
        Some(json!({"results": [{"command_id": cmd, "status": "done"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!listed(&admin).await.contains(&other));
}

/// Replace a device's credential with a known one (test helper).
async fn enroll_cred_for(pool: &PgPool, id: &str) -> String {
    let cred = mdm_core::secrets::generate_secret("mdmdev");
    sqlx::query("UPDATE devices SET credential_hash = $2 WHERE id = $1")
        .bind(uuid::Uuid::parse_str(id).unwrap())
        .bind(mdm_core::secrets::hash_secret(&cred))
        .execute(pool)
        .await
        .unwrap();
    cred
}

/// Serial, IMEIs and asset tag come from the inventory; an admin's asset tag wins; search finds
/// devices by any of them.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn identity_details_and_search(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()));
    let (_, t) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "android"})),
    )
    .await;
    let inv = json!({"sections": {"hardware": {"serial": "R5GL66SYT4E", "asset_tag": "No Asset Tag", "imeis": ["356938035643809", "35693803564381x"]}}});
    let (s, e) = call(
        &device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": t["token"], "platform": "android", "inventory": inv})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let id = e["device_id"].as_str().unwrap().to_string();
    let cred = e["device_credential"].as_str().unwrap().to_string();
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(d["serial"], "R5GL66SYT4E");
    assert_eq!(
        d["imeis"],
        json!(["356938035643809"]),
        "invalid IMEIs dropped"
    );
    assert!(d["asset_tag"].is_null(), "placeholder tags ignored");

    // The device reports a real tag; then an admin sets one, which the device can't overwrite.
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(json!({"sections": {"hardware": {"asset_tag": "BIOS-778"}}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(
        (d["asset_tag"].as_str(), d["asset_tag_source"].as_str()),
        (Some("BIOS-778"), Some("device"))
    );
    let (s, d) = call(
        &admin,
        Method::PATCH,
        &format!("/api/v1/devices/{id}"),
        Some(ADMIN),
        Some(json!({"asset_tag": "IT-00421"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    call(
        &device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(json!({"sections": {"hardware": {"asset_tag": "BIOS-999"}}})),
    )
    .await;
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(d["asset_tag"], "IT-00421");

    for q in ["it-004", "SYT4E", "35693803564"] {
        let (_, l) = call(
            &admin,
            Method::GET,
            &format!("/api/v1/devices?q={q}"),
            Some(ADMIN),
            None,
        )
        .await;
        assert_eq!(l["items"].as_array().unwrap().len(), 1, "search {q}");
    }
    let (_, l) = call(
        &admin,
        Method::GET,
        "/api/v1/devices?q=nothing-like-this",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(l["items"].as_array().unwrap().len(), 0);
}

/// Installed apps collated across devices, by platform, with versions and device counts.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn installed_apps_across_devices(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()));
    let mut ids = vec![];
    for (platform, ver) in [("android", "1.0"), ("android", "1.1"), ("linux", "2.0")] {
        let (_, t) = call(
            &admin,
            Method::POST,
            "/api/v1/enrollment-tokens",
            Some(ADMIN),
            Some(json!({"platform": platform})),
        )
        .await;
        let key = if platform == "android" {
            "com.example.chat"
        } else {
            "deb:chat"
        };
        let inv = json!({"sections": {"apps": [
            {"app_key": key, "name": "Chat", "version": ver, "publisher": "Example"},
            {"app_key": format!("{platform}:base"), "name": "Base system", "version": "1", "source": "os"}
        ]}});
        let (s, e) = call(
            &device,
            Method::POST,
            "/device/v1/enroll",
            None,
            Some(json!({"token": t["token"], "platform": platform, "inventory": inv})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
        ids.push(e["device_id"].as_str().unwrap().to_string());
    }
    let (s, l) = call(
        &admin,
        Method::GET,
        "/api/v1/installed-apps",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    let apps = l.as_array().unwrap();
    assert_eq!(apps.len(), 2, "OS packages left out by default: {l}");
    let android = apps.iter().find(|a| a["platform"] == "android").unwrap();
    assert_eq!(android["devices"], 2);
    assert_eq!(android["versions"].as_array().unwrap().len(), 2);
    let (_, l) = call(
        &admin,
        Method::GET,
        "/api/v1/installed-apps?include_os=true&platform=linux",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(l.as_array().unwrap().len(), 2);
    let (_, l) = call(
        &admin,
        Method::GET,
        "/api/v1/installed-apps?q=nope",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(l.as_array().unwrap().len(), 0);
    let (_, d) = call(
        &admin,
        Method::GET,
        "/api/v1/installed-apps/devices?app_key=com.example.chat",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(d.as_array().unwrap().len(), 2);

    // The catalog's "Seen on devices" filter: apps no catalog app stands for. Adding one files it
    // under its package (Android, Linux) with the publisher devices report; it then leaves the list.
    let seen = |q: &'static str| {
        let admin = admin.clone();
        async move {
            let (s, l) = call(&admin, Method::GET, q, Some(ADMIN), None).await;
            assert_eq!(s, StatusCode::OK, "{l}");
            l.as_array().unwrap().len()
        }
    };
    assert_eq!(seen("/api/v1/installed-apps?not_in_catalog=true").await, 2);
    let (s, a) = call(
        &admin,
        Method::POST,
        "/api/v1/installed-apps/catalog",
        Some(ADMIN),
        Some(json!({"platform": "android", "app_key": "com.example.chat"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    assert_eq!(a["app"]["identifier"], "com.example.chat");
    assert_eq!(a["app"]["name"], "Chat");
    assert_eq!(a["app"]["publisher"], "Example");
    let (s, again) = call(
        &admin,
        Method::POST,
        "/api/v1/installed-apps/catalog",
        Some(ADMIN),
        Some(json!({"platform": "android", "app_key": "com.example.chat"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(again["app"]["id"], a["app"]["id"]);
    assert_eq!(seen("/api/v1/installed-apps?not_in_catalog=true").await, 1);
    assert_eq!(
        seen("/api/v1/installed-apps?not_in_catalog=true&platform=android").await,
        0
    );
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/installed-apps/catalog",
        Some(ADMIN),
        Some(json!({"platform": "linux", "app_key": "deb:nothing"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
