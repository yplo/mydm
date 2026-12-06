// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Android work profiles (contract §31): tokens bound to a management mode, the public BYOD page,
//! and the personal phone's privacy: the server drops hardware ids and networks from a BYOD
//! device's enrollment and inventory even when the agent sends them.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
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

async fn token(admin: &Router, mode: Option<&str>) -> String {
    let mut body = json!({"platform": "android", "max_uses": 5});
    if let Some(m) = mode {
        body["management_mode"] = json!(m);
    }
    let (s, t) = call(
        admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    assert_eq!(t["enrollment_token"]["management_mode"], json!(mode));
    t["token"].as_str().unwrap().to_string()
}

async fn enroll(
    device: &Router,
    token: &str,
    mode: Option<&str>,
    serial: &str,
) -> (StatusCode, Value) {
    let mut body = json!({
        "token": token, "platform": "android", "hostname": "Pixel", "serial": serial,
        "inventory": {"sections": {
            "hardware": {"model": "Pixel", "serial": serial, "imeis": ["35000000000001"]},
            "network": {"interfaces": [{"name": "wlan0"}]}
        }}
    });
    if let Some(m) = mode {
        body["management_mode"] = json!(m);
    }
    call(device, Method::POST, "/device/v1/enroll", None, Some(body)).await
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn tokens_bind_the_management_mode(opts: PgPoolOptions, connect: PgConnectOptions) {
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

    // A mode needs an Android token and a known value.
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "linux", "management_mode": "byod_work_profile"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "android", "management_mode": "kiosk_only"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // A BYOD token refuses a fully managed phone (and one that names no mode).
    let byod = token(&admin, Some("byod_work_profile")).await;
    let (s, e) = enroll(&device, &byod, Some("fully_managed"), "S1").await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
    assert_eq!(e["error"]["code"], "enrollment_denied");
    let (s, _) = enroll(&device, &byod, None, "S1").await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // A fully managed token refuses a work profile.
    let fm = token(&admin, Some("fully_managed")).await;
    let (s, _) = enroll(&device, &fm, Some("byod_work_profile"), "S2").await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // A company-owned token also takes a phone that fell back to fully managed (Android 8 to 10).
    let cope = token(&admin, Some("cope_work_profile")).await;
    let (s, e) = enroll(&device, &cope, Some("fully_managed"), "S3").await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let (s, e) = enroll(&device, &cope, Some("byod_work_profile"), "S4").await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");

    // A token without a mode accepts any mode (tokens made before modes existed).
    let any = token(&admin, None).await;
    let (s, e) = enroll(&device, &any, Some("cope_work_profile"), "S5").await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let id = e["device_id"].as_str().unwrap();
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(d["management_mode"], "cope_work_profile");
    assert_eq!(d["serial"], "S5");

    // An unknown mode is refused before the token is spent.
    let (s, _) = enroll(&device, &any, Some("something_else"), "S6").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_personal_phone_keeps_its_hardware_ids_and_networks(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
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
    let byod = token(&admin, Some("byod_work_profile")).await;
    let (s, e) = enroll(&device, &byod, Some("byod_work_profile"), "PERSONAL-1").await;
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
    assert_eq!(d["management_mode"], "byod_work_profile");
    assert!(d["serial"].is_null(), "{d}");

    // The agent (an older or a buggy one) sends hardware ids and networks anyway.
    let (s, rep) = call(
        &device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(json!({"sections": {
            "hardware": {"model": "Pixel 9", "serial": "PERSONAL-1", "imeis": ["35000000000001"], "mac_addresses": ["02:00:00:00:00:01"]},
            "network": {"interfaces": [{"name": "wlan0", "ssid": "Home"}]},
            "os": {"version": "15"}
        }})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{rep}");
    let (_, inv) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{id}/inventory"),
        Some(ADMIN),
        None,
    )
    .await;
    let text = inv.to_string();
    assert!(!text.contains("PERSONAL-1"), "{text}");
    assert!(!text.contains("35000000000001"), "{text}");
    assert!(!text.contains("02:00:00:00:00:01"), "{text}");
    assert!(inv["sections"].get("network").is_none(), "{text}");
    assert!(text.contains("Pixel 9"), "{text}");
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert!(
        d["serial"].is_null() && (d["imeis"].is_null() || d["imeis"] == json!([])),
        "{d}"
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_byod_page_is_public_and_static(opts: PgPoolOptions, connect: PgConnectOptions) {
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
    let resp = device
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mdm/byod?t=mdmenr_should_not_show")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["referrer-policy"], "no-referrer");
    assert!(resp.headers().contains_key("content-security-policy"));
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let page = String::from_utf8_lossy(&body);
    assert!(page.contains("intent://enroll"));
    assert!(!page.contains("mdmenr_should_not_show"));

    // No agent APK uploaded yet: the download answers 404.
    let (s, _) = call(&device, Method::GET, "/mdm/byod/app.apk", None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The admin endpoint needs the install configuration (MDM_PUBLIC_URL) and an agent release;
    // this test server has neither.
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment/android-byod",
        Some(ADMIN),
        Some(json!({})),
    )
    .await;
    assert_ne!(s, StatusCode::CREATED);
}
