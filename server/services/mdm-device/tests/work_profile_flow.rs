// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Android work profiles (contract §31): tokens bound to a management mode, the public BYOD page,
//! and the personal phone's privacy: the server drops hardware ids and networks from a BYOD
//! device's enrollment and inventory even when the agent sends them; and the group a phone joins
//! by its mode when its token names none (docs/design/android-work-profile-follow-ups.md, part 2);
//! notices from the personal side and personal phones that went silent (parts 1 and 3).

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
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));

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
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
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
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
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

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_token_without_a_group_uses_the_group_of_its_mode(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    let group = |name: &'static str| {
        let admin = admin.clone();
        async move {
            let (s, g) = call(
                &admin,
                Method::POST,
                "/api/v1/device-groups",
                Some(ADMIN),
                Some(json!({"name": name})),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{g}");
            g["id"].as_str().unwrap().to_string()
        }
    };
    let group_of = |id: String| {
        let admin = admin.clone();
        async move {
            let (_, d) = call(
                &admin,
                Method::GET,
                &format!("/api/v1/devices/{id}"),
                Some(ADMIN),
                None,
            )
            .await;
            d["device_group_id"].clone()
        }
    };
    let personal = group("Android - personal").await;
    let named = group("Named on the token").await;
    // A deleted group is no group (set before any enrollment: mdm-device caches settings 10 s).
    let gone = group("Deleted later").await;
    let (s, e) = call(
        &admin,
        Method::PATCH,
        "/api/v1/settings",
        Some(ADMIN),
        Some(json!({"values": {
            "enrollment.android_group.byod_work_profile": personal,
            "enrollment.android_group.cope_work_profile": "not a group",
            "enrollment.android_group.fully_managed": gone
        }})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{e}");
    let (s, _) = call(
        &admin,
        Method::DELETE,
        &format!("/api/v1/device-groups/{gone}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert!(s.is_success(), "{s}");

    // A BYOD phone on a token without a group joins the personal phones' group.
    let any = token(&admin, None).await;
    let (s, e) = enroll(&device, &any, Some("byod_work_profile"), "G1").await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(
        group_of(e["device_id"].as_str().unwrap().into()).await,
        json!(personal)
    );

    // A deleted group, or a setting that names no group: no group, as before.
    let (s, e) = enroll(&device, &any, Some("fully_managed"), "G2").await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(
        group_of(e["device_id"].as_str().unwrap().into()).await,
        Value::Null
    );
    let (s, e) = enroll(&device, &any, Some("cope_work_profile"), "G3").await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(
        group_of(e["device_id"].as_str().unwrap().into()).await,
        Value::Null
    );

    // A token that names a group keeps it.
    let (s, t) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({"platform": "android", "device_group_id": named})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let (s, e) = enroll(
        &device,
        t["token"].as_str().unwrap(),
        Some("byod_work_profile"),
        "G4",
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(
        group_of(e["device_id"].as_str().unwrap().into()).await,
        json!(named)
    );
}

async fn audit_text(admin: &Router) -> String {
    let (_, a) = call(
        admin,
        Method::GET,
        "/api/v1/audit?limit=200",
        Some(ADMIN),
        None,
    )
    .await;
    a.to_string()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_personal_side_tells_work_off_and_removal(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    let any = token(&admin, None).await;

    // Only a work profile gets a notice key.
    let (s, fm) = enroll(&device, &any, Some("fully_managed"), "N0").await;
    assert_eq!(s, StatusCode::CREATED, "{fm}");
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice-key",
        fm["device_credential"].as_str(),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, e) = enroll(&device, &any, Some("byod_work_profile"), "N1").await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let id = e["device_id"].as_str().unwrap().to_string();
    let cred = e["device_credential"].as_str().unwrap().to_string();
    let (s, k) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice-key",
        Some(&cred),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{k}");
    assert_eq!(k["kid"], 1);
    let key = k["key"].as_str().unwrap().to_string();
    assert!(key.starts_with("mdmwpn"));

    // Without a key the notice address doesn't exist; a wrong key is 401; the device credential
    // is no notice key.
    let notice = |ev: &'static str| Some(json!({"event": ev}));
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        None,
        notice("work_off"),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        Some("mdmwpn_wrong"),
        notice("work_off"),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        Some(&cred),
        notice("work_off"),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // And a notice key can't sync.
    let (s, _) = call(&device, Method::GET, "/device/v1/sync", Some(&key), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Work apps off, then a sync of the work side turns them on again.
    let (s, r) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        Some(&key),
        notice("work_off"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["result"], "recorded");
    let (_, r) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        Some(&key),
        notice("work_off"),
    )
    .await;
    assert_eq!(r["result"], "unchanged");
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert!(d["work_off_since"].is_string(), "{d}");
    let (s, _) = call(&device, Method::GET, "/device/v1/sync", Some(&cred), None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert!(d.get("work_off_since").is_none(), "{d}");
    let (_, r) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        Some(&key),
        notice("work_on"),
    )
    .await;
    assert_eq!(r["result"], "unchanged");

    // A newer key keeps the one before it; the third revokes the first.
    let (_, k2) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice-key",
        Some(&cred),
        None,
    )
    .await;
    let (_, k3) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice-key",
        Some(&cred),
        None,
    )
    .await;
    assert_eq!(k3["kid"], 3);
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        Some(&key),
        notice("work_off"),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let key2 = k2["key"].as_str().unwrap().to_string();

    // An unknown event is refused.
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        Some(&key2),
        notice("exploded"),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Removed: the device is retired and its keys revoked; the work side coming back is disputed.
    let (s, r) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        Some(&key2),
        notice("removed"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["result"], "recorded");
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(d["status"], "retired");
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        Some(k3["key"].as_str().unwrap()),
        notice("work_on"),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&device, Method::GET, "/device/v1/sync", Some(&cred), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&device, Method::GET, "/device/v1/sync", Some(&cred), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let audit = audit_text(&admin).await;
    assert_eq!(
        audit.matches("\"work_profile.removal_disputed\"").count(),
        1,
        "{audit}"
    );
    assert!(audit.contains("\"work_profile.work_off\""));
    assert!(audit.contains("person_removed_work_profile"));

    // The personal side's own key (made at BYOD setup), registered by the work side.
    let (_, e) = enroll(&device, &any, Some("byod_work_profile"), "N3").await;
    let cred3 = e["device_credential"].as_str().unwrap().to_string();
    let own = format!("mdmwpn_{}", "0123456789abcdef".repeat(4));
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice-key",
        Some(&cred3),
        Some(json!({"key": "mdmwpn_short"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, k) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice-key",
        Some(&cred3),
        Some(json!({"key": own})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{k}");
    assert!(k.get("key").is_none(), "{k}");
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice-key",
        Some(&cred3),
        Some(json!({"key": own})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, r) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        Some(&own),
        notice("work_off"),
    )
    .await;
    assert_eq!(r["result"], "recorded");

    // A company-owned profile is never retired by a notice.
    let (_, c) = enroll(&device, &any, Some("cope_work_profile"), "N2").await;
    let ccred = c["device_credential"].as_str().unwrap().to_string();
    let (_, ck) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice-key",
        Some(&ccred),
        None,
    )
    .await;
    let (_, r) = call(
        &device,
        Method::POST,
        "/device/v1/work-profile/notice",
        ck["key"].as_str(),
        notice("removed"),
    )
    .await;
    assert_eq!(r["result"], "unchanged");
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{}", c["device_id"].as_str().unwrap()),
        Some(ADMIN),
        None,
    )
    .await;
    assert_ne!(d["status"], "retired");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn silent_personal_phones_are_marked_then_unenrolled(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let admin = mdm_api::router(st.clone());
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    let any = token(&admin, None).await;
    let mut ids = vec![];
    for (mode, serial) in [
        ("byod_work_profile", "Q1"),
        ("byod_work_profile", "Q2"),
        ("cope_work_profile", "Q3"),
        ("fully_managed", "Q4"),
    ] {
        let (s, e) = enroll(&device, &any, Some(mode), serial).await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
        ids.push((
            e["device_id"]
                .as_str()
                .unwrap()
                .parse::<uuid::Uuid>()
                .unwrap(),
            e["device_credential"].as_str().unwrap().to_string(),
        ));
    }
    // Everyone silent for 40 days; Q2's work apps have been off.
    sqlx::query("UPDATE devices SET last_seen = now() - interval '40 days', enrolled_at = now() - interval '41 days'")
        .execute(&pool).await.unwrap();
    sqlx::query("UPDATE devices SET work_off_since = now() - interval '39 days' WHERE id = $1")
        .bind(ids[1].0)
        .execute(&pool)
        .await
        .unwrap();

    let r = mdm_api::work_profile_sweep::run_once(&st).await.unwrap();
    assert_eq!(
        r,
        mdm_api::work_profile_sweep::Round {
            marked: 1,
            unenrolled: 0
        }
    );
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{}", ids[0].0),
        Some(ADMIN),
        None,
    )
    .await;
    assert!(d["work_profile_likely_removed_at"].is_string(), "{d}");

    // A sync brings it back.
    let (s, _) = call(
        &device,
        Method::GET,
        "/device/v1/sync",
        Some(&ids[0].1),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{}", ids[0].0),
        Some(ADMIN),
        None,
    )
    .await;
    assert!(d.get("work_profile_likely_removed_at").is_none(), "{d}");

    // Marked long ago and still silent: unenrolled.
    sqlx::query("UPDATE devices SET last_seen = now() - interval '200 days', work_profile_likely_removed_at = now() - interval '100 days' WHERE id = $1")
        .bind(ids[0].0).execute(&pool).await.unwrap();
    let r = mdm_api::work_profile_sweep::run_once(&st).await.unwrap();
    assert_eq!(r.unenrolled, 1);
    let (_, d) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{}", ids[0].0),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(d["status"], "retired");
    for (id, _) in &ids[1..] {
        let (_, d) = call(
            &admin,
            Method::GET,
            &format!("/api/v1/devices/{id}"),
            Some(ADMIN),
            None,
        )
        .await;
        assert_ne!(d["status"], "retired");
        assert!(d.get("work_profile_likely_removed_at").is_none(), "{d}");
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_link_that_needs_a_sign_in_enrolls_nothing_alone(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.to_string()],
    ));
    let device = mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(&pool)));
    let (s, t) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(
            json!({"platform": "android", "management_mode": "byod_work_profile",
                    "max_uses": 1, "require_signin": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    assert_eq!(t["enrollment_token"]["require_signin"], true);
    let token = t["token"].as_str().unwrap();
    for _ in 0..2 {
        let (s, e) = enroll(&device, token, Some("byod_work_profile"), "R1").await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
        assert_eq!(e["error"]["code"], "signin_required");
    }
    // The refusals spent nothing: the one use is still there for the sign-in.
    let (_, l) = call(
        &admin,
        Method::GET,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        None,
    )
    .await;
    assert!(l.to_string().contains("\"use_count\":0"), "{l}");
    // Enrolling with a sign-in ticket made from such a token is signin_broker_flow's ground.
}
