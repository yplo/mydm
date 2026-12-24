// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Readiness report (docs/design/dependency-checks-and-automatic-setup.md, "Build spec, step
//! 1"): the settings' declared requirements against what enrolled devices last reported, server
//! gaps first; a device that reports nothing is "not reported", never blocked (rule 5).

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
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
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

async fn enroll(admin: &Router, device: &Router, platform: &str, name: &str) -> Uuid {
    let (_, t) = call(
        admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": platform})),
    )
    .await;
    let r = Request::builder()
        .method(Method::POST)
        .uri("/device/v1/enroll")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"token": t["token"], "platform": platform, "serial": format!("SER-{name}"), "hostname": name})
                .to_string(),
        ))
        .unwrap();
    let resp = device.clone().oneshot(r).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&b).unwrap();
    v["device_id"].as_str().unwrap().parse().unwrap()
}

async fn inventory(pool: &PgPool, device: Uuid, section: &str, data: Value) {
    sqlx::query(
        "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at)
         VALUES ($1, $2, $3, 'x', now())
         ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data",
    )
    .bind(device)
    .bind(section)
    .bind(data)
    .execute(pool)
    .await
    .unwrap();
}

fn setting<'a>(v: &'a Value, t: &str) -> &'a Value {
    v["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["type"] == t)
        .unwrap_or_else(|| panic!("no {t} in {v}"))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn readiness_from_reported_facts(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );

    let ready = enroll(&admin, &device, "windows", "pc-ready").await;
    let no_tpm = enroll(&admin, &device, "windows", "pc-no-tpm").await;
    let home = enroll(&admin, &device, "windows", "pc-home").await;
    let silent = enroll(&admin, &device, "windows", "pc-silent").await;
    let old_agent = enroll(&admin, &device, "windows", "pc-old-agent").await;
    let phone = enroll(&admin, &device, "android", "phone").await;
    // The facts as agents report them; `pc-silent` sent nothing (an older agent).
    for (d, tpm, name) in [
        (ready, true, "Windows 11 Pro"),
        (no_tpm, false, "Windows 11 Enterprise"),
        (home, true, "Windows 11 Home"),
    ] {
        inventory(&pool, d, "security", json!({"tpm_present": tpm})).await;
        inventory(&pool, d, "os", json!({"version": name})).await;
    }
    // An agent that lists the types it can apply, without this one.
    inventory(
        &pool,
        old_agent,
        "mdm",
        json!({"setting_types": ["desktop.password@1"]}),
    )
    .await;
    inventory(&pool, phone, "os", json!({"sdk": 35})).await;

    let (s, v) = call(
        &admin,
        Method::POST,
        "/api/v1/readiness",
        Some(json!({"settings": [{"type": "mdm.disk_encryption@1", "value": {}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Server gaps first: no vault key and no signing keys on a new server.
    assert_eq!(v["server_state"], "blocked");
    let server: Vec<&str> = v["server"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["id"].as_str().unwrap())
        .collect();
    assert!(
        server.contains(&"vault_key") && server.contains(&"signing_keys"),
        "{v}"
    );
    let de = setting(&v, "mdm.disk_encryption@1");
    assert_eq!(de["server_state"], "blocked");
    assert_eq!(de["devices"], 6, "Windows and Android both reached: {de}");
    assert_eq!(
        de["counts"]["ready"], 2,
        "pc-ready and the phone (no TPM needed): {de}"
    );
    assert_eq!(
        de["counts"]["blocked"], 3,
        "no TPM, Home edition, agent without the type: {de}"
    );
    assert_eq!(
        de["counts"]["not_reported"], 1,
        "the silent PC is never blocked: {de}"
    );
    let blocked: Vec<&str> = de["blocked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["hostname"].as_str().unwrap())
        .collect();
    assert!(
        blocked.contains(&"pc-no-tpm")
            && blocked.contains(&"pc-home")
            && blocked.contains(&"pc-old-agent"),
        "{de}"
    );
    assert!(!de["blocked"].to_string().contains(&silent.to_string()));
    let tpm = de["blocked"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["hostname"] == "pc-no-tpm")
        .unwrap();
    assert_eq!(tpm["requirements"][0]["id"], "tpm");
    assert!(tpm["requirements"][0]["fix"]
        .as_str()
        .unwrap()
        .contains("TPM"));

    // `when`: without requiring a TPM, the PC lacking one is ready.
    let (_, v) = call(
        &admin,
        Method::POST,
        "/api/v1/readiness",
        Some(json!({"settings": [{"type": "mdm.disk_encryption@1", "value": {"require_tpm": false, "escrow_recovery_key": false}}]})),
    )
    .await;
    let de = setting(&v, "mdm.disk_encryption@1");
    assert_eq!(de["counts"]["blocked"], 2, "{de}");
    assert!(
        !v["server"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["id"] == "vault_key"),
        "no escrow, no vault key needed"
    );

    // A Windows-only setting reaches only the Windows devices.
    let (_, v) = call(
        &admin,
        Method::POST,
        "/api/v1/readiness",
        Some(json!({"settings": [{"type": "windows.kiosk@1", "value": {}}]})),
    )
    .await;
    assert_eq!(setting(&v, "windows.kiosk@1")["devices"], 5);

    // A device's own report: no group, no settings, nothing in the way.
    let (s, v) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{no_tpm}/readiness"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["settings"], json!([]));
    let (s, _) = call(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{}/readiness", Uuid::new_v4()),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Bad requests.
    let (s, _) = call(&admin, Method::POST, "/api/v1/readiness", Some(json!({}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &admin,
        Method::POST,
        "/api/v1/readiness",
        Some(json!({"policy_id": Uuid::new_v4(), "draft": true})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
