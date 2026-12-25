// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! USB control on Windows and Linux end to end through the admin and device APIs (contract §59):
//! publish checks of `desktop.usb_control@1`, events and models, a user's request approved as a
//! signed `usb_control_allow` for that one stick, allow and suspend per device, the generic
//! commands endpoint refusing both command types, RBAC, and an older agent that never calls the
//! route.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_signer::Kek;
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

async fn adm(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(app, m, uri, Some(ADMIN), body).await
}

async fn keys(admin: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = adm(
        admin,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (s, v) = adm(
            admin,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = adm(admin, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = adm(
        admin,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for kid in kids {
        let (s, v) = adm(
            admin,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

/// Enrolls a Linux device; returns (device id, credential).
async fn enroll(admin: &Router, device: &Router, serial: &str, group: &str) -> (String, String) {
    let (_, t) = adm(
        admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": group})),
    )
    .await;
    let (s, e) = call(
        device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": t["token"], "platform": "linux", "serial": serial, "hostname": format!("pc-{serial}")})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().to_string(),
        e["device_credential"].as_str().unwrap().to_string(),
    )
}

fn stick() -> Value {
    json!({"vendor_id": "0781", "product_id": "5581", "class": 0, "manufacturer": "SanDisk",
           "product": "Ultra", "serial": "4C530001", "interfaces": [{"number": 0, "class": 8, "subclass": 6, "protocol": 80}]})
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn usb_control_events_requests_and_commands(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    keys(&admin).await;
    let (_, group) = adm(
        &admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Office"})),
    )
    .await;
    let gid = group["id"].as_str().unwrap().to_string();
    let (d1, c1) = enroll(&admin, &device, "U1", &gid).await;
    let (d2, _c2) = enroll(&admin, &device, "U2", &gid).await;

    // Publish: the schema and the shared checks.
    let (_, p) = adm(
        &admin,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "USB"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let publish = |value: Value| {
        let admin = admin.clone();
        let pid = pid.clone();
        async move {
            adm(
                &admin,
                Method::POST,
                &format!("/api/v1/policies/{pid}/versions"),
                Some(json!({"settings": [{"type": "desktop.usb_control@1", "value": value}]})),
            )
            .await
        }
    };
    let (s, v) = publish(json!({"mode": "enforce", "storage": "block", "rules": [
        {"id": "root", "action": "block", "match": {"vendor_id": "1d6b"}}]}))
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "root hubs can't be blocked: {v}"
    );
    let (s, v) = publish(json!({"mode": "enforce", "storage": "block", "rules": [
        {"id": "a", "action": "allow", "match": {"vendor_id": "0781", "serial": "X"}}]}))
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a serial needs a product: {v}");
    let (s, v) = publish(json!({"mode": "enforce", "storage": "block", "exceptions_allowed": true,
        "rules": [{"id": "keys", "action": "allow", "match": {"vendor_id": "1050", "product_id": "0407"}}]}))
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // A device plugged in and blocked, a would-block, and a user's request.
    let rid = uuid::Uuid::new_v4();
    let now = chrono::Utc::now();
    let block_id = uuid::Uuid::new_v4();
    let batch = json!({"v": 1,
        "events": [
            {"id": uuid::Uuid::new_v4(), "at": now, "kind": "connected", "device": stick()},
            {"id": block_id, "at": now, "kind": "blocked", "device": stick(), "user": "uid:1000",
             "reason": "class", "mechanism": "usb_authorized", "count": 2},
            {"id": uuid::Uuid::new_v4(), "at": now, "kind": "blocked",
             "device": {"vendor_id": "zz", "product_id": "1"}}],
        "requests": [{"id": rid, "at": now, "device": stick(), "reason": "Slides for the meeting",
                      "minutes": 60, "user": "uid:1000"}],
        "future_field": true});
    let (s, v) = call(
        &device,
        Method::POST,
        "/device/v1/usb/events",
        Some(&c1),
        Some(batch.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["accepted"], 2,
        "the device without readable IDs is left out: {v}"
    );
    assert_eq!(v["decisions"][0]["state"], "pending");
    // A resent batch stores nothing twice.
    let (_, v) = call(
        &device,
        Method::POST,
        "/device/v1/usb/events",
        Some(&c1),
        Some(batch),
    )
    .await;
    assert_eq!(v["accepted"], 0);

    let (s, ev) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/usb/events?device_id={d1}&kind=blocked"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ev}");
    assert_eq!(ev["total"], 1);
    assert_eq!(ev["items"][0]["usb_id"], "0781:5581");
    assert_eq!(ev["items"][0]["count"], 2);
    let (_, models) = adm(&admin, Method::GET, "/api/v1/usb/models", None).await;
    assert_eq!(models["items"][0]["usb_id"], "0781:5581");
    assert_eq!(models["items"][0]["blocked"], 2);

    // Approving: a signed usb_control_allow for that one stick, on that device.
    let (_, reqs) = adm(&admin, Method::GET, "/api/v1/usb/requests?open=true", None).await;
    assert_eq!(reqs[0]["id"], rid.to_string());
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/usb/requests/{rid}/approve"),
        Some(json!({"minutes": 120})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "approved");
    let (_, cmds) = adm(
        &admin,
        Method::GET,
        &format!("/api/v1/devices/{d1}/commands"),
        None,
    )
    .await;
    let text = cmds.to_string();
    assert!(text.contains("usb_control_allow"), "{cmds}");
    assert!(
        text.contains("4C530001"),
        "the serial narrows it to that stick: {cmds}"
    );
    let (s, _) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/usb/requests/{rid}/deny"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, v) = call(
        &device,
        Method::POST,
        "/device/v1/usb/events",
        Some(&c1),
        Some(json!({"events": []})),
    )
    .await;
    assert_eq!(v["decisions"][0]["state"], "approved");
    assert!(v["decisions"][0]["until"].is_string());

    // Per device: allow by IDs and suspend; bad input refused; the generic endpoint refuses both.
    let (s, v) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/devices/{d2}/usb/allow"),
        Some(json!({"match": {"vendor_id": "0781", "product_id": "5581"}, "minutes": 1440, "reason": "training"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for body in [
        json!({"match": {"vendor_id": "0781"}, "minutes": 60}),
        json!({"match": {"vendor_id": "0781", "product_id": "5581"}, "minutes": 0}),
        json!({"match": {"vendor_id": "07g1", "product_id": "5581"}, "minutes": 60}),
    ] {
        let (s, _) = adm(
            &admin,
            Method::POST,
            &format!("/api/v1/devices/{d2}/usb/allow"),
            Some(body.clone()),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    }
    let (s, _) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/devices/{d2}/usb/suspend"),
        Some(json!({"minutes": 60})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = adm(
        &admin,
        Method::POST,
        &format!("/api/v1/devices/{d2}/usb/suspend"),
        Some(json!({"minutes": 20000})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "at most 7 days");
    for (ty, params) in [
        (
            "usb_control_allow",
            json!({"match": {"vendor_id": "0781"}, "until": now}),
        ),
        ("usb_control_suspend", json!({"minutes": 60})),
    ] {
        let (s, _) = adm(
            &admin,
            Method::POST,
            &format!("/api/v1/devices/{d2}/commands"),
            Some(json!({"type": ty, "params": params})),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::BAD_REQUEST,
            "{ty} only through the USB routes"
        );
    }

    // Audit: request, approval, allow, suspend.
    let (_, audit) = adm(&admin, Method::GET, "/api/v1/audit?limit=200", None).await;
    let a = audit.to_string();
    for action in [
        "usb_control.requested",
        "usb_control.request_approved",
        "usb_control.allow",
        "usb_control.suspend",
    ] {
        assert!(a.contains(action), "{action} audited");
    }

    // RBAC: read-only sees, can't act; helpdesk decides.
    let token = |role: &'static str| {
        let admin = admin.clone();
        async move {
            let (_, v) = adm(
                &admin,
                Method::POST,
                "/api/v1/api-tokens",
                Some(json!({"name": role, "role": role})),
            )
            .await;
            v["token"].as_str().unwrap().to_string()
        }
    };
    let ro = token("read_only").await;
    assert_eq!(
        call(&admin, Method::GET, "/api/v1/usb/events", Some(&ro), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            &format!("/api/v1/devices/{d1}/usb/suspend"),
            Some(&ro),
            Some(json!({"minutes": 5}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let hd = token("helpdesk").await;
    assert_eq!(
        call(
            &admin,
            Method::POST,
            &format!("/api/v1/devices/{d1}/usb/suspend"),
            Some(&hd),
            Some(json!({"minutes": 5}))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    // A device without a credential gets the quiet answer.
    let (s, _) = call(
        &device,
        Method::POST,
        "/device/v1/usb/events",
        None,
        Some(json!({"events": []})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
