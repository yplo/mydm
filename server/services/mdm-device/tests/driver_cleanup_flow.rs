// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removing driver packages devices don't need (docs/contracts/v1.md §76): only what the device
//! reported as removable, only through its own endpoint, RBAC and group scope, the audit log, the
//! device's change log, and a device whose agent doesn't send the section (AGENTS.md rule 5).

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

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = Request::builder().method(m).uri(uri);
    if !bearer.is_empty() {
        r = r.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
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

struct Lab {
    pool: PgPool,
    api: Router,
    dev: Router,
}

impl Lab {
    async fn post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        call(&self.api, Method::POST, uri, ADMIN, Some(body)).await
    }

    async fn made(&self, uri: &str, body: Value) -> Value {
        let (s, v) = self.post(uri, body).await;
        assert!(s.is_success(), "{uri}: {s} {v}");
        v
    }

    async fn new(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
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
        let l = Lab { pool, api, dev };
        let root = SigningKey::from_bytes(&[9; 32]);
        let key = json!({"public_key": b64(root.verifying_key().as_bytes())});
        let r = l.made("/api/v1/key-manifests/trust-roots", key).await;
        let mut kids = vec![];
        for role in ["policy", "command"] {
            let k = l.made("/api/v1/keys", json!({ "role": role })).await;
            kids.push(k["kid"].as_str().unwrap().to_string());
        }
        let draft = "/api/v1/key-manifests/draft";
        let (_, draft) = call(&l.api, Method::GET, draft, ADMIN, None).await;
        let m: KeyManifest = serde_json::from_value(draft).unwrap();
        let kid = r["kid"].as_str().unwrap();
        let env = Envelope::sign(PayloadType::KeyManifest, kid, &root, &m).unwrap();
        l.made("/api/v1/key-manifests", json!({ "envelope": env }))
            .await;
        for kid in kids {
            l.made(&format!("/api/v1/keys/{kid}/activate"), json!({}))
                .await;
        }
        l
    }

    async fn group(&self, name: &str) -> String {
        let v = self
            .made("/api/v1/device-groups", json!({ "name": name }))
            .await;
        v["id"].as_str().unwrap().to_string()
    }

    async fn enroll(&self, group: &str, serial: &str) -> (String, String) {
        let t = json!({"platform": "windows", "device_group_id": group});
        let t = self.made("/api/v1/enrollment-tokens", t).await;
        let body = json!({"token": t["token"], "platform": "windows", "serial": serial});
        let uri = "/device/v1/enroll";
        let (s, e) = call(&self.dev, Method::POST, uri, "", Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
        (
            e["device_id"].as_str().unwrap().to_string(),
            e["device_credential"].as_str().unwrap().to_string(),
        )
    }

    async fn device(&self, uri: &str, cred: &str, body: Value) -> Value {
        let (s, v) = call(&self.dev, Method::POST, uri, cred, Some(body)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }

    async fn inventory(&self, cred: &str, sections: Value) {
        let body = json!({ "sections": sections });
        let v = self.device("/device/v1/inventory", cred, body).await;
        assert!(v["ignored"].as_array().is_none_or(Vec::is_empty), "{v}");
    }

    async fn audit(&self, action: &str) -> Vec<Value> {
        sqlx::query_scalar("SELECT detail FROM audit_log WHERE action = $1 ORDER BY id")
            .bind(action)
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }
}

fn package(n: u32, version: &str, verdict: &str, why: &str) -> Value {
    json!({"inf": format!("oem{n}.inf"), "original_name": "nic.inf", "provider": "Intel",
        "class": "Net", "version": version, "date": "2025-01-01", "size": 1000,
        "verdict": verdict, "why": why})
}

fn store(packages: &[Value]) -> Value {
    json!({"driver_store": {"setting": {"mode": "report"}, "from_policy": false, "packages": packages}})
}

fn name(n: u32, version: &str) -> Value {
    json!({"inf": format!("oem{n}.inf"), "original_name": "nic.inf", "version": version})
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn only_what_the_device_says_it_doesnt_need(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    let g = l.group("Windows").await;
    let other = l.group("Other").await;
    let (dev, cred) = l.enroll(&g, "SN-DRV-1").await;
    let (old, old_cred) = l.enroll(&g, "SN-DRV-2").await;
    let old_version = package(1, "1.0", "removable", "superseded");
    let previous = package(2, "2.0", "kept", "previous");
    let used = package(3, "3.0", "kept", "in_use");
    let all = store(&[old_version.clone(), previous.clone(), used.clone()]);
    l.inventory(&cred, all).await;
    // An agent of an earlier release: no such section, so nothing to say and nothing to remove.
    l.inventory(&old_cred, json!({"os": {"name": "Windows 11"}}))
        .await;

    let uri = format!("/api/v1/devices/{dev}/driver-cleanup");
    let one = json!({"packages": [name(1, "1.0")]});
    let (s, v) = l
        .post(
            &format!("/api/v1/devices/{old}/driver-cleanup"),
            one.clone(),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    for (bad, want) in [
        (json!({"packages": []}), StatusCode::BAD_REQUEST),
        (
            json!({"packages": (0..26).map(|n| name(n, "1")).collect::<Vec<_>>()}),
            StatusCode::BAD_REQUEST,
        ),
        // Needed, in use, another version of the same number, and one of Windows' own.
        (json!({"packages": [name(2, "2.0")]}), StatusCode::CONFLICT),
        (
            json!({"packages": [name(1, "1.0"), name(3, "3.0")]}),
            StatusCode::CONFLICT,
        ),
        (json!({"packages": [name(1, "1.1")]}), StatusCode::CONFLICT),
        (
            json!({"packages": [{"inf": "usb.inf", "original_name": "usb.inf", "version": "1"}]}),
            StatusCode::CONFLICT,
        ),
    ] {
        let (s, v) = l.post(&uri, bad.clone()).await;
        assert_eq!(s, want, "{bad}: {v}");
    }
    let generic = json!({"type": "driver_cleanup", "params": one});
    let (s, _) = l
        .post(&format!("/api/v1/devices/{dev}/commands"), generic)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "only through its own endpoint");
    for (role, group, want) in [
        ("helpdesk", &g, StatusCode::FORBIDDEN),
        ("admin", &other, StatusCode::NOT_FOUND),
    ] {
        let t = json!({"name": role, "role": role, "device_group_ids": [group]});
        let t = l.made("/api/v1/api-tokens", t).await;
        let token = t["token"].as_str().unwrap();
        let (s, v) = call(&l.api, Method::POST, &uri, token, Some(one.clone())).await;
        assert_eq!(s, want, "{role}: {v}");
    }
    assert!(l.audit("device.driver_cleanup").await.is_empty());

    let v = l.made(&uri, one.clone()).await;
    assert_eq!(v["packages"], one["packages"]);
    let sent: Value =
        sqlx::query_scalar("SELECT params FROM device_commands WHERE type = 'driver_cleanup'")
            .fetch_one(&l.pool)
            .await
            .unwrap();
    assert_eq!(sent, one);
    assert_eq!(l.audit("device.driver_cleanup").await.len(), 1);

    // The device removed it: in the audit log, and in the device's change log by its name.
    let event = json!({"type": "drivers.removed", "at": "2026-12-25T00:00:00Z",
        "data": {"inf": "oem1.inf", "original_name": "nic.inf", "version": "1.0", "by": "admin"}});
    let record = json!({"type": "drivers.device_record_removed", "at": "2026-12-25T00:00:00Z",
        "data": {"device": "USB\\DOCK\\1", "name": "Dock", "inf": "oem1.inf", "by": "admin"}});
    let report = json!({"settings": [], "events": [record, event]});
    l.device("/device/v1/reports", &cred, report).await;
    let a = l.audit("device.event.drivers.removed").await;
    assert_eq!(a.len(), 1);
    assert_eq!(a[0]["data"]["version"], "1.0");
    let a = l.audit("device.event.drivers.device_record_removed").await;
    assert_eq!(a.len(), 1);
    assert_eq!(a[0]["data"]["name"], "Dock");
    l.inventory(&cred, store(&[previous.clone(), used.clone()]))
        .await;
    let changes = || async {
        sqlx::query_as::<_, (String, String)>(
            "SELECT item, change FROM inventory_changes WHERE section = 'driver_store' ORDER BY id",
        )
        .fetch_all(&l.pool)
        .await
        .unwrap()
    };
    let removed = vec![("nic.inf 1.0".to_string(), "removed".to_string())];
    assert_eq!(changes().await, removed);
    // Another verdict is no change of the device.
    let now_old = package(2, "2.0", "removable", "superseded");
    l.inventory(&cred, store(&[now_old, used])).await;
    assert_eq!(changes().await, removed);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_setting_is_checked(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = Lab::new(opts, connect).await;
    let p = l.made("/api/v1/policies", json!({"name": "Drivers"})).await;
    let uri = format!("/api/v1/policies/{}/versions", p["id"].as_str().unwrap());
    let with = |v: Value| json!({"settings": [{"type": "windows.driver_cleanup@1", "value": v}]});
    for bad in [
        json!({"mode": "all"}),
        json!({"absent_days": 5}),
        json!({"keep_previous": 0}),
        json!({"force": true}),
        json!({"remove_device_records": "yes"}),
    ] {
        let (s, _) = l.post(&uri, with(bad.clone())).await;
        assert!(s.is_client_error(), "{bad}");
    }
    l.made(&uri, with(json!({}))).await;
    let full = json!({"mode": "remove", "superseded": true, "keep_previous": 2,
        "absent_hardware": true, "absent_days": 180, "remove_device_records": true});
    l.made(&uri, with(full)).await;
}
