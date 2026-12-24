// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Automatic setup of what a setting needs (docs/contracts/v1.md §48): readiness from the device's
//! own report and its policy, approving through the endpoint only and only what the policy
//! allows, what devices installed in the audit log, RBAC and group scope, and a device whose agent
//! doesn't send the section (AGENTS.md rule 5).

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

async fn enroll(l: &Lab, group: &str, serial: &str) -> (String, String) {
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": group})),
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

async fn inventory(l: &Lab, cred: &str, sections: Value) {
    let (s, v) = call(
        &l.dev,
        Method::POST,
        "/device/v1/inventory",
        Some(cred),
        Some(json!({ "sections": sections })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["ignored"].as_array().is_none_or(Vec::is_empty), "{v}");
}

fn nft(state: &str, installed: bool) -> Value {
    json!({"device_setup": {"recipes": [
        {"id": "nftables", "state": state, "packages": ["nftables"], "installed_by_agent": installed},
        {"id": "tpm2-tools", "state": "not_needed", "packages": ["tpm2-tools"]},
    ]}})
}

async fn group(l: &Lab, name: &str) -> String {
    let (s, v) = admin(
        &l.api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({ "name": name })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["id"].as_str().unwrap().to_string()
}

/// Publish the firewall with this automatic setup and assign it to the group.
async fn assign(l: &Lab, policy: &str, group: &str, version: i64, setup: Value) {
    let (s, v) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/policies/{policy}/versions"),
        Some(json!({"settings": [
            {"type": "desktop.firewall@1", "value": {"default_inbound": "block"}},
            {"type": "mdm.device_setup@1", "value": setup},
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &l.api,
        Method::PUT,
        &format!("/api/v1/device-groups/{group}/policies"),
        Some(json!({"assignments": [{"policy_id": policy, "version": version, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn audited(pool: &PgPool, action: &str) -> Vec<Value> {
    sqlx::query_scalar("SELECT detail FROM audit_log WHERE action = $1 ORDER BY id")
        .bind(action)
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn firewall_state(l: &Lab, device: &str) -> Value {
    let (s, v) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{device}/readiness"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["type"] == "desktop.firewall@1")
        .unwrap()
        .clone()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn approve_what_the_policy_allows(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let g = group(&l, "Linux").await;
    let other = group(&l, "Other").await;
    let (dev, cred) = enroll(&l, &g, "SN-SETUP-1").await;
    let (old, old_cred) = enroll(&l, &g, "SN-SETUP-2").await;
    inventory(&l, &cred, nft("missing", false)).await;
    // An agent of an earlier release: no such section.
    inventory(&l, &old_cred, json!({"os": {"distribution": "ubuntu"}})).await;
    let (_, p) = admin(
        &l.api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Firewall"})),
    )
    .await;
    let p = p["id"].as_str().unwrap().to_string();
    let setup = format!("/api/v1/devices/{dev}/setup");
    let nftables = json!({"recipes": ["nftables"]});

    // Report: the gap blocks the setting and nothing can be approved.
    assign(&l, &p, &g, 1, json!({})).await;
    let f = firewall_state(&l, &dev).await;
    assert_eq!(f["state"], "blocked", "{f}");
    assert_eq!(f["outcomes"][0]["recipe"], "nftables");
    assert_eq!(f["outcomes"][0]["recipe_state"], "missing");
    let f = firewall_state(&l, &old).await;
    assert_eq!(f["state"], "not_reported", "never blocked: {f}");
    let (s, _) = admin(&l.api, Method::POST, &setup, Some(nftables.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Before publishing: what automatic setup would change.
    let (s, v) = admin(
        &l.api,
        Method::POST,
        "/api/v1/readiness",
        Some(json!({"settings": [
            {"type": "desktop.firewall@1", "value": {"default_inbound": "block"}},
            {"type": "mdm.device_setup@1", "value": {"mode": "auto"}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["settings"][0]["counts"]["setup"], 1, "{v}");
    assert_eq!(v["settings"][0]["counts"]["not_reported"], 1);

    // Approve.
    assign(&l, &p, &g, 2, json!({"mode": "approve"})).await;
    let f = firewall_state(&l, &dev).await;
    assert_eq!(f["state"], "setup", "{f}");
    let nothing = Some(json!({}));
    let (s, _) = admin(&l.api, Method::POST, &setup, nothing.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "nothing waits for an approval yet");
    inventory(&l, &cred, nft("waiting_approval", false)).await;
    for bad in ["curl", "nftables; reboot"] {
        let body = Some(json!({"recipes": [bad]}));
        let (s, _) = admin(&l.api, Method::POST, &setup, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/commands"),
        Some(json!({"type": "device_setup", "params": nftables})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "only through its own endpoint");
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{old}/setup"),
        Some(nftables.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "an agent that can't do it");

    // Helpdesk may not, and an admin of another group doesn't see the device.
    for (role, groups, want) in [
        ("helpdesk", json!([g]), StatusCode::FORBIDDEN),
        ("admin", json!([other]), StatusCode::NOT_FOUND),
    ] {
        let (s, t) = admin(
            &l.api,
            Method::POST,
            "/api/v1/api-tokens",
            Some(json!({"name": role, "role": role, "device_group_ids": groups})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        let token = t["token"].as_str().unwrap();
        let (s, v) = call(
            &l.api,
            Method::POST,
            &setup,
            Some(token),
            Some(nftables.clone()),
        )
        .await;
        assert_eq!(s, want, "{role}: {v}");
    }
    assert!(audited(&l.pool, "device.setup_approved").await.is_empty());

    let (s, v) = admin(&l.api, Method::POST, &setup, nothing).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["recipes"], json!(["nftables"]));
    let sent: Value =
        sqlx::query_scalar("SELECT params FROM device_commands WHERE type = 'device_setup'")
            .fetch_one(&l.pool)
            .await
            .unwrap();
    assert_eq!(sent, json!({"recipes": ["nftables"]}));
    let a = audited(&l.pool, "device.setup_approved").await;
    assert_eq!(a[0]["recipes"], json!(["nftables"]));

    // What the device installed is audited once, with the recipe's own names only.
    let mut done = nft("ready", true);
    done["device_setup"]["recipes"][0]["packages"] = json!(["nftables", "something-else"]);
    inventory(&l, &cred, done.clone()).await;
    done["device_setup"]["recipes"][0]["detail"] = json!("again");
    inventory(&l, &cred, done).await;
    let a = audited(&l.pool, "device.setup_done").await;
    assert_eq!(a, [json!({"recipe": "nftables", "packages": ["nftables"]})]);
    assert_eq!(firewall_state(&l, &dev).await["state"], "ready");
}
