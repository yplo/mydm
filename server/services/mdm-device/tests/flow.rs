// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! End-to-end tests of the admin and device APIs against PostgreSQL.
//! Each test gets a fresh database from `sqlx::test` (needs `DATABASE_URL`).

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use mdm_core::{keys::KeyRole, DEFAULT_TENANT_ID};
use mdm_db::{audit, keys};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const ADMIN_NEXT: &str = "test-admin-token-NEXT-0123456789abcdef01234";

struct Apps {
    admin: Router,
    device: Router,
}

fn apps(pool: &PgPool) -> Apps {
    Apps {
        admin: mdm_api::router(mdm_api::AppState::new(
            pool.clone(),
            DEFAULT_TENANT_ID,
            &[ADMIN.to_string()],
        )),
        device: mdm_device::router(mdm_device::AppState::new(mdm_db::roles::as_device(pool))),
    }
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, headers, json)
}

fn test_pk(seed: u8) -> String {
    let k = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    mdm_core::envelope::b64(k.verifying_key().as_bytes())
}

async fn new_token(a: &Apps, body: Value) -> String {
    let (s, _, v) = call(
        &a.admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().unwrap().to_string()
}

async fn enroll(a: &Apps, token: &str, platform: &str, extra: Value) -> (StatusCode, Value) {
    let mut body = json!({ "token": token, "platform": platform });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().cloned().unwrap_or_default());
    let (s, _, v) = call(
        &a.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(body),
    )
    .await;
    (s, v)
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn enroll_and_track_inventory(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let a = apps(&pool);

    let (s, _, group) = call(
        &a.admin,
        Method::POST,
        "/api/v1/device-groups",
        Some(ADMIN),
        Some(json!({"name": "Lab"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let token = new_token(
        &a,
        json!({"platform": "linux", "device_group_id": group["id"]}),
    )
    .await;

    let (s, enrolled) = enroll(
        &a,
        &token,
        "linux",
        json!({
            "hostname": "lab-01", "serial": "SN1", "agent_version": "0.1.0",
            "inventory": { "sections": {
                "hardware": {"model": "X1", "memory_mb": 8192},
                "apps": [
                    {"app_key": "chrome", "name": "Chrome", "version": "130"},
                    {"app_key": "vlc", "name": "VLC", "version": "3.0"}
                ]
            }}
        }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{enrolled}");
    let id = enrolled["device_id"].as_str().unwrap().to_string();
    let cred = enrolled["device_credential"].as_str().unwrap().to_string();

    // Admin sees the device in its group, with inventory and apps.
    let (s, h, list) = call(
        &a.admin,
        Method::GET,
        &format!(
            "/api/v1/devices?device_group_id={}",
            group["id"].as_str().unwrap()
        ),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h.get("mdm-api-version").unwrap(), "1");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["hostname"], "lab-01");

    let (_, _, inv) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{id}/inventory"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(inv["sections"]["hardware"]["data"]["memory_mb"], 8192);
    let (_, _, apps_list) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{id}/apps"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(apps_list.as_array().unwrap().len(), 2);

    // Second report: hardware unchanged, Chrome updated, VLC removed, 7-Zip added, OS reported.
    let (s, _, rep) = call(
        &a.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(json!({ "sections": {
            "hardware": {"memory_mb": 8192, "model": "X1"},
            "os": {"version": "24.04", "hostname": "lab-01b"},
            "apps": [
                {"app_key": "chrome", "name": "Chrome", "version": "131"},
                {"app_key": "7zip", "name": "7-Zip", "version": "24"}
            ]
        }})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{rep}");
    assert_eq!(rep["unchanged"], json!(["hardware"]));
    assert_eq!(rep["changed"], json!(["apps", "os"]));

    let (_, _, changes) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{id}/inventory/changes?section=apps&limit=3"),
        Some(ADMIN),
        None,
    )
    .await;
    let items: Vec<(String, String)> = changes["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["item"].as_str().unwrap().into(),
                c["change"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert_eq!(
        items,
        vec![
            ("vlc".into(), "removed".into()),
            ("chrome".into(), "changed".into()),
            ("7zip".into(), "added".into())
        ]
    );
    assert!(changes["next_cursor"].is_string());

    let (_, _, dev) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(dev["os_version"], "24.04");
    assert_eq!(dev["hostname"], "lab-01b");

    // Check-in returns the stored hashes so the agent can skip unchanged sections.
    let (s, _, ci) = call(
        &a.device,
        Method::POST,
        "/device/v1/checkin",
        Some(&cred),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ci["inventory_hashes"].as_object().unwrap().len(), 3);

    assert_eq!(
        audit::verify_chain(&pool, DEFAULT_TENANT_ID).await.unwrap(),
        None
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn enrollment_tokens_are_limited(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let a = apps(&pool);

    // One-time token: second use refused.
    let t = new_token(&a, json!({})).await;
    assert_eq!(
        enroll(&a, &t, "windows", json!({})).await.0,
        StatusCode::CREATED
    );
    let (s, v) = enroll(&a, &t, "windows", json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["error"]["code"], "enrollment_denied");

    // Platform-limited token.
    let t = new_token(&a, json!({"platform": "android", "max_uses": 2})).await;
    assert_eq!(
        enroll(&a, &t, "linux", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        enroll(&a, &t, "android", json!({})).await.0,
        StatusCode::CREATED
    );

    // Revoked token.
    let (_, _, created) = call(
        &a.admin,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(ADMIN),
        Some(json!({})),
    )
    .await;
    let id = created["enrollment_token"]["id"].as_str().unwrap();
    let (s, _, _) = call(
        &a.admin,
        Method::DELETE,
        &format!("/api/v1/enrollment-tokens/{id}"),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        enroll(&a, created["token"].as_str().unwrap(), "linux", json!({}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Expired token.
    let t = new_token(&a, json!({})).await;
    sqlx::query("UPDATE enrollment_tokens SET expires_at = now() - interval '1 minute' WHERE use_count = 0 AND revoked_at IS NULL")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        enroll(&a, &t, "linux", json!({})).await.0,
        StatusCode::FORBIDDEN
    );

    // Unknown token, unknown platform, bad inventory.
    assert_eq!(
        enroll(&a, "mdmenr_nope", "linux", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    let t = new_token(&a, json!({})).await;
    assert_eq!(
        enroll(&a, &t, "ios", json!({})).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        enroll(
            &a,
            &t,
            "linux",
            json!({"inventory": {"sections": {"hardware": [1]}}})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // Neither bad request used the token up.
    assert_eq!(
        enroll(&a, &t, "linux", json!({})).await.0,
        StatusCode::CREATED
    );

    assert_eq!(
        audit::verify_chain(&pool, DEFAULT_TENANT_ID).await.unwrap(),
        None
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn auth_is_required(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let a = apps(&pool);
    // No credential at all: the bare 404 (PLAN.md, "Quiet answers to unrecognised traffic").
    assert_eq!(
        call(&a.admin, Method::GET, "/api/v1/devices", None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &a.admin,
            Method::GET,
            "/api/v1/devices",
            Some("wrong"),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&a.device, Method::POST, "/device/v1/checkin", None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &a.device,
            Method::POST,
            "/device/v1/checkin",
            Some("mdmdev_nope"),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    // Retired devices are refused.
    let t = new_token(&a, json!({})).await;
    let (_, e) = enroll(&a, &t, "linux", json!({})).await;
    sqlx::query("UPDATE devices SET status = 'retired'")
        .execute(&pool)
        .await
        .unwrap();
    let (s, _, v) = call(
        &a.device,
        Method::POST,
        "/device/v1/checkin",
        e["device_credential"].as_str(),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["error"]["code"], "device_retired");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn admin_token_rolls_with_overlap(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    // During a roll both tokens work; afterwards only the new one.
    let both = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN.into(), ADMIN_NEXT.into()],
    ));
    assert_eq!(
        call(&both, Method::GET, "/api/v1/devices", Some(ADMIN), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &both,
            Method::GET,
            "/api/v1/devices",
            Some(ADMIN_NEXT),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let after = mdm_api::router(mdm_api::AppState::new(
        pool.clone(),
        DEFAULT_TENANT_ID,
        &[ADMIN_NEXT.into()],
    ));
    assert_eq!(
        call(&after, Method::GET, "/api/v1/devices", Some(ADMIN), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &after,
            Method::GET,
            "/api/v1/devices",
            Some(ADMIN_NEXT),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn device_credential_rotates_with_grace(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let a = apps(&pool);
    let t = new_token(&a, json!({})).await;
    let (_, e) = enroll(&a, &t, "linux", json!({})).await;
    let old = e["device_credential"].as_str().unwrap().to_string();

    let (s, _, r) = call(
        &a.device,
        Method::POST,
        "/device/v1/credential/rotate",
        Some(&old),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let new = r["device_credential"].as_str().unwrap().to_string();
    assert_ne!(old, new);

    // Grace period: the old credential still works until the new one is used.
    assert_eq!(
        call(
            &a.device,
            Method::POST,
            "/device/v1/checkin",
            Some(&old),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &a.device,
            Method::POST,
            "/device/v1/checkin",
            Some(&new),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &a.device,
            Method::POST,
            "/device/v1/checkin",
            Some(&old),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    // Grace period also ends by time.
    let (_, _, r2) = call(
        &a.device,
        Method::POST,
        "/device/v1/credential/rotate",
        Some(&new),
        None,
    )
    .await;
    sqlx::query("UPDATE devices SET previous_credential_expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        call(
            &a.device,
            Method::POST,
            "/device/v1/checkin",
            Some(&new),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &a.device,
            Method::POST,
            "/device/v1/checkin",
            r2["device_credential"].as_str(),
            None
        )
        .await
        .0,
        StatusCode::OK
    );

    assert_eq!(
        audit::verify_chain(&pool, DEFAULT_TENANT_ID).await.unwrap(),
        None
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn discovery_and_version_fallback(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let a = apps(&pool);
    let req = Request::builder()
        .uri("/device/discovery")
        .header("Mdm-Agent-Version", "9.0.0; device-api=3,2,1")
        .body(Body::empty())
        .unwrap();
    let resp = a.device.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let doc: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(doc["format"], "discovery@1");
    assert_eq!(doc["device_api"]["current"], 1);
    // A newer agent falls back to the highest version this server has.
    assert_eq!(doc["selected_device_api"], 1);

    // A version the server doesn't serve is a 404, the agent's cue to fall back.
    assert_eq!(
        call(&a.device, Method::POST, "/device/v2/checkin", None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&a.admin, Method::GET, "/api/v2/devices", Some(ADMIN), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (_, _, v) = call(&a.admin, Method::GET, "/api/versions", None, None).await;
    assert_eq!(v["versions"][0]["path"], "/api/v1");

    // A newer agent's extra fields are ignored (must-ignore).
    let t = new_token(&a, json!({})).await;
    assert_eq!(
        enroll(
            &a,
            &t,
            "linux",
            json!({"capabilities": {"setting_types": ["password@2"]}})
        )
        .await
        .0,
        StatusCode::CREATED
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn signing_keys_roll_and_revoke(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let t = DEFAULT_TENANT_ID;
    let now = Utc::now();
    let mut tx = pool.begin().await.unwrap();
    let k1 = keys::add_next(
        &mut tx,
        t,
        &keys::NewSigningKey {
            algorithm: "ed25519",
            role: KeyRole::Command,
            public_key: &test_pk(1),
            key_ref: None,
            valid_from: now,
            valid_until: now + Duration::days(365),
        },
    )
    .await
    .unwrap();
    keys::activate(&mut tx, t, &k1.kid).await.unwrap().unwrap();
    let k2 = keys::add_next(
        &mut tx,
        t,
        &keys::NewSigningKey {
            algorithm: "ed25519",
            role: KeyRole::Command,
            public_key: &test_pk(2),
            key_ref: None,
            valid_from: now,
            valid_until: now + Duration::days(365),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(k2.version, 2);

    // Announced key verifies before it signs; old key keeps signing.
    let set: Vec<String> = keys::verification_set(&pool, t, KeyRole::Command)
        .await
        .unwrap()
        .into_iter()
        .map(|k| k.kid)
        .collect();
    assert_eq!(set, vec![k2.kid.clone(), k1.kid.clone()]);
    assert_eq!(
        keys::active(&pool, t, KeyRole::Command)
            .await
            .unwrap()
            .unwrap()
            .kid,
        k1.kid
    );

    // Switch: old becomes retiring and still verifies.
    let mut c = pool.acquire().await.unwrap();
    keys::activate(&mut c, t, &k2.kid).await.unwrap().unwrap();
    assert_eq!(
        keys::active(&pool, t, KeyRole::Command)
            .await
            .unwrap()
            .unwrap()
            .kid,
        k2.kid
    );
    assert_eq!(
        keys::verification_set(&pool, t, KeyRole::Command)
            .await
            .unwrap()
            .len(),
        2
    );
    // Active key can't be retired without a replacement; the retiring one can.
    assert!(keys::retire(&mut c, t, &k2.kid).await.unwrap().is_none());
    keys::retire(&mut c, t, &k1.kid).await.unwrap().unwrap();
    assert_eq!(
        keys::verification_set(&pool, t, KeyRole::Command)
            .await
            .unwrap()
            .len(),
        1
    );

    // Emergency revoke drops it from verification at once. Other roles are untouched.
    keys::revoke(&mut c, t, &k2.kid, "suspected compromise")
        .await
        .unwrap()
        .unwrap();
    assert!(keys::verification_set(&pool, t, KeyRole::Command)
        .await
        .unwrap()
        .is_empty());
    assert!(keys::verification_set(&pool, t, KeyRole::Policy)
        .await
        .unwrap()
        .is_empty());

    // Manifests only move forward, and check-in reports the latest version.
    assert!(keys::publish_manifest(
        &mut c,
        t,
        1,
        "key_manifest@1",
        &json!({"keys": []}),
        "trust_root-1-x",
        "sig"
    )
    .await
    .unwrap());
    assert!(keys::publish_manifest(
        &mut c,
        t,
        2,
        "key_manifest@1",
        &json!({"keys": []}),
        "trust_root-1-x",
        "sig"
    )
    .await
    .unwrap());
    assert!(!keys::publish_manifest(
        &mut c,
        t,
        2,
        "key_manifest@1",
        &json!({}),
        "trust_root-1-x",
        "sig"
    )
    .await
    .unwrap());
    drop(c);
    let a = apps(&pool);
    let tok = new_token(&a, json!({})).await;
    let (_, e) = enroll(&a, &tok, "android", json!({})).await;
    let (_, _, ci) = call(
        &a.device,
        Method::POST,
        "/device/v1/checkin",
        e["device_credential"].as_str(),
        None,
    )
    .await;
    assert_eq!(ci["key_manifest_version"], 2);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn audit_log_is_tamper_evident(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let a = apps(&pool);
    new_token(&a, json!({})).await;
    new_token(&a, json!({})).await;
    assert_eq!(
        audit::verify_chain(&pool, DEFAULT_TENANT_ID).await.unwrap(),
        None
    );
    // Updates are refused outright.
    assert!(sqlx::query("UPDATE audit_log SET actor = 'mallory'")
        .execute(&pool)
        .await
        .is_err());
    // Even bypassing the trigger, the chain check spots the edit.
    let mut c = pool.acquire().await.unwrap();
    sqlx::query("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only")
        .execute(&mut *c)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE audit_log SET actor = 'mallory' WHERE id = (SELECT min(id) FROM audit_log)",
    )
    .execute(&mut *c)
    .await
    .unwrap();
    assert!(audit::verify_chain(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .is_some());
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn one_line_enrollment(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_install("http://mdm.lan", "https://mdm.lan", Some(&"b".repeat(64)))
            .unwrap(),
    );
    let (s, _, v) = call(
        &admin,
        Method::POST,
        "/api/v1/enrollment/one-liners",
        Some(ADMIN),
        Some(json!({"platform": "linux"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = v["token"].as_str().unwrap();
    let bash = v["commands"]["linux_bash"].as_str().unwrap();
    let ps = v["commands"]["windows_powershell"].as_str().unwrap();
    assert!(bash.starts_with("curl -fsSL http://mdm.lan/mdm/install.sh -o /tmp/mdm-install.sh"));
    assert!(bash.contains("sha256sum -c -") && bash.contains(token));
    assert!(ps.contains("iwr http://mdm.lan/mdm/install.ps1") && ps.contains(token));
    // Defaults for one-liners: 1 hour, 1 use; at most 7 days.
    let exp: chrono::DateTime<Utc> = v["enrollment_token"]["expires_at"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(exp < Utc::now() + Duration::minutes(61));
    assert_eq!(
        call(
            &admin,
            Method::POST,
            "/api/v1/enrollment/one-liners",
            Some(ADMIN),
            Some(json!({"ttl_hours": 200}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            "/api/v1/enrollment/one-liners",
            Some(ADMIN),
            Some(json!({"method": "oidc"}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &admin,
            Method::POST,
            "/api/v1/enrollment/one-liners",
            None,
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    // Without MDM_PUBLIC_URL the endpoint explains why it can't help.
    let a = apps(&pool);
    assert_eq!(
        call(
            &a.admin,
            Method::POST,
            "/api/v1/enrollment/one-liners",
            Some(ADMIN),
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // The scripts are served at the readable and the versioned paths, and match the hash in the command.
    for path in [
        "/mdm/install.sh",
        "/mdm/v1/install.sh",
        "/mdm/install.ps1",
        "/mdm/v1/install.ps1",
    ] {
        let resp = a
            .device
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let hash = mdm_core::secrets::sha256_hex(&body);
        let expected = if path.ends_with(".sh") {
            &v["commands"]["linux_script_sha256"]
        } else {
            &v["commands"]["windows_script_sha256"]
        };
        assert_eq!(&hash, expected.as_str().unwrap(), "{path}");
    }
    // The scripts for commands that name the console instead of `mydm-device.<console name>`.
    let served = mdm_db::apps::install_scripts(&pool, mdm_core::DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .for_device_name();
    for (path, want) in [
        ("/mdm/v2/install.sh", served.linux),
        ("/mdm/v2/install.ps1", served.windows),
    ] {
        let resp = a
            .device
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, want.as_bytes(), "{path}");
        assert!(want.contains("://mydm-device."), "{path}");
    }

    // The token use records what the script detected.
    let (s, e) = enroll(
        &a,
        token,
        "linux",
        json!({"detected": "os=linux;distro=rocky;version=9.4;arch=x86_64;package=rpm"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, _, dev) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{}", e["device_id"].as_str().unwrap()),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(dev["enrollment_detected"]["distro"], "rocky");
    assert_eq!(dev["enrollment_detected"]["package"], "rpm");
}

/// Security tools inventory: stored per product, collated for the fleet, stale signatures
/// counted, and devices whose (older) agent doesn't report the section never counted as gaps.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn security_tools_inventory(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let a = apps(&pool);
    let fresh = (Utc::now() - Duration::days(1)).to_rfc3339();
    let old = (Utc::now() - Duration::days(30)).to_rfc3339();

    // A new agent: Defender with fresh signatures, ClamAV with old ones, a SIEM agent, and a
    // section this server doesn't know (must-ignore: the report still lands).
    let t = new_token(&a, json!({})).await;
    let (s, new_dev) = enroll(&a, &t, "windows", json!({"hostname": "new-agent"})).await;
    assert_eq!(s, StatusCode::CREATED, "{new_dev}");
    let new_id = new_dev["device_id"].as_str().unwrap().to_string();
    let cred = new_dev["device_credential"].as_str().unwrap().to_string();
    let (s, _, rep) = call(
        &a.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(json!({"sections": {
            "security_tools": [
                {"product_key": "microsoft-defender", "name": "Microsoft Defender Antivirus",
                 "categories": ["antimalware"], "running": true, "enabled": true, "version": "4.18.1",
                 "signatures": {"version": "1.441.0.0", "updated_at": fresh}, "mode": "Normal"},
                {"product_key": "clamav", "name": "ClamAV", "categories": ["antimalware"],
                 "running": true, "signatures": {"version": "27000", "updated_at": old}},
                {"product_key": "wazuh-agent", "name": "Wazuh Agent", "categories": ["siem"], "running": false}
            ],
            "future_section": {"x": 1}
        }})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{rep}");
    assert_eq!(rep["changed"], json!(["security_tools"]));
    assert_eq!(rep["ignored"], json!(["future_section"]));

    // An older agent: inventory without the section.
    let t = new_token(&a, json!({})).await;
    let (s, old_dev) = enroll(
        &a,
        &t,
        "windows",
        json!({"hostname": "old-agent", "inventory": {"sections": {"os": {"version": "10"}}}}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{old_dev}");

    let (s, _, o) = call(
        &a.admin,
        Method::GET,
        "/api/v1/security-tools",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{o}");
    assert_eq!(o["stale_days"], 7);
    let cov = &o["coverage"][0];
    assert_eq!(cov["platform"], "windows");
    assert_eq!(cov["devices"], 2);
    assert_eq!(cov["reporting"], 1);
    assert_eq!(cov["antimalware"], 1);
    assert_eq!(cov["siem"], 0, "Wazuh is installed but stopped");
    assert_eq!(cov["stale_signatures"], 1);
    let products = o["products"].as_array().unwrap();
    assert_eq!(products.len(), 3);
    let clam = products
        .iter()
        .find(|p| p["product_key"] == "clamav")
        .unwrap();
    assert_eq!(clam["signatures_stale"], 1);
    let def = products
        .iter()
        .find(|p| p["product_key"] == "microsoft-defender")
        .unwrap();
    assert_eq!(def["signatures_current"], 1);
    assert_eq!(def["active"], 1);
    assert_eq!(def["versions"][0]["version"], "4.18.1");
    assert!(o["catalog"].as_array().unwrap().len() > 20);

    // A looser limit makes ClamAV current again.
    let (_, _, o) = call(
        &a.admin,
        Method::GET,
        "/api/v1/security-tools?stale_days=60",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(o["coverage"][0]["stale_signatures"], 0);

    let (s, _, devs) = call(
        &a.admin,
        Method::GET,
        "/api/v1/security-tools/devices?product_key=clamav",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(devs[0]["hostname"], "new-agent");
    assert_eq!(devs[0]["stale"], true);
    assert_eq!(devs[0]["sig_version"], "27000");

    // SIEM gap: the new agent only. The old agent sent no data and is not a gap.
    let (_, _, gaps) = call(
        &a.admin,
        Method::GET,
        "/api/v1/security-tools/gaps?category=siem",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(gaps.as_array().unwrap().len(), 1);
    assert_eq!(gaps[0]["device_id"], json!(new_id));
    let (s, _, _) = call(
        &a.admin,
        Method::GET,
        "/api/v1/security-tools/gaps?category=nope",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Products that disappear leave the table and the change log says so.
    let (s, _, _) = call(
        &a.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(json!({"sections": {"security_tools": [
            {"product_key": "microsoft-defender", "name": "Microsoft Defender Antivirus",
             "categories": ["antimalware"], "running": true, "enabled": true, "version": "4.18.1",
             "signatures": {"version": "1.441.0.0", "updated_at": fresh}, "mode": "Normal"}
        ]}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, _, changes) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{new_id}/inventory/changes?section=security_tools"),
        Some(ADMIN),
        None,
    )
    .await;
    let removed: Vec<_> = changes["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["change"] == "removed")
        .map(|c| c["item"].as_str().unwrap())
        .collect();
    assert_eq!(removed.len(), 2, "{changes}");
    let (_, _, o) = call(
        &a.admin,
        Method::GET,
        "/api/v1/security-tools",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(o["products"].as_array().unwrap().len(), 1);
}

/// Container engines inventory: stored as one section, normalised (sorted, ports in order),
/// diffed per engine, container and image; a refused shape is a 400; an older agent's inventory
/// without it simply has no section.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn container_engines_inventory(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let a = apps(&pool);
    let t = new_token(&a, json!({})).await;
    let (s, dev) = enroll(&a, &t, "linux", json!({"hostname": "podman-host"})).await;
    assert_eq!(s, StatusCode::CREATED, "{dev}");
    let id = dev["device_id"].as_str().unwrap().to_string();
    let cred = dev["device_credential"].as_str().unwrap().to_string();
    let report = |containers: Value| json!({"sections": {"containers": containers}});

    let (s, _, rep) = call(
        &a.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(report(json!({
            "engines": [
                {"key": "podman:user:alice", "kind": "podman", "rootless": true, "mode": "user", "user": "alice"},
                {"key": "docker", "kind": "docker", "version": "27.3.1", "mode": "service", "running": true, "future": 1}
            ],
            "containers": [
                {"engine": "docker", "name": "web", "image": "nginx:1.27", "state": "running",
                 "ports": ["0.0.0.0:8443->443/tcp", "0.0.0.0:8080->80/tcp"]},
                {"engine": "docker", "name": "db", "image": "postgres:17", "state": "exited"}
            ],
            "images": [{"engine": "docker", "id": "0123456789ab", "tags": ["nginx:1.27"], "size_bytes": 190000000}]
        }))),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{rep}");
    assert_eq!(rep["changed"], json!(["containers"]));

    let (_, _, inv) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{id}/inventory"),
        Some(ADMIN),
        None,
    )
    .await;
    let c = &inv["sections"]["containers"]["data"];
    assert_eq!(c["engines"][0]["key"], "docker");
    assert_eq!(c["engines"][0]["future"], 1, "unknown fields are kept");
    assert_eq!(c["containers"][0]["name"], "db");
    assert_eq!(
        c["containers"][1]["ports"],
        json!(["0.0.0.0:8080->80/tcp", "0.0.0.0:8443->443/tcp"])
    );

    // The web container stops, db goes away, a new image arrives.
    let (s, _, _) = call(
        &a.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(report(json!({
            "engines": [
                {"key": "docker", "kind": "docker", "version": "27.3.1", "mode": "service", "running": true, "future": 1},
                {"key": "podman:user:alice", "kind": "podman", "rootless": true, "mode": "user", "user": "alice"}
            ],
            "containers": [
                {"engine": "docker", "name": "web", "image": "nginx:1.27", "state": "exited",
                 "ports": ["0.0.0.0:8080->80/tcp", "0.0.0.0:8443->443/tcp"]}
            ],
            "images": [
                {"engine": "docker", "id": "0123456789ab", "tags": ["nginx:1.27"], "size_bytes": 190000000},
                {"engine": "docker", "id": "ba9876543210", "tags": ["redis:7"]}
            ]
        }))),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, _, changes) = call(
        &a.admin,
        Method::GET,
        &format!("/api/v1/devices/{id}/inventory/changes?section=containers"),
        Some(ADMIN),
        None,
    )
    .await;
    let mut latest: Vec<(String, String)> = changes["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            !(c["change"] == "added"
                && c["old_value"].is_null()
                && c["item"] != "image:docker/ba9876543210")
        })
        .map(|c| {
            (
                c["item"].as_str().unwrap().to_string(),
                c["change"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    latest.sort();
    assert_eq!(
        latest,
        vec![
            ("container:docker/db".to_string(), "removed".to_string()),
            ("container:docker/web".to_string(), "changed".to_string()),
            ("image:docker/ba9876543210".to_string(), "added".to_string()),
        ],
        "{changes}"
    );

    // Same content in another order: nothing changed.
    let (_, _, rep) = call(
        &a.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(report(json!({
            "images": [
                {"engine": "docker", "id": "ba9876543210", "tags": ["redis:7"]},
                {"engine": "docker", "id": "0123456789ab", "tags": ["nginx:1.27"], "size_bytes": 190000000}
            ],
            "containers": [
                {"engine": "docker", "name": "web", "image": "nginx:1.27", "state": "exited",
                 "ports": ["0.0.0.0:8443->443/tcp", "0.0.0.0:8080->80/tcp"]}
            ],
            "engines": [
                {"key": "podman:user:alice", "kind": "podman", "rootless": true, "mode": "user", "user": "alice"},
                {"key": "docker", "kind": "docker", "version": "27.3.1", "mode": "service", "running": true, "future": 1}
            ]
        }))),
    )
    .await;
    assert_eq!(rep["unchanged"], json!(["containers"]), "{rep}");

    // A newer agent adds Kubernetes: its clusters, workloads and Helm apps are in the change log,
    // pods and their containers are only listed.
    let cluster = |pod: &str, chart: &str| {
        report(json!({
            "engines": [{"key": "containerd:k3s", "kind": "containerd", "mode": "kubernetes", "cluster": "k3s"}],
            "containers": [{"engine": "containerd:k3s", "name": format!("ci/{pod}/build"), "namespace": "ci", "pod": pod}],
            "images": [],
            "clusters": [{"key": "k3s", "distribution": "k3s", "role": "server", "running": true, "answered": true}],
            "nodes": [{"cluster": "k3s", "name": "n1", "state": "ready"}],
            "workloads": [{"cluster": "k3s", "namespace": "ci", "kind": "Deployment", "name": "runner", "state": "running"}],
            "pods": [{"cluster": "k3s", "namespace": "ci", "name": pod, "state": "running"}],
            "apps": [{"cluster": "k3s", "namespace": "ci", "name": "runner", "version": chart, "status": "deployed"}]
        }))
    };
    let changes = || async {
        let (_, _, c) = call(
            &a.admin,
            Method::GET,
            &format!("/api/v1/devices/{id}/inventory/changes?section=containers&limit=200"),
            Some(ADMIN),
            None,
        )
        .await;
        c["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                format!(
                    "{} {}",
                    c["change"].as_str().unwrap(),
                    c["item"].as_str().unwrap()
                )
            })
            .collect::<Vec<_>>()
    };
    let path = "/device/v1/inventory";
    for (pod, chart) in [("job-1", "0.94.0"), ("job-2", "0.95.2")] {
        let body = Some(cluster(pod, chart));
        let (s, _, rep) = call(&a.device, Method::POST, path, Some(&cred), body).await;
        assert_eq!(s, StatusCode::OK, "{rep}");
        assert_eq!(rep["changed"], json!(["containers"]));
    }
    let log = changes().await;
    for item in [
        "added cluster:k3s",
        "added node:k3s/n1",
        "added workload:k3s/ci/Deployment/runner",
        "added helm:k3s/ci/runner",
        "changed helm:k3s/ci/runner",
    ] {
        assert!(log.iter().any(|l| l == item), "{item}: {log:?}");
    }
    assert!(!log.iter().any(|l| l.contains("job-")), "{log:?}");

    // A malformed section is refused.
    let (s, _, _) = call(
        &a.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(report(json!([{"engine": "docker"}]))),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}
