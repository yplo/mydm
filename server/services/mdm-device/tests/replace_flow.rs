// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Replace device (docs/contracts/v1.md §43.6): the token method carries group, user and mode;
//! the serial method links only a matching platform and serial; the new record has its own
//! credential; each `retire_old` choice wipes or retires the old record at the right moment;
//! a platform change needs confirming; cancel and expiry revoke the token; RBAC and audit.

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
    st: mdm_api::AppState,
    api: Router,
    dev: Router,
    group: String,
}

async fn lab(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone());
    let api = mdm_api::router(st.clone());
    let dev = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Front desk"})),
    )
    .await;
    Lab {
        pool,
        st,
        api,
        dev,
        group: g["id"].as_str().unwrap().to_string(),
    }
}

/// Enroll with `token` (or a fresh ungrouped token); returns (device id, credential, status).
async fn enroll_with(
    l: &Lab,
    token: Option<&str>,
    platform: &str,
    serial: &str,
) -> (StatusCode, Value) {
    let token = match token {
        Some(t) => t.to_string(),
        None => {
            let (_, t) = admin(
                &l.api,
                Method::POST,
                "/api/v1/enrollment-tokens",
                Some(json!({"platform": platform})),
            )
            .await;
            t["token"].as_str().unwrap().to_string()
        }
    };
    call(
        &l.dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": token, "platform": platform, "serial": serial, "hostname": format!("host-{serial}"),
                    "inventory": {"sections": {"mdm": {"erase": {"how": "windows_reset"}}}}})),
    )
    .await
}

/// An enrolled device in the lab's group with a device user.
async fn old_device(l: &Lab, serial: &str) -> (String, String) {
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "windows", "device_group_id": l.group})),
    )
    .await;
    let (s, e) = enroll_with(l, t["token"].as_str(), "windows", serial).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let id = e["device_id"].as_str().unwrap().to_string();
    let (_, u) = admin(
        &l.api,
        Method::POST,
        "/api/v1/end-users",
        Some(json!({"username": format!("user-{serial}"), "display_name": "Mei Lin"})),
    )
    .await;
    let (s, d) = admin(
        &l.api,
        Method::PATCH,
        &format!("/api/v1/devices/{id}"),
        Some(json!({"primary_user_id": u["id"]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    (id, e["device_credential"].as_str().unwrap().to_string())
}

async fn device(l: &Lab, id: &str) -> Value {
    admin(&l.api, Method::GET, &format!("/api/v1/devices/{id}"), None)
        .await
        .1
}

async fn commands(pool: &PgPool, device: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT type FROM device_commands WHERE device_id = $1 ORDER BY id")
        .bind(Uuid::parse_str(device).unwrap())
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn replacement(l: &Lab, id: &str) -> Value {
    let (_, v) = admin(&l.api, Method::GET, "/api/v1/replacements", None).await;
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .cloned()
        .unwrap_or(Value::Null)
}

async fn audit_actions(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT action FROM audit_log ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Ack a command as the device that holds it.
async fn ack_done(l: &Lab, cred: &str, device: &str) {
    let cmd: Uuid =
        sqlx::query_scalar("SELECT id FROM device_commands WHERE device_id = $1 AND type = 'wipe'")
            .bind(Uuid::parse_str(device).unwrap())
            .fetch_one(&l.pool)
            .await
            .unwrap();
    let (s, v) = call(
        &l.dev,
        Method::POST,
        "/device/v1/acks",
        Some(cred),
        Some(json!({"results": [{"command_id": cmd, "status": "done"}]})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn token_method_carries_over_and_wipes_on_contact(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    let (old, old_cred) = old_device(&l, "SN-OLD-0001").await;
    let before = device(&l, &old).await;

    // Preview names what carries over.
    let (s, p) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{old}/replace/preview"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(p["carries"]["device_group_id"], l.group.as_str());
    assert_eq!(p["carries"]["primary_user_name"], "Mei Lin");

    let (s, r) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{old}/replace"),
        Some(json!({"method": "token", "retire_old": "wipe_on_contact"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let rid = r["replacement_id"].as_str().unwrap().to_string();
    assert_eq!(r["replacement"]["status"], "pending");
    assert_eq!(r["enrollment_token"]["max_uses"], 1);
    // A second one for the same device waits for the first to end.
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{old}/replace"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, e) = enroll_with(&l, r["token"].as_str(), "windows", "SN-NEW-0002").await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let new = e["device_id"].as_str().unwrap().to_string();
    assert_ne!(e["device_credential"].as_str().unwrap(), old_cred);
    let after = device(&l, &new).await;
    assert_eq!(after["device_group_id"], l.group.as_str());
    assert_eq!(after["primary_user_id"], before["primary_user_id"]);
    // The old one stays active until its wipe is carried out.
    assert_eq!(device(&l, &old).await["status"], "active");
    let rr = replacement(&l, &rid).await;
    assert_eq!(rr["status"], "enrolled");
    assert_eq!(rr["new_device_id"], new.as_str());
    // The new record's change log says where it came from.
    let (_, ch) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{new}/inventory/changes"),
        None,
    )
    .await;
    assert!(ch.to_string().contains("SN-OLD-0001"), "{ch}");
    assert!(audit_actions(&l.pool)
        .await
        .contains(&"device.replaced".into()));

    // The background step sends the wipe once, then closes the replacement when it's done.
    let round = mdm_api::replace::run_once(&l.st).await.unwrap();
    assert_eq!(round.wipes_sent, 1);
    mdm_api::replace::run_once(&l.st).await.unwrap();
    assert_eq!(commands(&l.pool, &old).await, vec!["wipe"]);
    assert!(commands(&l.pool, &new).await.is_empty());
    ack_done(&l, &old_cred, &old).await;
    assert_eq!(device(&l, &old).await["status"], "retired");
    let round = mdm_api::replace::run_once(&l.st).await.unwrap();
    assert_eq!(round.done, 1);
    assert_eq!(replacement(&l, &rid).await["status"], "done");
    // The token was for one use.
    let (s, _) = enroll_with(&l, r["token"].as_str(), "windows", "SN-NEW-0003").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn retire_and_wipe_now_and_overlap(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;

    // retire: the old record is retired when the new one enrolls, without a wipe.
    let (a, _) = old_device(&l, "SN-A-0001").await;
    let (_, r) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{a}/replace"),
        Some(json!({"retire_old": "retire"})),
    )
    .await;
    let (s, _) = enroll_with(&l, r["token"].as_str(), "windows", "SN-A-0002").await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(device(&l, &a).await["status"], "retired");
    assert!(commands(&l.pool, &a).await.is_empty());
    assert_eq!(
        replacement(&l, r["replacement_id"].as_str().unwrap()).await["status"],
        "done"
    );

    // wipe_now: the wipe goes out when the replacement starts.
    let (b, _) = old_device(&l, "SN-B-0001").await;
    let (s, r) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{b}/replace"),
        Some(json!({"retire_old": "wipe_now"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(commands(&l.pool, &b).await, vec!["wipe"]);
    assert!(r["replacement"]["wipe_command_id"].is_string());

    // overlap: no wipe until the days are over.
    let (c, _) = old_device(&l, "SN-C-0001").await;
    let (_, r) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{c}/replace"),
        Some(json!({"retire_old": "overlap", "overlap_days": 3})),
    )
    .await;
    let rid = r["replacement_id"].as_str().unwrap().to_string();
    enroll_with(&l, r["token"].as_str(), "windows", "SN-C-0002").await;
    mdm_api::replace::run_once(&l.st).await.unwrap();
    assert!(commands(&l.pool, &c).await.is_empty());
    sqlx::query(
        "UPDATE device_replacements SET enrolled_at = now() - interval '4 days' WHERE id = $1",
    )
    .bind(Uuid::parse_str(&rid).unwrap())
    .execute(&l.pool)
    .await
    .unwrap();
    mdm_api::replace::run_once(&l.st).await.unwrap();
    assert_eq!(commands(&l.pool, &c).await, vec!["wipe"]);
}

/// Hardware that was enrolled before (a spare PC from the pool) and now replaces another device
/// takes the replaced device's user, not the one its own earlier record had: the admin named the
/// device it replaces (found by the Windows and Linux VM run, 19 Dec 2026).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn reused_hardware_takes_the_replaced_devices_user(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    let (old, _) = old_device(&l, "SN-OLD-2001").await;
    let (spare, _) = old_device(&l, "SN-SPARE-2002").await;
    let user = device(&l, &old).await["primary_user_id"].clone();
    assert!(user.is_string());
    assert_ne!(device(&l, &spare).await["primary_user_id"], user);
    let (s, r) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{old}/replace"),
        Some(json!({"method": "token", "retire_old": "retire"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, e) = enroll_with(&l, r["token"].as_str(), "windows", "SN-SPARE-2002").await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let new = device(&l, e["device_id"].as_str().unwrap()).await;
    assert_eq!(new["primary_user_id"], user, "{new}");
    assert_eq!(device(&l, &spare).await["status"], "retired");
    assert_eq!(device(&l, &old).await["status"], "retired");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn serial_method_links_only_the_named_hardware(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    let (old, _) = old_device(&l, "SN-OLD-1001").await;
    // A placeholder serial is refused.
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{old}/replace"),
        Some(json!({"method": "serial", "serial": "None"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, r) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{old}/replace"),
        Some(json!({"method": "serial", "serial": "SN-NEW-1002", "retire_old": "retire"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert!(r["token"].is_null());

    // Other hardware, or the same serial on another platform, isn't linked.
    let (s, e) = enroll_with(&l, None, "windows", "SN-OTHER-1003").await;
    assert_eq!(s, StatusCode::CREATED);
    assert!(device(&l, e["device_id"].as_str().unwrap()).await["device_group_id"].is_null());
    let (s, _) = enroll_with(&l, None, "linux", "SN-NEW-1002").await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(device(&l, &old).await["status"], "active");

    // The named hardware, with any valid token, is.
    let (s, e) = enroll_with(&l, None, "windows", "SN-NEW-1002").await;
    assert_eq!(s, StatusCode::CREATED);
    let new = e["device_id"].as_str().unwrap();
    assert_eq!(device(&l, new).await["device_group_id"], l.group.as_str());
    assert_eq!(device(&l, &old).await["status"], "retired");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn refusals_cancel_expiry_and_rbac(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (old, _) = old_device(&l, "SN-OLD-2001").await;
    let url = format!("/api/v1/devices/{old}/replace");

    for (body, want) in [
        (json!({"platform": "linux"}), StatusCode::CONFLICT),
        (json!({"retire_old": "melt"}), StatusCode::BAD_REQUEST),
        (
            json!({"carry_available_apps": true}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"retire_old": "overlap", "overlap_days": 0}),
            StatusCode::BAD_REQUEST,
        ),
        (json!({"method": "serial"}), StatusCode::BAD_REQUEST),
    ] {
        let (s, v) = admin(&l.api, Method::POST, &url, Some(body.clone())).await;
        assert_eq!(s, want, "{body}: {v}");
    }
    assert!(admin(&l.api, Method::GET, "/api/v1/replacements", None)
        .await
        .1["items"]
        .as_array()
        .unwrap()
        .is_empty());

    // A platform change goes through once confirmed; cancel revokes its token.
    let (s, r) = admin(
        &l.api,
        Method::POST,
        &url,
        Some(json!({"platform": "linux", "confirm_platform_change": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(r["enrollment_token"]["platform"], "linux");
    let rid = r["replacement_id"].as_str().unwrap().to_string();
    let (s, _) = admin(
        &l.api,
        Method::DELETE,
        &format!("/api/v1/replacements/{rid}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(replacement(&l, &rid).await["status"], "cancelled");
    let (s, _) = enroll_with(&l, r["token"].as_str(), "windows", "SN-NEW-2002").await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "a cancelled replacement's token is revoked"
    );

    // Expiry: the background step closes it and revokes the token.
    let (_, r) = admin(&l.api, Method::POST, &url, Some(json!({}))).await;
    let rid = r["replacement_id"].as_str().unwrap().to_string();
    sqlx::query(
        "UPDATE device_replacements SET expires_at = now() - interval '1 minute' WHERE id = $1",
    )
    .bind(Uuid::parse_str(&rid).unwrap())
    .execute(&l.pool)
    .await
    .unwrap();
    let round = mdm_api::replace::run_once(&l.st).await.unwrap();
    assert_eq!(round.expired, 1);
    assert_eq!(replacement(&l, &rid).await["status"], "expired");
    let (s, _) = enroll_with(&l, r["token"].as_str(), "windows", "SN-NEW-2003").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let actions = audit_actions(&l.pool).await;
    for a in [
        "device.replace",
        "device.replace_cancel",
        "device.replace_expired",
    ] {
        assert!(actions.contains(&a.to_string()), "{a} audited");
    }

    // RBAC: Helpdesk can look but not replace; a group-scoped admin doesn't see other groups.
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "hd", "role": "helpdesk"})),
    )
    .await;
    let hd = t["token"].as_str().unwrap();
    let (s, _) = call(&l.api, Method::POST, &url, Some(hd), Some(json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(
        &l.api,
        Method::GET,
        &format!("{url}/preview"),
        Some(hd),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, g2) = admin(
        &l.api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Warehouse"})),
    )
    .await;
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "wh", "role": "admin", "device_group_ids": [g2["id"]]})),
    )
    .await;
    let wh = t["token"].as_str().unwrap();
    let (s, _) = call(&l.api, Method::POST, &url, Some(wh), Some(json!({}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, v) = call(&l.api, Method::GET, "/api/v1/replacements", Some(wh), None).await;
    assert!(v["items"].as_array().unwrap().is_empty());
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_second_admin_approves_first(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (old, _) = old_device(&l, "SN-OLD-3001").await;
    let url = format!("/api/v1/devices/{old}/replace");
    let (s, v) = admin(
        &l.api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"devices.replace_approval": "required"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut tokens = vec![];
    for (name, role) in [("second", "admin"), ("hd", "helpdesk")] {
        let (_, t) = admin(
            &l.api,
            Method::POST,
            "/api/v1/api-tokens",
            Some(json!({"name": name, "role": role})),
        )
        .await;
        tokens.push(t["token"].as_str().unwrap().to_string());
    }
    let (second, helpdesk) = (tokens[0].as_str(), tokens[1].as_str());

    // Asking makes no token and sends no wipe, even with `wipe_now`.
    let (s, r) = admin(
        &l.api,
        Method::POST,
        &url,
        Some(json!({"retire_old": "wipe_now"})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{r}");
    assert!(r.get("token").is_none(), "{r}");
    assert_eq!(r["replacement"]["status"], "waiting_approval");
    assert!(commands(&l.pool, &old).await.is_empty());
    let rid = r["replacement_id"].as_str().unwrap().to_string();
    let step = |what: &str| format!("/api/v1/replacements/{rid}/{what}");
    let (s, _) = admin(&l.api, Method::POST, &url, Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "one at a time");

    // It shows on the home page and in the device list.
    let (_, d) = admin(&l.api, Method::GET, "/api/v1/dashboard", None).await;
    assert!(
        d["approvals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["kind"] == "replacement" && a["waiting"] == 1),
        "{d}"
    );
    let (_, v) = admin(
        &l.api,
        Method::GET,
        "/api/v1/devices?replacement=waiting",
        None,
    )
    .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "{v}");

    // Not before the approval, not by whoever asked, not without the permission.
    let (s, _) = admin(&l.api, Method::POST, &step("start"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = admin(&l.api, Method::POST, &step("approve"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(&l.api, Method::POST, &step("approve"), Some(helpdesk), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(replacement(&l, &rid).await["status"], "waiting_approval");

    let (s, v) = call(&l.api, Method::POST, &step("approve"), Some(second), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["replacement"]["status"], "approved");
    assert!(
        commands(&l.pool, &old).await.is_empty(),
        "nothing wiped yet"
    );

    // Starting makes the token and sends the wipe, once.
    let (s, r) = admin(&l.api, Method::POST, &step("start"), None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["replacement"]["status"], "pending");
    assert_eq!(commands(&l.pool, &old).await, ["wipe"]);
    let (s, _) = admin(&l.api, Method::POST, &step("start"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = enroll_with(&l, r["token"].as_str(), "windows", "SN-NEW-3002").await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(replacement(&l, &rid).await["status"], "enrolled");

    // A denied request is over, and the device can be asked for again; an old request expires.
    let (old, _) = old_device(&l, "SN-OLD-3003").await;
    let url = format!("/api/v1/devices/{old}/replace");
    let ask = || {
        admin(
            &l.api,
            Method::POST,
            &url,
            Some(json!({"retire_old": "retire"})),
        )
    };
    let (_, r) = ask().await;
    let rid = r["replacement_id"].as_str().unwrap().to_string();
    let (s, _) = call(
        &l.api,
        Method::POST,
        &format!("/api/v1/replacements/{rid}/deny"),
        Some(second),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(replacement(&l, &rid).await["status"], "denied");
    let (s, r) = ask().await;
    assert_eq!(s, StatusCode::ACCEPTED, "{r}");
    let rid = r["replacement_id"].as_str().unwrap().to_string();
    sqlx::query(
        "UPDATE device_replacements SET expires_at = now() - interval '1 minute' WHERE id = $1",
    )
    .bind(Uuid::parse_str(&rid).unwrap())
    .execute(&l.pool)
    .await
    .unwrap();
    let (s, _) = call(
        &l.api,
        Method::POST,
        &format!("/api/v1/replacements/{rid}/approve"),
        Some(second),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(mdm_api::replace::run_once(&l.st).await.unwrap().expired, 1);
    assert_eq!(replacement(&l, &rid).await["status"], "expired");

    let actions = audit_actions(&l.pool).await;
    for a in [
        "device.replace_request",
        "device.replace_approve",
        "device.replace_deny",
        "device.replace",
    ] {
        assert!(actions.contains(&a.to_string()), "{a} audited");
    }
}

/// Enroll a Windows PC whose agent says where its serial comes from (contract §44.7).
async fn enroll_pc(l: &Lab, serial: &str, source: Option<&str>) -> (String, String) {
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "windows"})),
    )
    .await;
    let mut hw = json!({"serial": serial});
    if let Some(s) = source {
        hw["serial_source"] = json!(s);
    }
    let (s, e) = call(
        &l.dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": t["token"], "platform": "windows", "serial": serial,
                    "hostname": "pc", "inventory": {"sections": {"hardware": hw}}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().into(),
        e["device_credential"].as_str().unwrap().into(),
    )
}

/// PCs whose maker left "Default string" as the serial: they stay apart, a newer agent's mainboard
/// serial takes over the record, and only the same board enrolling again retires its old record.
#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn pcs_sharing_a_placeholder_serial(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (a, cred) = enroll_pc(&l, "Default string", None).await;
    let (b, _) = enroll_pc(&l, "Default string", None).await;
    for id in [&a, &b] {
        let d = device(&l, id).await;
        assert_eq!(d["status"], "active", "{d}");
        assert!(d["serial"].is_null(), "a placeholder is no serial: {d}");
    }

    // A record from before the upgrade still holds the placeholder (an older server stored it).
    sqlx::query("UPDATE devices SET serial = 'Default string' WHERE id = ANY($1)")
        .bind(vec![
            Uuid::parse_str(&a).unwrap(),
            Uuid::parse_str(&b).unwrap(),
        ])
        .execute(&l.pool)
        .await
        .unwrap();
    // A network access control system asking for the placeholder gets no device at all.
    let (s, v) = admin(
        &l.api,
        Method::GET,
        "/api/v1/nac/lookup?serial=Default%20string",
        None,
    )
    .await;
    assert_eq!((s, &v["found"]), (StatusCode::OK, &json!(false)), "{v}");
    // Nor can a replacement wait for it.
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{a}/replace"),
        Some(json!({"method": "serial", "serial": "Default string", "retire_old": "retire"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // The updated agent reports the mainboard's serial.
    let (s, v) = call(
        &l.dev,
        Method::POST,
        "/device/v1/inventory",
        Some(&cred),
        Some(json!({"sections": {"hardware": {"serial": "BOARD-000A", "serial_source": "baseboard"}}})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let d = device(&l, &a).await;
    assert_eq!(d["serial"], "BOARD-000A");
    assert_eq!(d["serial_source"], "baseboard");

    // Another maker's system serial that happens to be the same text is other hardware.
    let (c, _) = enroll_pc(&l, "BOARD-000A", None).await;
    assert_eq!(device(&l, &a).await["status"], "active");
    // The same PC reinstalled is recognised by its board.
    let (a2, _) = enroll_pc(&l, "BOARD-000A", Some("baseboard")).await;
    assert_eq!(device(&l, &a).await["status"], "retired");
    for id in [&a2, &b, &c] {
        assert_eq!(device(&l, id).await["status"], "active");
    }
    // Enrollment itself keeps where the number came from, so the next reinstall matches too.
    assert_eq!(device(&l, &a2).await["serial_source"], "baseboard");
    assert!(device(&l, &c).await["serial_source"].is_null());
    let (a3, _) = enroll_pc(&l, "BOARD-000A", Some("baseboard")).await;
    assert_eq!(device(&l, &a2).await["status"], "retired");
    for id in [&a3, &c] {
        assert_eq!(device(&l, id).await["status"], "active");
    }

    // Replace device by serial number works with a mainboard serial.
    let (s, v) = admin(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{b}/replace"),
        Some(json!({"method": "serial", "serial": "BOARD-000D", "retire_old": "retire"})),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    enroll_pc(&l, "BOARD-000D", Some("baseboard")).await;
    assert_eq!(device(&l, &b).await["status"], "retired");
}
