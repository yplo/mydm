// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Credential vault end to end: the agent against the real server code (FakeSys OS). First
//! rotation with escrow before change, a view with a fresh second factor, rotation after a view,
//! rotation on request, a VM snapshot rollback detected and answered with a rotation (the old
//! version still viewable), a version unknown to the vault, and a failed local change.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::{agent, plugins, state::Store, sys::FakeSys};
use mdm_api::otp;
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::vault::RotateReason;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    token: &str,
    m: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let r = Request::builder().method(m).uri(uri);
    let r = if token.is_empty() {
        r
    } else {
        r.header(header::AUTHORIZATION, format!("Bearer {token}"))
    };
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
    call(app, ADMIN, m, uri, body).await
}

/// Lab signing plus a vault key: offline root, policy, command and vault keys, manifest v1.
async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let (_, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command", "vault"] {
        let (s, v) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        if role == "vault" {
            assert_eq!(v["algorithm"], "x25519", "{v}");
        }
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    assert!(
        m.keys.iter().any(|k| k.alg == "x25519"),
        "vault key in the manifest"
    );
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for k in kids {
        let (s, v) = admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{k}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

fn code(secret: &[u8], step_offset: i64) -> String {
    // The server takes a code at most one step old. Close to the end of a step the code from the
    // step before runs out on its way there, so wait for the next step.
    while step_offset < 0 && chrono::Utc::now().timestamp() % 30 >= 25 {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let step = chrono::Utc::now().timestamp() / 30 + step_offset;
    otp::hotp(secret, step as u64, 6)
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn credential_vault_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_vault_retention(365, 2),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;

    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Lab VMs"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-vault-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.put("/etc/shadow", "root:HASH-A:20000:0:99999:7:::\n");
    let st = agent::enroll(
        &store,
        &sys,
        agent::EnrollArgs {
            server: server.clone(),
            token: t["token"].as_str().unwrap().into(),
            ca_sha256: None,
            detected: None,
            allow_http: true,
            reenroll: false,
        },
    )
    .await
    .unwrap();
    let dev = st.device_id;

    // Policy: rotate root; a viewed password is replaced at the next round (grace 0 hours).
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "LAPS"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "desktop.credential_rotation@1", "id": "root",
            "value": {"account": "builtin", "length": 20, "after_view_grace_hours": 0}}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;

    let plugins = plugins::all();
    let password_set = |n: usize| -> String {
        let inputs = sys.inputs.lock().unwrap();
        let (cmd, input) = &inputs[n];
        assert_eq!(cmd, "chpasswd");
        String::from_utf8(input.clone())
            .unwrap()
            .trim_end()
            .strip_prefix("root:")
            .unwrap()
            .to_string()
    };

    // 1. First round: escrow, then set.
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    assert_eq!(
        r.rotated,
        vec![("builtin".to_string(), 1, RotateReason::Initial)]
    );
    let p1 = password_set(0);
    assert_eq!(p1.len(), 20);
    assert!(
        !sys.ran().join("\n").contains(&p1),
        "password never on a command line"
    );
    let snapshot = std::fs::read(store.state_path()).unwrap(); // "VM snapshot"
    let (_, c) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/credentials"),
        None,
    )
    .await;
    assert_eq!(c["accounts"][0]["state"], "ok", "{c}");
    assert_eq!(c["accounts"][0]["current_counter"], 1, "{c}");
    assert!(!c.to_string().contains(&p1), "lists never carry secrets");
    assert!(!c.to_string().contains("\"ct\""));

    // A quiet round rotates nothing.
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        r.rotated.is_empty() && r.problems.is_empty(),
        "{:?}",
        r.problems
    );

    // 2. Viewing needs a fresh second factor: the bootstrap token has none.
    let view_uri = format!("/api/v1/devices/{dev}/credentials/builtin/view");
    let (s, v) = admin(
        &api,
        Method::POST,
        &view_uri,
        Some(json!({"reason": "INC-1", "second_factor": {"kind": "totp", "code": "000000"}})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], "step_up_unavailable", "{v}");

    // A helpdesk account with an authenticator app.
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/users",
        Some(json!({"username": "hd", "role": "helpdesk", "password": "correct horse battery"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, l) = call(
        &api,
        "",
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username": "hd", "password": "correct horse battery"})),
    )
    .await;
    let secret = otp::base32_decode(l["enroll"]["secret"].as_str().unwrap()).unwrap();
    let (s, v) = call(
        &api,
        "",
        Method::POST,
        "/api/v1/auth/login/verify",
        Some(json!({"challenge": l["challenge"], "kind": "totp", "code": code(&secret, -1)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let hd = v["token"].as_str().unwrap().to_string();

    // No reason, or a wrong code: refused (and audited).
    let (s, _) = call(
        &api,
        &hd,
        Method::POST,
        &view_uri,
        Some(json!({"reason": "", "second_factor": {"kind": "totp", "code": code(&secret, 0)}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(
        &api,
        &hd,
        Method::POST,
        &view_uri,
        Some(json!({"reason": "INC-1", "second_factor": {"kind": "totp", "code": "123456"}})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, v) = call(
        &api,
        &hd,
        Method::POST,
        &view_uri,
        Some(json!({"reason": "INC-1 locked out", "second_factor": {"kind": "totp", "code": code(&secret, 0)}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["password"], p1.as_str());
    assert_eq!(v["counter"], 1);

    // 3. Grace 0 hours: the viewed password is replaced at the next round.
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(
        r.rotated,
        vec![("builtin".to_string(), 2, RotateReason::Viewed)]
    );
    let p2 = password_set(1);
    assert_ne!(p1, p2);

    // 4. Rotate on request.
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/credentials/builtin/rotate"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r
        .rotated
        .contains(&("builtin".to_string(), 3, RotateReason::Requested)));

    // 5. The VM goes back to the snapshot taken after version 1: the server spots the rollback,
    //    the agent rotates at once, and version 1 stays viewable for the restored machine.
    std::fs::write(store.state_path(), &snapshot).unwrap();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        r.rotated
            .contains(&("builtin".to_string(), 4, RotateReason::Rollback)),
        "{:?}",
        r.rotated
    );
    let (_, c) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/credentials"),
        None,
    )
    .await;
    let a = &c["accounts"][0];
    assert_eq!(a["state"], "ok", "rotated again: {c}");
    assert_eq!(a["current_counter"], 4);
    assert_eq!(a["rollback_counter"], 1);
    assert!(a["rollback_detected_at"].is_string(), "{c}");
    let (s, v) = call(
        &api,
        &hd,
        Method::POST,
        &view_uri,
        Some(json!({"counter": 1, "reason": "restored VM", "second_factor": {"kind": "totp", "code": code(&secret, 1)}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["password"],
        p1.as_str(),
        "the password the restored VM has"
    );

    // 6. A version the vault doesn't know (as after a server restore from backup): rotate.
    let mut st = store.load().unwrap().unwrap();
    st.vault.get_mut("builtin").unwrap().counter = Some(99);
    store.save(&st).unwrap();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r
        .rotated
        .contains(&("builtin".to_string(), 5, RotateReason::UnknownToVault)));

    // 7. The local change fails: the version is marked failed and the current one stays.
    sys.answer("chpasswd", 1, "");
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/credentials/builtin/rotate"),
        None,
    )
    .await;
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        r.problems.iter().any(|p| p.contains("chpasswd")),
        "{:?}",
        r.problems
    );
    let (_, c) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/credentials"),
        None,
    )
    .await;
    assert_eq!(c["accounts"][0]["current_counter"], 5, "{c}");
    let failed = c["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["counter"] == 6)
        .unwrap();
    assert_eq!(failed["status"], "failed");
    assert_eq!(
        store.load().unwrap().unwrap().vault["builtin"].counter,
        Some(5)
    );

    // 8. Someone changes the password on the device by hand: the agent notices and rotates.
    sys.answer("chpasswd", 0, "");
    let r = agent::round(&store, &sys, &plugins).await.unwrap(); // the pending request, now OK
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.rotated.is_empty(), "nothing changed: {:?}", r.rotated);
    // State written by an older agent has no marker: the next round records a baseline instead
    // of rotating, and a later change is still noticed.
    let mut st = store.load().unwrap().unwrap();
    st.vault.get_mut("builtin").unwrap().os_marker = None;
    store.save(&st).unwrap();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.rotated.is_empty(), "baseline only: {:?}", r.rotated);
    assert!(store.load().unwrap().unwrap().vault["builtin"]
        .os_marker
        .is_some());
    sys.put("/etc/shadow", "root:HASH-B:20000:0:99999:7:::\n");
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(r.rotated.len(), 1, "{:?}", r.rotated);
    assert_eq!(r.rotated[0].2, RotateReason::LocalChange);
    let current = r.rotated[0].1;

    // 9. History older than the retention (365 days, at least 2 kept) is pruned at the next
    //    escrow, except the current version and the one the restored VM held (1).
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::vault::backdate(&mut conn, DEFAULT_TENANT_ID, dev, "builtin", 400)
        .await
        .unwrap();
    drop(conn);
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/credentials/builtin/rotate"),
        None,
    )
    .await;
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(r.rotated.len(), 1, "{:?}", r.problems);
    let (_, c) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/credentials"),
        None,
    )
    .await;
    let mut kept: Vec<i64> = c["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["counter"].as_i64().unwrap())
        .collect();
    kept.sort();
    assert_eq!(kept, vec![1, current, current + 1], "{c}");

    // Everything is in the audit log.
    let (_, audit) = admin(&api, Method::GET, "/api/v1/audit?limit=200", None).await;
    let text = audit.to_string();
    for action in [
        "credential.escrow",
        "credential.rotated",
        "credential.view",
        "admin.step_up_failed",
        "credential.rotate_requested",
        "credential.rollback_detected",
        "credential.unknown_to_vault",
        "credential.rotation_failed",
        "credential.pruned",
    ] {
        assert!(text.contains(action), "audit has {action}");
    }
    assert!(!text.contains(&p1), "no password in the audit log");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sign in a new local account with an authenticator app; returns its session and TOTP secret.
async fn local_user(api: &Router, name: &str, role: &str) -> (String, Vec<u8>) {
    let pw = "correct horse battery staple";
    let (s, v) = admin(
        api,
        Method::POST,
        "/api/v1/users",
        Some(json!({"username": name, "role": role, "password": pw})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, l) = call(
        api,
        "",
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username": name, "password": pw})),
    )
    .await;
    let secret = otp::base32_decode(l["enroll"]["secret"].as_str().unwrap()).unwrap();
    let (s, v) = call(
        api,
        "",
        Method::POST,
        "/api/v1/auth/login/verify",
        Some(json!({"challenge": l["challenge"], "kind": "totp", "code": code(&secret, -1)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    (v["token"].as_str().unwrap().to_string(), secret)
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn four_eyes_approval(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_vault_approval(true),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Servers"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-vault-4e-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    let st = agent::enroll(
        &store,
        &sys,
        agent::EnrollArgs {
            server,
            token: t["token"].as_str().unwrap().into(),
            ca_sha256: None,
            detected: None,
            allow_http: true,
            reenroll: false,
        },
    )
    .await
    .unwrap();
    let dev = st.device_id;
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "LAPS"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "desktop.credential_rotation@1", "value": {}}]})),
    )
    .await;
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    let r = agent::round(&store, &sys, &plugins::all()).await.unwrap();
    assert_eq!(r.rotated.len(), 1, "{:?}", r.problems);
    let p1 = String::from_utf8(sys.inputs.lock().unwrap()[0].1.clone()).unwrap();
    let p1 = p1.trim_end().strip_prefix("root:").unwrap().to_string();

    let (a, a_secret) = local_user(&api, "alice", "helpdesk").await;
    let (b, b_secret) = local_user(&api, "bob", "admin").await;
    let view_uri = format!("/api/v1/devices/{dev}/credentials/builtin/view");

    // No approval yet.
    let (s, v) = call(&api, &a, Method::POST, &view_uri,
        Some(json!({"reason": "CHG-7", "second_factor": {"kind": "totp", "code": code(&a_secret, 0)}}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], "approval_required");

    // Alice asks; she can't approve her own request; Bob must use his second factor.
    let (s, req) = call(
        &api,
        &a,
        Method::POST,
        &format!("/api/v1/devices/{dev}/credentials/builtin/requests"),
        Some(json!({"reason": "CHG-7 disk repair"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{req}");
    let rid = req["id"].as_str().unwrap().to_string();
    let (s, v) = call(
        &api,
        &a,
        Method::POST,
        &format!("/api/v1/credential-requests/{rid}/approve"),
        Some(json!({"second_factor": {"kind": "totp", "code": code(&a_secret, 1)}})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], "four_eyes");
    let (s, v) = call(
        &api,
        &b,
        Method::POST,
        &format!("/api/v1/credential-requests/{rid}/approve"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (_, open) = call(&api, &b, Method::GET, "/api/v1/credential-requests", None).await;
    assert_eq!(open.as_array().unwrap().len(), 1, "{open}");
    let (s, v) = call(
        &api,
        &b,
        Method::POST,
        &format!("/api/v1/credential-requests/{rid}/approve"),
        Some(json!({"second_factor": {"kind": "totp", "code": code(&b_secret, 0)}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "approved");

    // Bob's approval doesn't let Bob view; Alice views once.
    let (s, _) = call(&api, &b, Method::POST, &view_uri,
        Some(json!({"reason": "x-y-z", "request_id": rid, "second_factor": {"kind": "totp", "code": code(&b_secret, 1)}}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(&api, &a, Method::POST, &view_uri,
        Some(json!({"reason": "CHG-7", "request_id": rid, "second_factor": {"kind": "totp", "code": code(&a_secret, 0)}}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["password"], p1.as_str());
    let (s, v) = call(&api, &a, Method::POST, &view_uri,
        Some(json!({"reason": "CHG-7", "request_id": rid, "second_factor": {"kind": "totp", "code": code(&a_secret, 1)}}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "one approval, one view: {v}");

    // A denied request opens nothing.
    let (_, req) = call(
        &api,
        &a,
        Method::POST,
        &format!("/api/v1/devices/{dev}/credentials/builtin/requests"),
        Some(json!({"reason": "again please"})),
    )
    .await;
    let rid = req["id"].as_str().unwrap().to_string();
    let (s, v) = call(
        &api,
        &b,
        Method::POST,
        &format!("/api/v1/credential-requests/{rid}/deny"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "denied");

    let (_, audit) = admin(&api, Method::GET, "/api/v1/audit?limit=200", None).await;
    let text = audit.to_string();
    for action in [
        "credential.view_requested",
        "credential.view_approved",
        "credential.view_denied",
        "credential.view",
    ] {
        assert!(text.contains(action), "audit has {action}");
    }
    assert!(
        text.contains("\"approved_by\":\"user:bob\""),
        "the view names its approver"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

struct Lab {
    api: Router,
    store: Store,
    sys: FakeSys,
    dev: uuid::Uuid,
    dir: std::path::PathBuf,
}

/// Server, signing, one enrolled Linux device and a policy with `value` for the root account.
async fn lab(pool: PgPool, value: Value) -> Lab {
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Lab"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-vault-lab-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.put("/etc/shadow", "root:HASH-A:20000:0:99999:7:::\n");
    let st = agent::enroll(
        &store,
        &sys,
        agent::EnrollArgs {
            server,
            token: t["token"].as_str().unwrap().into(),
            ca_sha256: None,
            detected: None,
            allow_http: true,
            reenroll: false,
        },
    )
    .await
    .unwrap();
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "LAPS"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "desktop.credential_rotation@1", "value": value}]})),
    )
    .await;
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    Lab {
        api,
        store,
        sys,
        dev: st.device_id,
        dir,
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn checkout_holds_then_rotates(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = lab(pool, json!({"rotate_every_days": 1})).await;
    let plugins = plugins::all();
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert_eq!(r.rotated.len(), 1, "{:?}", r.problems);
    let (a, a_secret) = local_user(&l.api, "alice", "helpdesk").await;
    let (b, b_secret) = local_user(&l.api, "bob", "admin").await;
    let uri = |what: &str| format!("/api/v1/devices/{}/credentials/builtin/{what}", l.dev);

    // Out of range, then a one-hour checkout.
    let (s, _) = call(&l.api, &a, Method::POST, &uri("view"),
        Some(json!({"reason": "CHG-9", "checkout_minutes": 5, "second_factor": {"kind": "totp", "code": code(&a_secret, 0)}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(&l.api, &a, Method::POST, &uri("view"),
        Some(json!({"reason": "CHG-9 maintenance window", "checkout_minutes": 60, "second_factor": {"kind": "totp", "code": code(&a_secret, 0)}}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["checked_out_until"].is_string(), "{v}");
    let (_, c) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{}/credentials", l.dev),
        None,
    )
    .await;
    assert_eq!(c["accounts"][0]["checked_out_by"], "user:alice", "{c}");

    // Someone else can't check it out meanwhile.
    let (s, v) = call(&l.api, &b, Method::POST, &uri("view"),
        Some(json!({"reason": "other job", "checkout_minutes": 30, "second_factor": {"kind": "totp", "code": code(&b_secret, 0)}}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // The schedule is due (set two days ago, every day) and the password changed locally, but it
    // is checked out: the agent waits.
    let mut st = l.store.load().unwrap().unwrap();
    st.vault.get_mut("builtin").unwrap().set_at =
        Some(chrono::Utc::now() - chrono::Duration::days(2));
    l.store.save(&st).unwrap();
    l.sys.put("/etc/shadow", "root:HASH-B:20000:0:99999:7:::\n");
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert!(
        r.rotated.is_empty(),
        "held while checked out: {:?}",
        r.rotated
    );

    // Check-in: rotated at the next round, the checkout ends.
    let (s, v) = call(&l.api, &a, Method::POST, &uri("checkin"), Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&l.api, &a, Method::POST, &uri("checkin"), Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "nothing checked out any more");
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert_eq!(r.rotated.len(), 1, "{:?}", r.problems);
    assert_eq!(r.rotated[0].2, RotateReason::CheckoutEnded);
    let (_, c) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{}/credentials", l.dev),
        None,
    )
    .await;
    assert!(c["accounts"][0]["checked_out_by"].is_null(), "{c}");
    assert!(c["accounts"][0]["rotate_after"].is_null(), "{c}");

    let (_, audit) = admin(&l.api, Method::GET, "/api/v1/audit?limit=200", None).await;
    let text = audit.to_string();
    assert!(text.contains("credential.checkout") && text.contains("credential.checkin"));
    let _ = std::fs::remove_dir_all(&l.dir);
}

/// `existing: refuse` (docs/design/company-admin-and-default-sign-in.md): an account MyDM didn't
/// make keeps its password and nothing is escrowed; one a network install made is taken.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn somebody_elses_account_keeps_its_password(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let value = json!({"account": "acme-admin", "create_if_missing": true, "existing": "refuse"});
    let l = lab(pool, value).await; // every account exists on this device
    let plugins = plugins::all();
    let versions = format!("/api/v1/devices/{}/credentials", l.dev);
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert!(r.rotated.is_empty(), "{:?}", r.rotated);
    let setting = r
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.credential_rotation@1")
        .unwrap();
    assert_eq!(setting.state, mdm_core::policy::SettingState::Failed);
    assert!(
        l.sys.inputs.lock().unwrap().is_empty(),
        "no password was set"
    );
    let (_, c) = admin(&l.api, Method::GET, &versions, None).await;
    assert_eq!(c["accounts"], json!([]), "nothing is in the vault: {c}");

    l.sys.put("/etc/mydm/installed-accounts", "acme-admin\n");
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert_eq!(
        r.rotated,
        vec![("acme-admin".to_string(), 1, RotateReason::Initial)],
        "{:?}",
        r.problems
    );
    // From now on it is MyDM's, also without the installer's note.
    l.sys.put("/etc/mydm/installed-accounts", "");
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    let setting = r
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.credential_rotation@1")
        .unwrap();
    assert_ne!(setting.state, mdm_core::policy::SettingState::Failed);
    let _ = std::fs::remove_dir_all(&l.dir);
}
