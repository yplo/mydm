// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Offline codes and break-glass codes end to end (docs/contracts/v1.md §27): the agent against the
//! real server code (FakeSys OS). A break-glass code is escrowed before it is armed, viewed only
//! with `secret.view_breakglass` and a fresh second factor, works once, is replaced at the next
//! round (`used`) with the event audited and the offline secret rotated; the sign-in socket offers
//! offline unenroll outside a kiosk; an offline unenroll retires the device.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::kiosk_unlock::{self as ku, Granted, Mono};
use mdm_agent::{agent, plugins, signin, state::Store, sys::FakeSys};
use mdm_api::otp;
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::user_signin::LocalResult;
use mdm_core::vault::RotateReason;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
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

struct Lab {
    api: Router,
    store: Store,
    sys: FakeSys,
    dev: uuid::Uuid,
    dir: std::path::PathBuf,
}

/// Server, signing, one enrolled Linux device and a policy with `mdm.offline_codes@1` = `value`.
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
    let dir = std::env::temp_dir().join(format!("mdm-offline-codes-{}", uuid::Uuid::new_v4()));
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
        Some(json!({"name": "Offline codes"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "mdm.offline_codes@1", "value": value}]})),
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
async fn breakglass_codes_and_offline_unenroll(pool: PgPool) {
    let l = lab(
        pool,
        json!({"actions": ["unenroll"], "breakglass": ["unenroll"]}),
    )
    .await;
    let plugins = plugins::all();
    let account = "breakglass:unenroll";

    // 1. The first round escrows a code, then arms it.
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert!(
        r.rotated
            .iter()
            .any(|(a, _, why)| a == account && *why == RotateReason::Initial),
        "{:?} {:?}",
        r.rotated,
        r.problems
    );
    let (armed, spent) = ku::armed(&l.dir, "unenroll");
    assert!(armed.is_some() && !spent);
    let st = l.store.load().unwrap().unwrap();
    let secret_before = st.offline_secret.clone();

    // 2. Viewing: Helpdesk may not, an Admin may with a second factor.
    let (helpdesk, h_secret) = local_user(&l.api, "alice", "helpdesk").await;
    let (adm, a_secret) = local_user(&l.api, "bob", "admin").await;
    let uri = format!("/api/v1/devices/{}/credentials/{}/view", l.dev, account);
    let (s, _) = call(&l.api, &helpdesk, Method::POST, &uri,
        Some(json!({"reason": "kiosk stuck", "second_factor": {"kind": "totp", "code": code(&h_secret, 0)}}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(&l.api, &adm, Method::POST, &uri,
        Some(json!({"reason": "INC-42 device offline", "second_factor": {"kind": "totp", "code": code(&a_secret, 0)}}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let bg = v["password"].as_str().unwrap().to_string();
    assert_eq!(
        mdm_core::unlock::breakglass_normalise(&bg).as_deref(),
        Some(bg.as_str())
    );

    // 3. The sign-in socket offers offline unenroll here (not a kiosk), with its break-glass code.
    let ask = |op: &str, action: &str| json!({"v": 1, "op": op, "action": action}).to_string();
    let c = signin::answer(&l.store, &l.sys, &ask("unlock_challenge", "unenroll")).await;
    assert_eq!(c.result, LocalResult::Challenge, "{c:?}");
    assert_eq!(c.offline_actions, vec!["unenroll".to_string()]);
    assert_eq!(c.breakglass_actions, vec!["unenroll".to_string()]);
    let k = signin::answer(&l.store, &l.sys, &ask("unlock_challenge", "exit_kiosk")).await;
    assert_eq!(k.result, LocalResult::NotEnabled, "no kiosk, no kiosk exit");

    // 4. The code works once, with the clock years off.
    let st = l.store.load().unwrap().unwrap();
    let shown = mdm_core::unlock::breakglass_display(&bg).to_lowercase();
    let wrong_clock = chrono::Utc::now() + chrono::Duration::days(3650);
    let (resp, granted) = ku::breakglass(
        &l.dir,
        &st,
        30,
        "unenroll",
        &shown,
        1,
        &Mono::now(),
        wrong_clock,
    );
    assert_eq!(resp.result, LocalResult::Unlocked);
    assert_eq!(granted, Some(Granted::Unenroll));
    let (again, _) = ku::breakglass(
        &l.dir,
        &st,
        30,
        "unenroll",
        &bg,
        1,
        &Mono::now(),
        wrong_clock,
    );
    assert_eq!(again.result, LocalResult::WrongCode);

    // 5. The next round replaces it (reason used), reports the use and rotates the offline secret.
    let r = agent::round(&l.store, &l.sys, &plugins).await.unwrap();
    assert!(
        r.rotated
            .iter()
            .any(|(a, _, why)| a == account && *why == RotateReason::Used),
        "{:?} {:?}",
        r.rotated,
        r.problems
    );
    assert!(!ku::armed(&l.dir, "unenroll").1);
    assert!(ku::pending_events(&l.dir).is_empty(), "events sent");
    let st = l.store.load().unwrap().unwrap();
    assert_ne!(st.offline_secret, secret_before, "a new offline secret");
    let (_, audit) = admin(&l.api, Method::GET, "/api/v1/audit?limit=200", None).await;
    let text = audit.to_string();
    assert!(
        text.contains("device.event.offline_unlock.breakglass_used"),
        "{text}"
    );
    assert!(text.contains("device.offline_secret_rotate"));
    assert!(!text.contains(&bg), "no code in the audit log");
    let (_, list) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{}/credentials", l.dev),
        None,
    )
    .await;
    assert!(
        list["versions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["account"] == account && v["reason"] == "used"),
        "{list}"
    );

    // 6. An offline unenroll is reported and retires the device.
    agent::unenroll_offline(&l.store, &l.sys, false)
        .await
        .unwrap();
    assert!(l.store.load().unwrap().is_none(), "enrollment forgotten");
    let (_, d) = admin(
        &l.api,
        Method::GET,
        &format!("/api/v1/devices/{}", l.dev),
        None,
    )
    .await;
    assert_eq!(d["status"], "retired", "{d}");
    let _ = std::fs::remove_dir_all(&l.dir);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn offline_codes_are_rate_limited(pool: PgPool) {
    let l = lab(pool, json!({"actions": ["unenroll"]})).await;
    let uri = format!("/api/v1/devices/{}/unlock-codes", l.dev);
    for i in 0..10 {
        let (s, v) = admin(
            &l.api,
            Method::POST,
            &uri,
            Some(json!({"action": "unenroll", "challenge": format!("{:08}", i)})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &uri,
        Some(json!({"action": "unenroll", "challenge": "12345678"})),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let _ = std::fs::remove_dir_all(&l.dir);
}
