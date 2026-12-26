// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! BitLocker recovery keys end to end (docs/contracts/v1.md §15): the Windows agent against the
//! real server code, with WMI answered by FakeSys. The existing key escrowed as it is, a key added
//! where there was none (escrow first), the key found by its ID, viewed with a second factor and
//! replaced after the view (old key removed), a key removed outside the MDM, an extra key added
//! outside the MDM, a VM snapshot rollback, and the permission and shape checks.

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
use mdm_core::vault::{self, RotateReason};
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const PS: &str = "powershell.exe -NoProfile -NonInteractive -Command ";

const OS_VOL: &str = "6a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b";
const DATA_VOL: &str = "7a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b";
const K0: &str = "{1A2B3C4D-0000-4E5F-9A8B-000000000000}";
const K1: &str = "{1A2B3C4D-0000-4E5F-9A8B-000000000001}";
const K2: &str = "{2A2B3C4D-0000-4E5F-9A8B-000000000002}";
const K3: &str = "{3A2B3C4D-0000-4E5F-9A8B-000000000003}";
const K4: &str = "{4A2B3C4D-0000-4E5F-9A8B-000000000004}";
const K8: &str = "{8A2B3C4D-0000-4E5F-9A8B-000000000008}";
const K9: &str = "{9A2B3C4D-0000-4E5F-9A8B-000000000009}";
const P0: &str = "111111-222222-333333-444444-555555-666666-000000-000011";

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
        kids.push(v["kid"].as_str().unwrap().to_string());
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

/// What WMI lists: the OS volume C: and a data volume without a drive letter, with these
/// recovery password protectors.
fn volumes(sys: &FakeSys, os: &[&str], data: &[&str]) {
    let list = json!([
        {"id": format!(r"\\?\Volume{{{OS_VOL}}}\"), "mount": "C:", "type": 0, "conversion": 1, "recovery": os},
        {"id": format!(r"\\?\Volume{{{DATA_VOL}}}\"), "mount": "", "type": 1, "conversion": 1, "recovery": data},
    ]);
    sys.answer(&format!("{PS}$op = 'list'"), 0, &list.to_string());
}

/// The next protector ID Windows hands out.
fn next_id(sys: &FakeSys, id: &str) {
    sys.answer(&format!("{PS}$op = 'add'"), 0, &format!("{id}\r\n"));
}

fn added(sys: &FakeSys) -> Vec<(String, String)> {
    sys.inputs
        .lock()
        .unwrap()
        .iter()
        .filter(|(c, _)| c.contains("$op = 'add'"))
        .map(|(c, i)| {
            (
                c.clone(),
                String::from_utf8(i.clone()).unwrap().trim_end().to_string(),
            )
        })
        .collect()
}

fn removed(sys: &FakeSys) -> Vec<String> {
    sys.ran()
        .into_iter()
        .filter(|c| c.contains("$op = 'remove'"))
        .map(|c| {
            let i = c.find("VolumeKeyProtectorID = '").unwrap() + 24;
            c[i..i + 38].to_string()
        })
        .collect()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn bitlocker_recovery_keys_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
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
        Some(json!({"name": "Laptops"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "windows", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-bitlocker-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Windows);
    volumes(&sys, &[K0], &[]);
    sys.answer(&format!("{PS}$op = 'read'"), 0, &format!("{P0}\r\n"));
    next_id(&sys, K1);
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
    let os_acc = format!("bitlocker:{OS_VOL}");
    let data_acc = format!("bitlocker:{DATA_VOL}");

    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "BitLocker"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "windows.bitlocker@1", "id": "keys",
            "value": {"after_view_grace_hours": 0}}]}),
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

    // 1. First round: C:'s existing key is escrowed as it is; the data volume had none, so a new
    //    one is made, escrowed, and only then added.
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let mut rotated = r.rotated.clone();
    rotated.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        rotated,
        vec![
            (os_acc.clone(), 1, RotateReason::Initial),
            (data_acc.clone(), 1, RotateReason::Initial)
        ]
    );
    let a = added(&sys);
    assert_eq!(a.len(), 1, "only the data volume gets a new key");
    assert!(a[0].0.contains(DATA_VOL));
    let p_data = a[0].1.clone();
    assert!(vault::valid_recovery_password(&p_data), "{p_data}");
    let ran = sys.ran().join("\n");
    assert!(
        !ran.contains(&p_data) && !ran.contains(P0),
        "keys never on a command line"
    );
    assert!(removed(&sys).is_empty());
    let snapshot = std::fs::read(store.state_path()).unwrap(); // "VM snapshot"

    let (_, c) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/credentials"),
        None,
    )
    .await;
    let acc = |c: &Value, a: &str| {
        c["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["account"] == a)
            .cloned()
            .unwrap()
    };
    assert_eq!(acc(&c, &os_acc)["label"], "C:", "{c}");
    assert_eq!(acc(&c, &os_acc)["state"], "ok", "{c}");
    assert_eq!(
        acc(&c, &data_acc)["label"],
        format!("Volume {{{DATA_VOL}}}")
    );
    let ver = |c: &Value, a: &str, n: i64| {
        c["versions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["account"] == a && x["counter"] == n)
            .cloned()
            .unwrap()
    };
    assert_eq!(ver(&c, &os_acc, 1)["key_id"], K0, "{c}");
    assert_eq!(ver(&c, &data_acc, 1)["key_id"], K1, "{c}");
    assert!(!c.to_string().contains(P0) && !c.to_string().contains(&p_data));

    // A quiet round changes nothing.
    volumes(&sys, &[K0], &[K1]);
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.rotated.is_empty() && r.problems.is_empty(), "{:?}", r);

    // 2. The helpdesk finds the key by the ID on the recovery screen (first 8 characters).
    let (s, v) = admin(
        &api,
        Method::GET,
        "/api/v1/recovery-keys?key_id=1a2b3c4d",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let keys = v["keys"].as_array().unwrap();
    assert_eq!(
        keys.len(),
        2,
        "K0 and K1 share their first 8 characters: {v}"
    );
    let (_, v) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/recovery-keys?key_id={}", &K0[1..]),
        None,
    )
    .await;
    assert_eq!(v["keys"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["keys"][0]["device_id"], dev.to_string());
    assert_eq!(v["keys"][0]["label"], "C:");
    assert_eq!(v["keys"][0]["current"], true);
    let (s, _) = admin(&api, Method::GET, "/api/v1/recovery-keys?key_id=1a2b", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // 3. View with a reason and a fresh second factor (helpdesk account with TOTP).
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
    let (_, v) = call(
        &api,
        "",
        Method::POST,
        "/api/v1/auth/login/verify",
        Some(json!({"challenge": l["challenge"], "kind": "totp", "code": code(&secret, -1)})),
    )
    .await;
    let hd = v["token"].as_str().unwrap().to_string();
    let view_uri = format!("/api/v1/devices/{dev}/credentials/{os_acc}/view");
    let (s, v) = call(
        &api,
        &hd,
        Method::POST,
        &view_uri,
        Some(json!({"reason": "INC-42 recovery screen", "second_factor": {"kind": "totp", "code": code(&secret, 0)}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["password"], P0);

    // A read-only token sees the list but can't view.
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "ro", "role": "read_only"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let ro = v["token"].as_str().unwrap().to_string();
    let (s, _) = call(
        &api,
        &ro,
        Method::GET,
        &format!("/api/v1/devices/{dev}/credentials"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(
        &api,
        &ro,
        Method::POST,
        &view_uri,
        Some(json!({"reason": "curious", "second_factor": {"kind": "totp", "code": "000000"}})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // 4. Grace 0 hours: the viewed key is replaced at the next round, and the old one removed
    //    only after the new one is stored and added.
    next_id(&sys, K2);
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    assert_eq!(r.rotated, vec![(os_acc.clone(), 2, RotateReason::Viewed)]);
    let p2 = added(&sys)[1].1.clone();
    assert!(vault::valid_recovery_password(&p2) && p2 != P0);
    assert_eq!(removed(&sys), vec![K0]);
    volumes(&sys, &[K2], &[K1]);
    let (_, c) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/credentials"),
        None,
    )
    .await;
    assert_eq!(acc(&c, &os_acc)["current_counter"], 2);
    assert_eq!(ver(&c, &os_acc, 2)["key_id"], K2);
    assert_eq!(ver(&c, &os_acc, 2)["reason"], "viewed");

    // 5. Someone removes the escrowed key on the PC and adds their own: noticed, replaced, and
    //    their key removed.
    volumes(&sys, &[K9], &[K1]);
    next_id(&sys, K3);
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(
        r.rotated,
        vec![(os_acc.clone(), 3, RotateReason::LocalChange)]
    );
    assert_eq!(removed(&sys), vec![K0, K9]);

    // 6. An extra key added beside the escrowed one is removed without a rotation.
    volumes(&sys, &[K3, K8], &[K1]);
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.rotated.is_empty(), "{:?}", r.rotated);
    assert_eq!(removed(&sys), vec![K0, K9, K8]);

    // 7. The VM goes back to the snapshot taken after round 1 (disk and agent state): the server
    //    spots the rollback, the key the restored disk has stays viewable, and a new one is made.
    std::fs::write(store.state_path(), &snapshot).unwrap();
    volumes(&sys, &[K0], &[K1]);
    next_id(&sys, K4);
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(
        r.rotated,
        vec![(os_acc.clone(), 4, RotateReason::Rollback)],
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
    assert_eq!(acc(&c, &os_acc)["rollback_counter"], 1, "{c}");
    assert_eq!(ver(&c, &os_acc, 4)["key_id"], K4);

    // 8. The audit log has the escrows, the view and the rotations, never a key.
    let (_, a) = admin(&api, Method::GET, "/api/v1/audit?limit=200", None).await;
    let text = a.to_string();
    for action in [
        "credential.escrow",
        "credential.view",
        "credential.rotated",
        "credential.rollback_detected",
    ] {
        assert!(text.contains(action), "{action} missing");
    }
    assert!(!text.contains(P0) && !text.contains(&p_data) && !text.contains(&p2));
    std::fs::remove_dir_all(&dir).ok();
}
