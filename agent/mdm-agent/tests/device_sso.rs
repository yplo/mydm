// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Silent single sign-on on a managed device end to end (docs/contracts/v1.md §41): the agent
//! against the real server code (FakeSys OS). The person's OS session starts an SSO session, the
//! tray gets a certificate for a key the agent never sees, a code used at the OS sign-in is checked
//! by the server, the session ends with the OS session, when another user takes the screen and
//! when the person signs out of work apps (also while the server can't be reached), and turning the
//! setting off ends it and takes the browser policy away.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::admin_access::Caller;
use mdm_agent::local::Local;
use mdm_agent::signin_factors::{self as sfs, Confirmed};
use mdm_agent::sys::{FakeSys, OsSession};
use mdm_agent::{agent, device_sso, net, plugins, signin, state::Store};
use mdm_core::admin_access::Account;
use mdm_core::device_sso::{csr_p256, SessionState, TrayStatus};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::local::Response;
use mdm_core::otp;
use mdm_core::signin_factor::Kind;
use mdm_core::user_signin::LocalResult;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const CERT_URL: &str = "https://sso-device.localhost:8444";
const PASSWORD: &str = "correct horse battery";
const POLICY_FILE: &str = "/etc/opt/chrome/policies/managed/mydm-device-sso.json";

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> Value {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    let r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string())),
        None => r.body(Body::empty()),
    }
    .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(s.is_success(), "{uri}: {s} {}", String::from_utf8_lossy(&b));
    serde_json::from_slice(&b).unwrap_or(Value::Null)
}

/// Lab signing: offline root, policy and command keys, manifest v1.
async fn signing(api: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let v = admin(
        api,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let v = admin(
            api,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let draft = admin(api, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    admin(
        api,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    for k in kids {
        admin(
            api,
            Method::POST,
            &format!("/api/v1/keys/{k}/activate"),
            None,
        )
        .await;
    }
}

/// The certificate authority device-user certificates come from.
async fn device_ca(api: &Router) {
    let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    admin(
        api,
        Method::POST,
        "/api/v1/pki/roots",
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&root)})),
    )
    .await;
    let ca = admin(
        api,
        Method::POST,
        "/api/v1/pki/intermediates",
        Some(json!({"role": "device_identity"})),
    )
    .await;
    let csr = mdm_pki::pem_to_der(
        &ca["csr_pem"]
            .as_str()
            .unwrap()
            .replace("CERTIFICATE REQUEST", "CERTIFICATE"),
    )
    .unwrap();
    let signed = mdm_pki::sign_intermediate(&root, &root_key, &csr, 5).unwrap();
    admin(
        api,
        Method::POST,
        &format!(
            "/api/v1/pki/intermediates/{}/certificate",
            ca["id"].as_str().unwrap()
        ),
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&signed)})),
    )
    .await;
}

/// Publish the next version of the policy and assign it.
async fn publish(api: &Router, pid: &str, gid: &str, version: i64, sso: bool) {
    let mut settings = vec![
        json!({"type": "desktop.user_signin@1", "value": {"who": "assigned_only", "offer": "always"}}),
        json!({"type": "desktop.signin_factor@1", "value": {"mode": "optional", "factors": ["totp"]}}),
    ];
    if sso {
        settings.push(json!({"type": "desktop.device_sso@1", "value": {"browsers": ["chrome"]}}));
    }
    admin(
        api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({ "settings": settings })),
    )
    .await;
    admin(
        api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": version}]})),
    )
    .await;
}

/// A certificate request the way the Windows tray makes it, for a key kept elsewhere.
fn csr(seed: u8) -> String {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let point = key.verifying_key().to_encoded_point(false);
    let der = csr_p256(point.as_bytes()[1..].try_into().unwrap(), |d| {
        let s: p256::ecdsa::Signature = key.sign_prehash(d)?;
        Ok::<[u8; 64], p256::ecdsa::Error>(s.to_bytes().into())
    })
    .unwrap();
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(der)
}

struct Tray<'a> {
    local: &'a Local,
    caller: Caller,
}

impl Tray<'_> {
    async fn ask(&self, line: Value) -> Response {
        let req = serde_json::from_value(line).unwrap();
        self.local
            .answer_sso(&req, &self.caller.account.id, Some(self.caller.clone()))
            .await
    }
    async fn op(&self, op: &str) -> TrayStatus {
        let r = self.ask(json!({"v": 1, "op": op})).await;
        r.sso.unwrap_or_else(|| panic!("{op}: {:?}", r.error))
    }
}

/// The live device sessions as the console lists them.
async fn live(api: &Router) -> Vec<Value> {
    admin(api, Method::GET, "/api/v1/sso/sessions", None).await["device_sessions"]
        .as_array()
        .unwrap()
        .clone()
}

fn desktop(sys: &FakeSys, key: Option<&str>, active: bool) {
    let mut s = sys.os_sessions.lock().unwrap();
    s.remove("uid:1000");
    if let Some(k) = key {
        s.insert(
            "uid:1000".into(),
            OsSession {
                key: k.into(),
                active,
                signed_in_secs_ago: 5,
            },
        );
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn work_apps_follow_the_os_session(pool: PgPool) {
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_console_url("http://localhost:8080")
            .unwrap()
            .with_sso_device_url(CERT_URL)
            .unwrap(),
    );
    // A server that can be cut off.
    let down = Arc::new(AtomicBool::new(false));
    let cut = down.clone();
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_signin_url("http://localhost:8080"),
    )
    .layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let cut = cut.clone();
            async move {
                if cut.load(Ordering::SeqCst) {
                    return axum::response::IntoResponse::into_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                    );
                }
                next.run(req).await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    admin(
        &api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"sso.mode": "mydm", "sso.device_signin": true}})),
    )
    .await;
    let g = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "PCs"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let t = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-device-sso-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = Arc::new(FakeSys::new(Platform::Linux));
    sys.put(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/sh\nana:x:1000:1000:Ana:/home/ana:/bin/bash\n",
    );
    // What the sign-in settings need, so the device reports itself compliant.
    let pam = "auth requisite pam_nologin.so
@include common-auth
@include common-account
               @include common-session
";
    sys.put("/usr/lib/x86_64-linux-gnu/security/pam_mydm.so", "");
    sys.put("/etc/pam.d/common-auth", pam);
    sys.put("/etc/pam.d/gdm-password", pam);
    sys.put("/etc/pam.d/login", pam);
    let st = agent::enroll(
        &store,
        sys.as_ref(),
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
    // After enrolling: over plain HTTP this device has no certificate of its own to show, and one
    // that was issued a certificate must use it.
    device_ca(&api).await;
    let u = admin(
        &api,
        Method::POST,
        "/api/v1/end-users",
        Some(json!({"username": "ana", "display_name": "Ana Tan"})),
    )
    .await;
    let ana = u["id"].as_str().unwrap().to_string();
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/end-users/{ana}/password"),
        Some(json!({"password": PASSWORD, "must_change": false})),
    )
    .await;
    let p = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Work apps"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    publish(&api, &pid, &gid, 1, true).await;

    let local = Local::new(
        dir.clone(),
        Arc::new(tokio::sync::Notify::new()),
        sys.clone(),
    );
    let tray = Tray {
        local: &local,
        caller: Caller {
            account: Account {
                id: "uid:1000".into(),
                name: "ana".into(),
            },
            groups: vec![],
            prompt: None,
        },
    };

    // 1. Before the policy arrives it is off, and the tray keeps no certificate.
    let s = tray.op("sso_status").await;
    assert_eq!(s.state, SessionState::Off);
    assert_eq!(s.certificates, Some(vec![]));
    let plugins = plugins::all();
    agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    let policy = sys.file(POLICY_FILE).expect("browser policy");
    assert!(
        policy.contains("AutoSelectCertificateForUrls") && policy.contains(CERT_URL),
        "{policy}"
    );

    // 2. Nobody at the screen: refused. Somebody whose account is nobody's: not linked.
    let r = tray.ask(json!({"v": 1, "op": "sso_status"})).await;
    assert_eq!(r.error.expect("refused").code, "refused");
    desktop(&sys, Some("boot:1"), true);
    assert_eq!(tray.op("sso_status").await.state, SessionState::NotLinked);

    // 3. The account was made by Ana's own sign-in: now it is theirs.
    let st = store.load().unwrap().unwrap_or(st);
    let client = net::client_for(&st, None).unwrap();
    let r: Value = client
        .post(
            "/device/v1/user-signin",
            &json!({"username": "ana", "password": PASSWORD}),
        )
        .await
        .unwrap()
        .ok()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(r["result"], "ok", "{r}");
    device_sso::tick(&dir, sys.as_ref(), true).await;
    let s = tray.op("sso_status").await;
    assert_eq!(s.state, SessionState::Active, "{s:?}");
    assert_eq!(s.display_name.as_deref(), Some("Ana Tan"));
    assert_eq!(
        s.apps_url.as_deref(),
        Some("http://localhost:8080/sso/account")
    );
    assert_eq!(s.certificates, Some(vec![]));

    // 4. A certificate for a key that stays with the person.
    let r = tray
        .ask(json!({"v": 1, "op": "sso_certificate", "csr": csr(3), "key_protection": "tpm"}))
        .await;
    let c = r.sso_certificate.unwrap_or_else(|| panic!("{:?}", r.error));
    assert_eq!(c.chain.len(), 2, "certificate and issuer");
    let days = (c.not_after - chrono::Utc::now()).num_days();
    assert!((6..=7).contains(&days), "{days}");
    let s = tray.op("sso_status").await;
    assert_eq!(s.certificates, Some(vec![c.sha256.clone()]));
    let l = live(&api).await;
    assert_eq!(l.len(), 1, "{l:?}");
    assert_eq!(l[0]["key_protection"], "tpm");
    assert!(!l[0]["amr"].to_string().contains("otp"), "{l:?}");

    // 5. A code at the OS sign-in: the device checks it, and the server checks the same one.
    let started = sfs::register_start(&client, "ana", Kind::Totp, "Phone", None)
        .await
        .unwrap()
        .unwrap();
    let secret = otp::base32_decode(&started.secret).unwrap();
    let code = |offset: i64| {
        let step = chrono::Utc::now().timestamp() / 30 + offset;
        otp::hotp(&secret, step as u64, 6)
    };
    let done = sfs::register_confirm(&client, &dir, &st, started.id, "ana", &code(0))
        .await
        .unwrap();
    assert!(matches!(done, Confirmed::Done(_)));
    let line = json!({"v": 1, "op": "factor_check", "username": "ana", "surface": "console",
        "code": code(1)});
    let ok = signin::answer(&store, sys.as_ref(), &line.to_string()).await;
    assert_eq!(ok.result, LocalResult::Ok, "{ok:?}");
    let mut amr = String::new();
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        device_sso::tick(&dir, sys.as_ref(), false).await;
        amr = live(&api).await[0]["amr"].to_string();
        if amr.contains("otp") {
            break;
        }
    }
    assert!(amr.contains("otp") && amr.contains("mfa"), "{amr}");
    assert!(
        !amr.contains("device_mfa"),
        "the server saw it itself: {amr}"
    );

    // 6. Another user takes the screen, then this one returns: ends, then starts by itself.
    desktop(&sys, Some("boot:1"), false);
    device_sso::tick(&dir, sys.as_ref(), false).await;
    assert!(live(&api).await.is_empty());
    let r = tray.ask(json!({"v": 1, "op": "sso_status"})).await;
    assert_eq!(r.error.expect("refused").code, "refused");
    desktop(&sys, Some("boot:1"), true);
    device_sso::tick(&dir, sys.as_ref(), false).await;
    let l = live(&api).await;
    assert_eq!(l.len(), 1);
    assert!(
        l[0]["amr"].to_string().contains("otp"),
        "same OS session: {l:?}"
    );
    assert_eq!(
        tray.op("sso_status").await.certificates,
        Some(vec![c.sha256.clone()]),
        "the certificate stays"
    );

    // 7. Signing out of work apps counts at once, even while the server can't be reached, and
    //    stays until the person signs in again.
    down.store(true, Ordering::SeqCst);
    let s = tray.op("sso_signout").await;
    assert_eq!(s.state, SessionState::SignedOut);
    assert_eq!(s.certificates, Some(vec![]), "the tray removes its key");
    assert_eq!(live(&api).await.len(), 1, "the server doesn't know yet");
    down.store(false, Ordering::SeqCst);
    device_sso::tick(&dir, sys.as_ref(), true).await;
    assert!(live(&api).await.is_empty());
    assert_eq!(tray.op("sso_status").await.state, SessionState::SignedOut);
    let r = tray
        .ask(json!({"v": 1, "op": "sso_certificate", "csr": csr(4)}))
        .await;
    assert!(r.error.is_some(), "no certificate while signed out");
    let s = tray.op("sso_signin").await;
    assert_eq!(s.state, SessionState::Active);
    assert_eq!(s.certificates, Some(vec![]), "the old one stays revoked");

    // 8. An admin ends it: it stays ended in this OS session, whatever the person does.
    let id = live(&api).await[0]["id"].as_str().unwrap().to_string();
    admin(
        &api,
        Method::DELETE,
        &format!("/api/v1/sso/sessions/{id}"),
        None,
    )
    .await;
    assert_eq!(tray.op("sso_signin").await.state, SessionState::Ended);

    // 9. The person signs out of the OS and in again: a new session; signing out ends it, also
    //    when the server is told only later.
    desktop(&sys, None, false);
    device_sso::tick(&dir, sys.as_ref(), false).await;
    desktop(&sys, Some("boot:2"), true);
    let s = tray.op("sso_status").await;
    assert_eq!(s.state, SessionState::Active);
    down.store(true, Ordering::SeqCst);
    desktop(&sys, None, false);
    device_sso::tick(&dir, sys.as_ref(), false).await;
    assert_eq!(live(&api).await.len(), 1);
    down.store(false, Ordering::SeqCst);
    device_sso::tick(&dir, sys.as_ref(), false).await;
    assert!(live(&api).await.is_empty());

    // 10. The setting is dropped: the session ends and the browser policy goes.
    desktop(&sys, Some("boot:3"), true);
    assert_eq!(tray.op("sso_status").await.state, SessionState::Active);
    publish(&api, &pid, &gid, 2, false).await;
    agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    device_sso::tick(&dir, sys.as_ref(), false).await;
    assert!(live(&api).await.is_empty());
    assert_eq!(tray.op("sso_status").await.state, SessionState::Off);
    assert_eq!(sys.file(POLICY_FILE), None);

    // Nothing secret in the agent's file.
    let held = std::fs::read_to_string(dir.join("device-sso.json")).unwrap();
    assert!(!held.contains(&started.secret) && !held.contains("PRIVATE"));
    let _ = std::fs::remove_dir_all(&dir);
}
