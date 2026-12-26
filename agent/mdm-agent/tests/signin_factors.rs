// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Second factors at the OS sign-in end to end (docs/contracts/v1.md §35): the agent against the
//! real server code (FakeSys OS). A device user registers an authenticator app from the device,
//! the agent fetches the factor and checks codes over the sign-in socket with no server call
//! (each code once), a recovery code is spent and reported, wrong codes lock the account, and an
//! admin reset with a fresh second factor reaches the device as a signed command that drops the
//! factor at once.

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
use mdm_agent::{agent, net, plugins, signin, state::Store, sys::FakeSys};
use mdm_api::otp;
use mdm_core::admin_access::Account;
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::signin_factor::{Kind, Need};
use mdm_core::user_signin::LocalResult;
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

/// Lab signing: offline root, policy and command keys, manifest v1.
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
    for role in ["policy", "command"] {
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

/// Sign in a new local console account with an authenticator app; returns its session and secret.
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

fn ask(op: &str, user: &str, code: Option<&str>) -> String {
    let mut v = json!({"v": 1, "op": op, "username": user, "surface": "console"});
    if let Some(c) = code {
        v["code"] = json!(c);
    }
    v.to_string()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn signin_factors_on_the_device(pool: PgPool) {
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
    let dir = std::env::temp_dir().join(format!("mdm-signin-factors-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    // Local accounts (one missing from here would be a directory account, not covered).
    sys.put(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/sh\nana:x:1000:1000:Ana:/home/ana:/bin/bash\n",
    );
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
    let (s, u) = admin(
        &api,
        Method::POST,
        "/api/v1/end-users",
        Some(json!({"username": "ana", "display_name": "Ana Tan"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let ana = u["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::PATCH,
        &format!("/api/v1/devices/{}", st.device_id),
        Some(json!({"primary_user_id": ana})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Sign-in factors"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "desktop.signin_factor@1",
            "value": {"mode": "required", "factors": ["totp", "hotp"]}}]})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    let plugins = plugins::all();

    // 1. With the policy held and no factor yet, the account is asked to register (in its grace
    //    time); an older surface that never asks gets nothing new.
    agent::round(&store, &sys, &plugins).await.unwrap();
    let r = signin::answer(&store, &sys, &ask("factor_status", "ana", None)).await;
    assert_eq!(r.result, LocalResult::Status, "{r:?}");
    assert!(
        matches!(r.factor, Some(Need::Register | Need::RegisterSoon)),
        "{r:?}"
    );

    // 2. Registering from the device: the server holds the secret pending until a right code.
    let st = store.load().unwrap().unwrap();
    let client = net::client_for(&st, None).unwrap();
    let started = sfs::register_start(&client, "ana", Kind::Totp, "Phone", None)
        .await
        .unwrap()
        .unwrap();
    assert!(started.otpauth_uri.starts_with("otpauth://totp/"));
    let secret = otp::base32_decode(&started.secret).unwrap();
    let wrong = sfs::register_confirm(&client, &dir, &st, started.id, "ana", "000000")
        .await
        .unwrap();
    assert!(matches!(wrong, Confirmed::WrongCode));
    let done = sfs::register_confirm(&client, &dir, &st, started.id, "ana", &code(&secret, 0))
        .await
        .unwrap();
    let Confirmed::Done(done) = done else {
        panic!("not confirmed")
    };
    assert_eq!(
        done.recovery_codes.len(),
        10,
        "first factor: recovery codes"
    );

    // 3. Held on the device, sealed: the secret is nowhere in its files.
    let raw = std::fs::read_to_string(dir.join("signin-factors.json")).unwrap();
    assert!(!raw.contains(&started.secret), "secret sealed at rest");
    assert!(
        !raw.contains(&done.recovery_codes[0]),
        "codes kept as hashes"
    );
    let r = signin::answer(&store, &sys, &ask("factor_status", "ana", None)).await;
    assert_eq!(r.factor, Some(Need::Factor), "{r:?}");
    assert!(r.factor_kinds.contains(&Kind::Totp));
    let other = signin::answer(&store, &sys, &ask("factor_status", "root", None)).await;
    assert_ne!(other.factor, Some(Need::Factor), "{other:?}");

    // 4. Codes are checked by the agent itself: a code works once, a recovery code once.
    let now = code(&secret, 1);
    let ok = signin::answer(&store, &sys, &ask("factor_check", "ana", Some(&now))).await;
    assert_eq!(ok.result, LocalResult::Ok, "{ok:?}");
    let again = signin::answer(&store, &sys, &ask("factor_check", "ana", Some(&now))).await;
    assert_eq!(again.result, LocalResult::WrongCode, "a code works once");
    let rc = done.recovery_codes[3].to_uppercase();
    let ok = signin::answer(&store, &sys, &ask("factor_check", "ana", Some(&rc))).await;
    assert_eq!(ok.result, LocalResult::Ok, "recovery code {ok:?}");
    let again = signin::answer(&store, &sys, &ask("factor_check", "ana", Some(&rc))).await;
    assert_eq!(
        again.result,
        LocalResult::WrongCode,
        "a recovery code works once"
    );

    // 5. The next round reports the spent code; the console counts 9 left, without secrets.
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        !r.problems.iter().any(|p| p.contains("sign-in factors")),
        "{:?}",
        r.problems
    );
    let uri = format!("/api/v1/end-users/{ana}/signin-factors");
    let (s, v) = admin(&api, Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["recovery_codes_left"], 9, "{v}");
    assert_eq!(v["factors"][0]["status"], "active", "{v}");
    assert!(!v.to_string().contains(&started.secret));
    let rc2 = done.recovery_codes[3].clone();
    let again = signin::answer(&store, &sys, &ask("factor_check", "ana", Some(&rc2))).await;
    assert_eq!(
        again.result,
        LocalResult::WrongCode,
        "still spent after the list"
    );

    // 6. Five wrong codes in a row lock the account, a right code then too.
    for _ in 0..5 {
        let w = signin::answer(&store, &sys, &ask("factor_check", "ana", Some("123456"))).await;
        assert!(
            matches!(w.result, LocalResult::WrongCode | LocalResult::Locked),
            "{w:?}"
        );
    }
    let l = signin::answer(
        &store,
        &sys,
        &ask("factor_check", "ana", Some(&code(&secret, 0))),
    )
    .await;
    assert_eq!(l.result, LocalResult::Locked, "{l:?}");
    assert!(l.retry_after_secs.is_some_and(|s| s > 0 && s <= 60));

    // 7. An admin reset (fresh second factor, reason) reaches the device as a signed command at
    //    its next round: the factor is gone and the account must register again.
    let (helpdesk, h_secret) = local_user(&api, "hd", "helpdesk").await;
    let (s, v) = call(
        &api,
        &helpdesk,
        Method::POST,
        &format!("{uri}/reset"),
        Some(json!({"reason": "INC-9 lost phone",
                    "second_factor": {"kind": "totp", "code": code(&h_secret, 0)}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["commands"].as_array().unwrap().len(), 1, "{v}");
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        !r.problems.iter().any(|p| p.contains("sign-in factors")),
        "{:?}",
        r.problems
    );
    assert!(sfs::load(&dir).holders.iter().all(|h| h.factors.is_empty()));
    let r = signin::answer(&store, &sys, &ask("factor_status", "ana", None)).await;
    assert!(
        matches!(r.factor, Some(Need::Register | Need::RegisterSoon)),
        "{r:?}"
    );
    let (_, audit) = admin(&api, Method::GET, "/api/v1/audit?limit=200", None).await;
    let text = audit.to_string();
    assert!(text.contains("end_user.factors.reset"));
    assert!(text.contains("signin_factor.recovery_used"));
    assert!(
        !text.contains(&started.secret),
        "no secret in the audit log"
    );

    // 8. The tray (agent_local@1): the person adds a factor again for their own account, named by
    //    the connection; adding and removing need their password (unix_chkpwd on Linux).
    let lsys = std::sync::Arc::new(FakeSys::new(Platform::Linux));
    lsys.put(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/sh\nana:x:1000:1000:Ana:/home/ana:/bin/bash\n",
    );
    lsys.put("/usr/sbin/unix_chkpwd", "");
    let local = Local::new(
        dir.clone(),
        std::sync::Arc::new(tokio::sync::Notify::new()),
        lsys.clone(),
    );
    let caller = Caller {
        account: Account {
            id: "uid:1000".into(),
            name: "ana".into(),
        },
        groups: vec![],
        prompt: None,
    };
    let list = local.answer_as(r#"{"v":1,"op":"factor_list"}"#, "uid:1000", &mut || {
        Some(caller.clone())
    });
    let mine = list.factors.expect("factor list");
    assert_eq!(mine.account, "ana");
    assert!(mine.factors.is_empty());
    assert!(matches!(mine.need, Need::Register | Need::RegisterSoon));
    assert!(mine.allowed.contains(&Kind::Totp));
    let req = |line: Value| -> mdm_core::local::Request { serde_json::from_value(line).unwrap() };
    // A wrong password changes nothing; the password goes on standard input only.
    lsys.answer("/usr/sbin/unix_chkpwd", 7, "");
    let r = local
        .answer_factor(
            &req(json!({"v": 1, "op": "factor_start", "password": "nope", "label": "Phone"})),
            Some(caller.clone()),
        )
        .await;
    assert_eq!(
        r.error.as_ref().map(|e| e.code.as_str()),
        Some("refused"),
        "{r:?}"
    );
    lsys.answer("/usr/sbin/unix_chkpwd", 0, "");
    // A hardware token nobody assigned to Ana: refused in plain words (contract §35.8).
    let r = local
        .answer_factor(
            &req(
                json!({"v": 1, "op": "factor_start", "password": "right one", "serial": "NOPE-1"}),
            ),
            Some(caller.clone()),
        )
        .await;
    assert_eq!(
        r.error.as_ref().map(|e| e.code.as_str()),
        Some("unknown_token"),
        "{r:?}"
    );
    let r = local
        .answer_factor(
            &req(json!({"v": 1, "op": "factor_start", "password": "right one", "label": "Phone"})),
            Some(caller.clone()),
        )
        .await;
    let started = r.factor_started.expect("started");
    let inputs = lsys.inputs.lock().unwrap().clone();
    assert!(inputs
        .iter()
        .any(|(l, i)| l == "/usr/sbin/unix_chkpwd ana nonull" && i == b"right one\0"));
    let secret = otp::base32_decode(&started.secret).unwrap();
    let r = local
        .answer_factor(
            &req(
                json!({"v": 1, "op": "factor_confirm", "factor_id": started.id,
                        "code": code(&secret, 0)}),
            ),
            Some(caller.clone()),
        )
        .await;
    let confirmed = r.factor_confirmed.expect("confirmed");
    assert_eq!(
        confirmed.recovery_codes.len(),
        10,
        "new codes after the reset"
    );
    let list = local.answer_as(r#"{"v":1,"op":"factor_list"}"#, "uid:1000", &mut || {
        Some(caller.clone())
    });
    let mine = list.factors.unwrap();
    assert_eq!(mine.factors.len(), 1);
    assert_eq!(mine.factors[0].label, "Phone");
    assert_eq!(mine.recovery_codes_left, 10);
    assert_eq!(mine.need, Need::Factor);
    let r = local
        .answer_factor(
            &req(
                json!({"v": 1, "op": "factor_remove", "factor_id": started.id,
                        "password": "right one"}),
            ),
            Some(caller.clone()),
        )
        .await;
    let mine = r.factors.expect("list after removing");
    assert!(mine.factors.is_empty(), "{mine:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Security keys (contract §35.9) with software keys: added from the tray (password first, one
/// key plugged in), then checked over the sign-in socket by the agent itself, offline; another
/// key, no key, no touch and a cloned key (counter back) are refused, the last as a wrong factor.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn security_keys_on_the_device(pool: PgPool) {
    use mdm_core::fido::soft::{Config, SoftKey};
    use mdm_core::signin_factor::KeyProblem;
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
        Some(json!({"name": "Keys"})),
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
    let dir = std::env::temp_dir().join(format!("mdm-signin-keys-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let passwd = "root:x:0:0:root:/root:/bin/sh\nana:x:1000:1000:Ana:/home/ana:/bin/bash\n";
    let sys = FakeSys::new(Platform::Linux);
    sys.put("/etc/passwd", passwd);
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
        Some(json!({"name": "Keys"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "desktop.signin_factor@1",
            "value": {"mode": "required", "factors": ["security_key"], "require_pin": false}}]})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    let plugins = plugins::all();
    agent::round(&store, &sys, &plugins).await.unwrap();

    // 1. The tray adds the one key plugged in, after the password; active at once.
    let mine = SoftKey::new(Config::default());
    let other = SoftKey::new(Config::default());
    let plugged = std::sync::Arc::new(std::sync::Mutex::new(vec![mine.clone()]));
    let p2 = plugged.clone();
    mdm_agent::fido_hid::set_test_devices(Some(Box::new(move || {
        p2.lock().unwrap().iter().map(|k| k.device()).collect()
    })));
    let plug = |keys: Vec<SoftKey>| *plugged.lock().unwrap() = keys;
    let lsys = std::sync::Arc::new(FakeSys::new(Platform::Linux));
    lsys.put("/etc/passwd", passwd);
    lsys.put("/usr/sbin/unix_chkpwd", "");
    lsys.answer("/usr/sbin/unix_chkpwd", 0, "");
    let local = Local::new(
        dir.clone(),
        std::sync::Arc::new(tokio::sync::Notify::new()),
        lsys.clone(),
    );
    let caller = Caller {
        account: Account {
            id: "uid:1000".into(),
            name: "ana".into(),
        },
        groups: vec![],
        prompt: None,
    };
    let req = |line: Value| -> mdm_core::local::Request { serde_json::from_value(line).unwrap() };
    let add = json!({"v": 1, "op": "factor_start", "factor_kind": "security_key",
                     "password": "right one", "label": "Blue key"});
    plug(vec![mine.clone(), other.clone()]);
    let r = local
        .answer_factor(&req(add.clone()), Some(caller.clone()))
        .await;
    assert_eq!(
        r.error.as_ref().map(|e| e.code.as_str()),
        Some("several_keys"),
        "{r:?}"
    );
    plug(vec![mine.clone()]);
    let r = local
        .answer_factor(&req(add.clone()), Some(caller.clone()))
        .await;
    let confirmed = r.factor_confirmed.expect("added at once");
    assert_eq!(confirmed.recovery_codes.len(), 10, "first factor");
    assert_eq!(mine.credentials(), 1);
    // The same key twice is refused by the key itself.
    let r = local
        .answer_factor(&req(add.clone()), Some(caller.clone()))
        .await;
    assert_eq!(
        r.error.as_ref().map(|e| e.code.as_str()),
        Some("excluded"),
        "{r:?}"
    );
    let held = std::fs::read_to_string(dir.join("signin-factors.json")).unwrap();
    assert!(held.contains("security_key") && held.contains("public_key"));

    // 2. The sign-in surface: status names the kind; the agent asks the key, offline.
    let r = signin::answer(&store, &sys, &ask("factor_status", "ana", None)).await;
    assert_eq!(r.factor, Some(Need::Factor), "{r:?}");
    assert!(r.factor_kinds.contains(&Kind::SecurityKey));
    assert!(!r.key_pin, "require_pin is off");
    let touches = mine.touches();
    let ok = signin::answer(&store, &sys, &ask("factor_key", "ana", None)).await;
    assert_eq!(ok.result, LocalResult::Ok, "{ok:?}");
    assert_eq!(mine.touches(), touches + 1);

    // 3. Another key, no key, no touch: told why, never counted as a wrong factor.
    for (keys, problem) in [
        (vec![other.clone()], KeyProblem::NotRegistered),
        (vec![], KeyProblem::NoKey),
    ] {
        plug(keys);
        let r = signin::answer(&store, &sys, &ask("factor_key", "ana", None)).await;
        assert_eq!(r.result, LocalResult::KeyProblem, "{r:?}");
        assert_eq!(r.key_problem, Some(problem), "{r:?}");
    }
    plug(vec![mine.clone()]);
    mine.set_touch(false);
    let r = signin::answer(&store, &sys, &ask("factor_key", "ana", None)).await;
    assert_eq!(r.key_problem, Some(KeyProblem::Timeout), "{r:?}");
    mine.set_touch(true);
    // A key for root, who has none: not registered.
    let r = signin::answer(&store, &sys, &ask("factor_key", "root", None)).await;
    assert_ne!(r.result, LocalResult::Ok, "{r:?}");

    // 4. A cloned key (its counter behind) is a wrong factor.
    mine.set_counter(0);
    let r = signin::answer(&store, &sys, &ask("factor_key", "ana", None)).await;
    assert_eq!(r.result, LocalResult::WrongCode, "{r:?}");

    // 5. The next round reports the counter; the list from the server keeps it, so the clone
    //    stays refused after the list replaced what the device held.
    let rr = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        !rr.problems.iter().any(|p| p.contains("sign-in factors")),
        "{:?}",
        rr.problems
    );
    let held = sfs::load(&dir);
    let f = held
        .holders
        .iter()
        .flat_map(|h| h.factors.iter())
        .find(|f| f.kind == Kind::SecurityKey)
        .expect("held");
    assert!(f.counter >= 2, "{f:?}");
    // Silent probes move a key's counter too, so the clone starts behind again.
    mine.set_counter(0);
    let r = signin::answer(&store, &sys, &ask("factor_key", "ana", None)).await;
    assert_eq!(r.result, LocalResult::WrongCode, "{r:?}");
    mine.set_counter(1000);
    let r = signin::answer(&store, &sys, &ask("factor_key", "ana", None)).await;
    assert_eq!(r.result, LocalResult::Ok, "{r:?}");
    let _ = st;
    mdm_agent::fido_hid::set_test_devices(None);
    let _ = std::fs::remove_dir_all(&dir);
}
