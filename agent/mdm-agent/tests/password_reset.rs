// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remote password reset end to end (docs/contracts/v1.md §40): the agent against the real server
//! code (FakeSys Linux and Windows). A helpdesk admin resets a person's password with a fresh
//! second factor, the device opens the sealed copy with its own key, sets it on standard input
//! and makes a change due; the person's own password, a run-out one and a refusal by the device
//! reach the console. Administrator accounts wait for a second admin. Directory accounts and the
//! vault's account are refused. The password is in no file, table or audit entry.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::sys::{FakeSys, LocalUser};
use mdm_agent::{agent, password_reset, plugins, state::Store};
use mdm_api::otp;
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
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

struct Lab {
    pool: PgPool,
    api: Router,
    server: String,
}

async fn lab(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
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
    Lab { pool, api, server }
}

/// Enroll `sys` and run a first round, so the inventory is there.
async fn device(l: &Lab, sys: &FakeSys) -> (Store, String) {
    let (_, t) = admin(
        &l.api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": sys.platform.as_str()})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-pwreset-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let st = agent::enroll(
        &store,
        sys,
        agent::EnrollArgs {
            server: l.server.clone(),
            token: t["token"].as_str().unwrap().into(),
            ca_sha256: None,
            detected: None,
            allow_http: true,
            reenroll: false,
        },
    )
    .await
    .unwrap();
    round(&store, sys).await;
    (
        store,
        format!("/api/v1/devices/{}/password-resets", st.device_id),
    )
}

async fn round(store: &Store, sys: &FakeSys) -> agent::Round {
    let r = agent::round(store, sys, &plugins::all()).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    r
}

async fn state(l: &Lab, url: &str) -> Value {
    let (s, v) = admin(&l.api, Method::GET, url, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

fn totp(secret: &[u8], step: i64) -> Value {
    json!({"kind": "totp", "code": code(secret, step)})
}

/// The password is nowhere on the server or in the agent's folder.
async fn nowhere(l: &Lab, store: &Store, password: &str) {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
          WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&l.pool)
    .await
    .unwrap();
    assert!(tables.iter().any(|t| t == "audit_log"), "{tables:?}");
    for t in tables {
        let n: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM \"{t}\" x WHERE strpos(to_jsonb(x)::text, $1) > 0"
        ))
        .bind(password)
        .fetch_one(&l.pool)
        .await
        .unwrap();
        assert_eq!(n, 0, "the password is in {t}");
    }
    for f in std::fs::read_dir(&store.dir).unwrap().flatten() {
        if f.path().is_file() {
            let b = std::fs::read(f.path()).unwrap();
            assert!(
                !String::from_utf8_lossy(&b).contains(password),
                "the password is in {}",
                f.path().display()
            );
        }
    }
}

const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh
ana:x:1000:1000:Ana Tan:/home/ana:/bin/bash
boss:x:1001:1001::/home/boss:/bin/bash
svc:x:1002:1002::/srv:/usr/sbin/nologin
keyonly:x:1003:1003::/home/keyonly:/bin/bash
";

fn shadow(ana_hash: &str, ana_changed: &str) -> String {
    format!(
        "root:!:20000:0:99999:7:::
ana:{ana_hash}:{ana_changed}:0:99999:7:::
boss:$6$b:20000:0:99999:7:::
svc:!:20000:0:99999:7:::
keyonly:!:20000:0:99999:7:::
"
    )
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn linux_reset_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let sys = FakeSys::new(Platform::Linux);
    sys.put("/etc/passwd", PASSWD);
    sys.put("/etc/shadow", &shadow("$6$old", "20000"));
    sys.answer("id -Gn", 0, "users\n");
    sys.answer("id -Gn -- boss", 0, "boss sudo\n");
    let (store, url) = device(&l, &sys).await;

    // What the device reported, and what can be reset.
    let v = state(&l, &url).await;
    assert_eq!(v["supported"], true, "{v}");
    let acc = |n: &str| {
        v["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["name"] == n)
            .unwrap_or_else(|| panic!("{n} missing: {v}"))
            .clone()
    };
    assert_eq!(acc("ana")["refusal"], Value::Null);
    assert_eq!(acc("ana")["full_name"], "Ana Tan");
    assert_eq!(acc("ana")["needs_approval"], false);
    assert_eq!(acc("boss")["needs_approval"], true);
    assert_eq!(acc("svc")["refusal"], "disabled");
    assert_eq!(acc("keyonly")["refusal"], "no_password");
    assert!(!v.to_string().contains("\"root\""));

    let (help, help_secret) = local_user(&l.api, "helen", "helpdesk").await;
    let (second, second_secret) = local_user(&l.api, "sam", "admin").await;
    let (auditor, _) = local_user(&l.api, "audrey", "auditor").await;
    let body = |account: &str, f: Option<Value>| {
        let mut b = json!({"account": account, "reason": "INC-7 forgot it"});
        if let Some(f) = f {
            b["second_factor"] = f;
        }
        Some(b)
    };

    // Refused: no permission, no second factor, a token, a wrong code, no reason, accounts that
    // aren't for this, and the generic command endpoint.
    let post = |who: String, b: Option<Value>| {
        let (api, url) = (l.api.clone(), url.clone());
        async move { call(&api, &who, Method::POST, &url, b).await }
    };
    let (s, _) = post(auditor.clone(), body("ana", None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = post(help.clone(), body("ana", None)).await;
    assert_eq!(
        (s, &v["error"]["code"]),
        (StatusCode::FORBIDDEN, &json!("step_up_required"))
    );
    let (s, _) = post(
        ADMIN.into(),
        body("ana", Some(json!({"kind": "totp", "code": "123456"}))),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = post(
        help.clone(),
        body("ana", Some(json!({"kind": "totp", "code": "000000"}))),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = post(help.clone(), Some(json!({"account": "ana"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    for (a, why) in [
        ("svc", "disabled"),
        ("keyonly", "password is off"),
        ("root", "no such local account"),
        ("ana@corp.example", "identity provider"),
        ("CORP\\ana", "identity provider"),
    ] {
        let (s, v) = post(help.clone(), body(a, None)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{a}: {v}");
        assert!(
            v["error"]["message"].as_str().unwrap().contains(why),
            "{a}: {v}"
        );
    }
    let (s, _) = admin(
        &l.api,
        Method::POST,
        &url.replace("password-resets", "commands"),
        Some(json!({"type": "reset_password", "params": {"account": "ana"}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(state(&l, &url).await["resets"]
        .as_array()
        .unwrap()
        .is_empty());

    // 1. Ana forgot it. The device gets a sealed copy and sets it on standard input.
    let (s, v) = post(help.clone(), body("ana", Some(totp(&help_secret, 0)))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let pw = v["password"].as_str().unwrap().to_string();
    assert_eq!(pw.len(), 16);
    assert_eq!(v["reset"]["status"], "sent");
    assert_eq!(state(&l, &url).await["resets"][0]["status"], "sent");
    let kid_before = seal_kid(&l, &url).await;
    sys.commands.lock().unwrap().clear();
    let r = round(&store, &sys).await;
    assert_eq!(
        r.commands_run,
        vec![(
            mdm_core::policy::CommandType::ResetPassword,
            mdm_core::policy::CommandStatus::Done
        )]
    );
    let inputs = sys.inputs.lock().unwrap().clone();
    assert!(inputs.contains(&("chpasswd".into(), format!("ana:{pw}\n").into_bytes())));
    let cmds = sys.commands.lock().unwrap().clone();
    assert!(cmds.contains(&"chage -d 0 ana".to_string()), "{cmds:?}");
    assert!(
        cmds.contains(&"faillock --user ana --reset".to_string()),
        "{cmds:?}"
    );
    assert!(cmds.iter().all(|c| !c.contains(&pw)));
    nowhere(&l, &store, &pw).await;
    assert_eq!(state(&l, &url).await["resets"][0]["status"], "set");
    // Used once: the next reset goes to a new key, already reported.
    assert_ne!(seal_kid(&l, &url).await, kid_before);

    // Ana signs in and chooses her own.
    sys.put("/etc/shadow", &shadow("$6$temp", "0"));
    assert!(
        !password_reset::tick(&store.dir, &sys),
        "still hers to change"
    );
    sys.put("/etc/shadow", &shadow("$6$hers", "20800"));
    assert!(password_reset::tick(&store.dir, &sys));
    round(&store, &sys).await;
    assert_eq!(state(&l, &url).await["resets"][0]["status"], "changed");

    // 2. An administrator account waits for a second admin; asking needs no factor.
    let (s, v) = post(help.clone(), body("boss", None)).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["reset"]["status"], "awaiting_approval");
    assert!(v["password"].is_null());
    let rid = v["reset"]["id"].as_str().unwrap().to_string();
    let (s, _) = post(
        help.clone(),
        Some(json!({"request_id": rid, "second_factor": totp(&help_secret, 1)})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "not approved yet");
    let approve = format!("{url}/{rid}/approve");
    let (s, v) = call(
        &l.api,
        &help,
        Method::POST,
        &approve,
        Some(json!({"second_factor": totp(&help_secret, 1)})),
    )
    .await;
    assert_eq!(
        (s, &v["error"]["code"]),
        (StatusCode::FORBIDDEN, &json!("four_eyes"))
    );
    let (s, _) = call(&l.api, &second, Method::POST, &approve, Some(json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(
        &l.api,
        &second,
        Method::POST,
        &approve,
        Some(json!({"second_factor": totp(&second_secret, 0)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let send = json!({"request_id": rid});
    let (s, _) = post(second.clone(), Some(send.clone())).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "only the one who asked gets the password"
    );
    let mut send = send;
    send["second_factor"] = totp(&help_secret, 1);
    let (s, v) = post(help.clone(), Some(send.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let pw = v["password"].as_str().unwrap().to_string();
    let (s, _) = post(help.clone(), Some(send)).await;
    assert_eq!(s, StatusCode::CONFLICT, "an approval is used once");
    round(&store, &sys).await;
    assert!(sys
        .inputs
        .lock()
        .unwrap()
        .contains(&("chpasswd".into(), format!("boss:{pw}\n").into_bytes())));
    nowhere(&l, &store, &pw).await;

    // Every step is in the audit log, with the reason and never the password.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE action LIKE 'device.password_reset.%' ORDER BY id",
    )
    .fetch_all(&l.pool)
    .await
    .unwrap();
    let short: Vec<&str> = actions
        .iter()
        .map(|a| a.rsplit('.').next().unwrap())
        .collect();
    assert_eq!(
        short,
        [
            "sent",
            "set",
            "changed",
            "requested",
            "approved",
            "sent",
            "set"
        ]
    );
    std::fs::remove_dir_all(&store.dir).ok();
}

async fn seal_kid(l: &Lab, url: &str) -> String {
    let (_, v) = admin(
        &l.api,
        Method::GET,
        &url.replace("password-resets", "inventory"),
        None,
    )
    .await;
    let s = v.to_string();
    let i = s
        .find("dev-")
        .unwrap_or_else(|| panic!("no seal key in {s}"));
    s[i..i + 20].to_string()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn windows_reset_and_device_refusal(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let sys = FakeSys::new(Platform::Windows);
    let user = |name: &str, rid, admin| LocalUser {
        name: name.into(),
        rid,
        admin,
        ..Default::default()
    };
    *sys.users.lock().unwrap() = vec![
        user("Administrator", 500, true),
        user("Guest", 501, false),
        LocalUser {
            never_expires: true,
            ..user("Ana Tan", 1001, false)
        },
        LocalUser {
            microsoft: true,
            ..user("outlook", 1002, false)
        },
    ];
    let (store, url) = device(&l, &sys).await;
    let v = state(&l, &url).await;
    assert_eq!(v["accounts"].as_array().unwrap().len(), 3, "{v}");
    let (help, secret) = local_user(&l.api, "helen", "helpdesk").await;
    let reset = |account: &str, step| {
        let b =
            json!({"account": account, "reason": "INC-8", "second_factor": totp(&secret, step)});
        let (api, url, help) = (l.api.clone(), url.clone(), help.clone());
        async move { call(&api, &help, Method::POST, &url, Some(b)).await }
    };
    let (s, v) = reset("outlook", 0).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    // Names compare without case, as Windows does.
    let (s, v) = reset("ana tan", 0).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let pw = v["password"].as_str().unwrap().to_string();
    round(&store, &sys).await;
    assert_eq!(
        sys.file("/fake/logon/Ana Tan").as_deref(),
        Some(pw.as_str())
    );
    let ana = || sys.users.lock().unwrap()[2].clone();
    assert!(ana().must_change && !ana().never_expires);
    assert!(sys
        .commands
        .lock()
        .unwrap()
        .iter()
        .all(|c| !c.contains(&pw)));
    nowhere(&l, &store, &pw).await;
    // She changes it: "password never expires" comes back.
    sys.users.lock().unwrap()[2].must_change = false;
    assert!(password_reset::tick(&store.dir, &sys));
    assert!(ana().never_expires);

    // The account became an administrator after its last report: the device refuses on its own.
    let (s, v) = reset("Ana Tan", 1).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let never = v["password"].as_str().unwrap().to_string();
    sys.users.lock().unwrap()[2].admin = true;
    round(&store, &sys).await;
    let v = state(&l, &url).await;
    assert_eq!(v["resets"][0]["status"], "failed", "{v}");
    assert!(
        v["resets"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("administrator"),
        "{v}"
    );
    assert_ne!(
        sys.file("/fake/logon/Ana Tan").as_deref(),
        Some(never.as_str())
    );
    std::fs::remove_dir_all(&store.dir).ok();
}

/// One step resets the password and the sign-in factors of the account's holder; the Android
/// passcode has no account and no password, and only on fully managed phones.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn factors_in_the_same_step_and_android(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let sys = FakeSys::new(Platform::Linux);
    sys.put("/etc/passwd", PASSWD);
    sys.put("/etc/shadow", &shadow("$6$old", "20000"));
    sys.answer("id -Gn", 0, "users\n");
    let (store, url) = device(&l, &sys).await;
    let id: uuid::Uuid = url.split('/').nth(4).unwrap().parse().unwrap();
    let holder = uuid::Uuid::new_v4();
    for q in [
        "INSERT INTO signin_factor_holders (id, tenant_id, device_id, account) VALUES ($1, $2, $3, 'ana')",
        "INSERT INTO signin_factor_bindings (holder_id, tenant_id, device_id, account) VALUES ($1, $2, $3, 'ana')",
        "INSERT INTO signin_factors (id, holder_id, tenant_id, registered_device_id, kind, status) VALUES (gen_random_uuid(), $1, $2, $3, 'totp', 'active')",
    ] {
        sqlx::query(q)
            .bind(holder)
            .bind(DEFAULT_TENANT_ID)
            .bind(id)
            .execute(&l.pool)
            .await
            .unwrap();
    }
    let (help, secret) = local_user(&l.api, "helen", "helpdesk").await;
    let (s, v) = call(
        &l.api,
        &help,
        Method::POST,
        &url,
        Some(
            json!({"account": "ana", "reason": "lost phone", "reset_factors": true,
                    "second_factor": totp(&secret, 0)}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["factors_removed"], 1, "{v}");
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM signin_factors WHERE status <> 'removed'")
            .fetch_one(&l.pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
    let types: Vec<String> =
        sqlx::query_scalar("SELECT type FROM device_commands ORDER BY issued_at")
            .fetch_all(&l.pool)
            .await
            .unwrap();
    assert!(types.contains(&"reset_password".into()), "{types:?}");
    assert!(types.contains(&"reset_signin_factors".into()), "{types:?}");

    // The same device record as a phone.
    let phone = |mode: &'static str| {
        sqlx::query("UPDATE devices SET platform = 'android', management_mode = $2 WHERE id = $1")
            .bind(id)
            .bind(mode)
            .execute(&l.pool)
    };
    phone("byod_work_profile").await.unwrap();
    assert_eq!(state(&l, &url).await["supported"], false);
    let ask = |b: Value| {
        let (api, url, help) = (l.api.clone(), url.clone(), help.clone());
        async move { call(&api, &help, Method::POST, &url, Some(b)).await }
    };
    let (s, v) = ask(json!({"reason": "forgot it"})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    phone("fully_managed").await.unwrap();
    assert_eq!(state(&l, &url).await["supported"], true);
    let (s, _) = ask(json!({"reason": "forgot it", "account": "ana"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = ask(json!({"reason": "forgot it", "second_factor": totp(&secret, 1)})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(v["password"].is_null(), "{v}");
    assert!(v["reset"]["account"].is_null());
    std::fs::remove_dir_all(&store.dir).ok();
}
