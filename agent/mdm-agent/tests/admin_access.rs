// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Temporary admin rights end to end: the agent against the real server code (FakeSys Linux,
//! so the grant is a sudoers rule). A user's request reaches the console's queue, an admin
//! approves it, the signed grant_admin command adds the rule, a revoke takes it away; a denial
//! reaches the user with its note; an auto-approved account is granted on the device at once; an
//! admin grants rights by account name from the console; removing the setting ends every grant.
//! Every step is in the audit log.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::admin_access::{self as aa, Caller};
use mdm_agent::{agent, plugins, state::Store, sys::FakeSys};
use mdm_core::admin_access::{self as aa_setting, Account, Approval, GrantState, RemovedReason};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::policy::SettingState;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const RULE_ANN: &str = "/etc/sudoers.d/mydm-temp-1000";
const RULE_DEV: &str = "/etc/sudoers.d/mydm-temp-1001";
const RULE_CARL: &str = "/etc/sudoers.d/mydm-temp-1002";

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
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

async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[9; 32]);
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

fn caller(uid: u32, name: &str) -> Caller {
    Caller {
        account: Account {
            id: format!("uid:{uid}"),
            name: name.into(),
        },
        groups: vec![name.into(), "users".into()],
        prompt: None,
    }
}

/// A user's request made at `at` (to test expiry without waiting).
fn aa_request_at(
    dir: &std::path::Path,
    sys: &FakeSys,
    who: &Caller,
    s: &aa_setting::Setting,
    at: chrono::DateTime<Utc>,
) -> uuid::Uuid {
    aa::request(
        dir,
        sys,
        Some(who),
        Some(s),
        true,
        Some(30),
        Some("expiry test"),
        at,
    )
    .unwrap()
    .current
    .unwrap()
    .request_id
}

async fn requests(api: &Router, dev: uuid::Uuid) -> Vec<Value> {
    let (s, v) = admin(
        api,
        Method::GET,
        &format!("/api/v1/admin-access?device_id={dev}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v.as_array().unwrap().clone()
}

fn find<'a>(list: &'a [Value], id: &str) -> &'a Value {
    list.iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("request {id} not listed: {list:?}"))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn temporary_admin_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    scenario(pool, true).await;
}

/// Lab only: leaves a device with open, granted and finished requests in the database named by
/// `MDM_SEED_DATABASE_URL` (a scratch database), for console screenshots.
/// `MDM_SEED_DATABASE_URL=postgres://… cargo test -p mdm-agent --test admin_access -- --ignored`
#[tokio::test]
#[ignore]
async fn lab_seed_for_screenshots() {
    let url = std::env::var("MDM_SEED_DATABASE_URL").expect("MDM_SEED_DATABASE_URL");
    let pool = PgPool::connect(&url).await.unwrap();
    mdm_db::MIGRATOR.run(&pool).await.unwrap();
    scenario(pool, false).await;
}

async fn scenario(pool: PgPool, full: bool) {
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
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-admin-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.put(
        "/etc/sudoers",
        "Defaults env_reset\n@includedir /etc/sudoers.d\n",
    );
    sys.answer("id -Gn -- ann", 0, "ann users\n");
    sys.answer("id -Gn -- dev", 0, "dev users\n");
    sys.answer("id -Gn -- carl", 0, "carl users\n");
    sys.answer(
        "getent passwd -- carl",
        0,
        "carl:x:1002:1002:Carl:/home/carl:/bin/bash\n",
    );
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

    // The generic command endpoint refuses admin grants: they go through /admin-access.
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/commands"),
        Some(json!({"type": "grant_admin", "params": {"request_id": uuid::Uuid::nil()}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Policy: users may ask (with a reason, at most 2 hours); `dev` gets up to 30 minutes at once.
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Admin rights"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "desktop.temporary_admin@1", "id": "default",
            "value": {"max_minutes": 120, "require_reason": true,
                      "auto_approve_accounts": ["dev"], "auto_approve_max_minutes": 30}}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // A value outside the schema is refused at publish.
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "desktop.temporary_admin@1", "id": "default",
            "value": {"max_minutes": 5000}}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;

    let plugins = plugins::all();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let s = r
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.temporary_admin@1")
        .unwrap();
    assert_eq!(s.state, SettingState::Compliant);

    let setting = || {
        let st = store.load().unwrap().unwrap();
        aa::setting(&agent::held_merged(&st, Platform::Linux))
    };
    let ann = caller(1000, "ann");

    // 1. Ann asks for 45 minutes. Nothing changes on the device; the request reaches the queue.
    let s1 = setting().unwrap();
    assert!(
        aa::request(
            &dir,
            &sys,
            Some(&ann),
            Some(&s1),
            true,
            Some(45),
            None,
            Utc::now()
        )
        .is_err(),
        "a reason is required"
    );
    let a = aa::request(
        &dir,
        &sys,
        Some(&ann),
        Some(&s1),
        true,
        Some(45),
        Some("install the printer driver"),
        Utc::now(),
    )
    .unwrap();
    let rid1 = a.current.unwrap().request_id.to_string();
    assert!(sys.file(RULE_ANN).is_none());
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let r1 = find(&list, &rid1);
    assert_eq!(r1["status"], "pending");
    assert_eq!(r1["account_name"], "ann");
    assert_eq!(r1["account_id"], "uid:1000");
    assert_eq!(r1["reason"], "install the printer driver");

    // 2. An admin approves it for 20 minutes; the signed command adds the sudo rule.
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid1}/approve"),
        Some(json!({"minutes": 20})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "approved");
    // Deciding twice is refused.
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid1}/deny"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let rule = sys.file(RULE_ANN).expect("sudo rule written");
    assert!(rule.contains("#1000 ALL=(ALL:ALL) ALL"), "{rule}");
    let list = requests(&api, dev).await;
    let r1 = find(&list, &rid1);
    assert_eq!(r1["status"], "granted", "{r1}");
    assert_eq!(r1["approval"], "admin");
    assert_eq!(r1["approved_minutes"], 20);
    assert!(r1["expires_at"].is_string());
    let me = aa::status(&dir, &sys, Some(&ann), Some(&s1), true);
    assert_eq!(me.current.unwrap().state, GrantState::Granted);

    // 3. The admin revokes it early.
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid1}/revoke"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(sys.file(RULE_ANN).is_none(), "rule removed");
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let r1 = find(&list, &rid1);
    assert_eq!(r1["status"], "removed", "{r1}");
    assert_eq!(r1["removed_reason"], "revoked");

    // 4. Ann asks again; the admin says no, with a note she sees.
    let a = aa::request(
        &dir,
        &sys,
        Some(&ann),
        Some(&s1),
        true,
        Some(60),
        Some("games"),
        Utc::now(),
    )
    .unwrap();
    let rid2 = a.current.unwrap().request_id.to_string();
    agent::round(&store, &sys, &plugins).await.unwrap();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid2}/deny"),
        Some(json!({"note": "Ask IT to install it for you"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    agent::round(&store, &sys, &plugins).await.unwrap();
    let me = aa::status(&dir, &sys, Some(&ann), Some(&s1), true);
    let cur = me.current.unwrap();
    assert_eq!(cur.state, GrantState::Denied);
    assert_eq!(cur.detail.as_deref(), Some("Ask IT to install it for you"));
    assert!(me.available, "she can ask again");
    assert!(sys.file(RULE_ANN).is_none());

    // 5. `dev` is on the auto-approve list: granted on the device at once, even offline.
    let devu = caller(1001, "dev");
    let a = aa::request(
        &dir,
        &sys,
        Some(&devu),
        Some(&s1),
        true,
        Some(30),
        Some("debugging"),
        Utc::now(),
    )
    .unwrap();
    let cur = a.current.unwrap();
    assert_eq!(cur.state, GrantState::Granted);
    assert_eq!(cur.approval, Some(Approval::Auto));
    assert!(sys.file(RULE_DEV).is_some());
    let rid3 = cur.request_id.to_string();
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let r3 = find(&list, &rid3);
    assert_eq!(r3["status"], "granted");
    assert_eq!(r3["approval"], "auto");
    assert_eq!(r3["decided_by"], "policy");

    // 6. An admin grants carl 15 minutes from the console, by name.
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/admin-access"),
        Some(json!({"account": "carl", "minutes": 15, "reason": "ticket 4711"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let rid4 = v["id"].as_str().unwrap().to_string();
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/admin-access"),
        Some(json!({"account": "x'; rm -rf /", "minutes": 15})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(sys.file(RULE_CARL).is_some());
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let r4 = find(&list, &rid4);
    assert_eq!(r4["status"], "granted", "{r4}");
    assert_eq!(r4["account_id"], "uid:1002");

    if !full {
        // Screenshots: one more request waiting for a decision.
        let bea = caller(1003, "bea");
        sys.answer(
            "id -Gn -- bea",
            0,
            "bea users
",
        );
        aa::request(
            &dir,
            &sys,
            Some(&bea),
            Some(&s1),
            true,
            Some(120),
            Some("update the CAD software before Monday's review"),
            Utc::now(),
        )
        .unwrap();
        agent::round(&store, &sys, &plugins).await.unwrap();
        return;
    }

    // 6a. A grant the device can't carry out (no such account) closes the request as failed,
    // from the command's result.
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/admin-access"),
        Some(json!({"account": "nobody", "minutes": 15})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let rid_nobody = v["id"].as_str().unwrap().to_string();
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let rn = find(&list, &rid_nobody);
    assert_eq!(rn["status"], "failed", "{rn}");

    // 6b. Request expiry: the policy's `request_expiry_minutes` travels with the request, and the
    // server closes it then. Here one made two hours ago with a one-hour expiry.
    let ed = caller(1004, "ed");
    sys.answer("id -Gn -- ed", 0, "ed users\n");
    let short = aa_setting::Setting {
        request_expiry_minutes: 60,
        ..s1.clone()
    };
    let a = aa_request_at(
        &dir,
        &sys,
        &ed,
        &short,
        Utc::now() - chrono::Duration::hours(2),
    );
    let rid5 = a.to_string();
    // The device's own check closes it and reports it expired.
    agent::round(&store, &sys, &plugins).await.unwrap();
    let mut clock = aa::Clock::new();
    aa::tick(&dir, &sys, Some(Some(&short)), &mut clock, 0, Utc::now()).unwrap();
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let r5 = find(&list, &rid5);
    assert_eq!(r5["status"], "expired", "{r5}");
    assert!(r5["request_expires_at"].is_string());
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid5}/approve"),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "an expired request can't be approved"
    );

    // An older agent sends no `request_expires_at`: the server keeps it pending for its 24 hours.
    let rid6 = uuid::Uuid::now_v7();
    let report = json!({"items": [{
        "request_id": rid6, "account": {"id": "uid:1005", "name": "fay"}, "minutes": 30,
        "reason": "old agent", "requested_at": Utc::now(), "state": "requested"}]});
    let st = store.load().unwrap().unwrap();
    let client = mdm_agent::net::client_for(&st, store.key_of(&st).unwrap().as_deref()).unwrap();
    let resp = client
        .post("/device/v1/admin-access/report", &report)
        .await
        .unwrap();
    assert!(resp.status.is_success(), "{}", resp.status);
    let list = requests(&api, dev).await;
    let r6 = find(&list, &rid6.to_string());
    assert_eq!(r6["status"], "pending");
    assert!(r6["request_expires_at"].is_null());
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid6}/deny"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // 6c. Linux queued command: gus asks, nobody answers within the minute, so `apt install`
    // is queued with the request. The approver sees it; an approval without its digest is
    // refused; once approved, the device grants the rights and runs it once as root.
    let gus = caller(1006, "gus");
    sys.answer("id -Gn -- gus", 0, "gus users\n");
    sys.put("/usr/bin/apt", "apt binary");
    sys.answer(
        "stat -L -c %u %a %F -- /usr/bin/apt",
        0,
        "0 755 regular file\n",
    );
    sys.answer("timeout", 0, "Setting up htop (3.3.0) ...\n");
    let a = aa::request(
        &dir,
        &sys,
        Some(&gus),
        Some(&s1),
        true,
        Some(30),
        Some("install htop"),
        Utc::now(),
    )
    .unwrap();
    let rid7 = a.current.unwrap().request_id;
    let apt: Vec<String> = ["apt", "install", "-y", "htop"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    aa::queue_command(
        &dir,
        &sys,
        Some(&gus),
        Some(&s1),
        true,
        &apt,
        Some("/home/gus"),
    )
    .unwrap();
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let r7 = find(&list, &rid7.to_string());
    assert_eq!(r7["command"]["argv"][0], "/usr/bin/apt", "{r7}");
    assert_eq!(r7["command"]["state"], "queued");
    let digest = r7["command_digest"].as_str().unwrap().to_string();
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid7}/approve"),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "approving a queued command needs its digest"
    );
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid7}/approve"),
        Some(json!({"command_digest": digest})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        sys.file("/etc/sudoers.d/mydm-temp-1006").is_some(),
        "rights granted"
    );
    let due = aa::take_due_commands(&dir, false);
    assert_eq!(due, vec![rid7]);
    aa::run_command(&dir, &sys, rid7);
    assert!(sys.ran().iter().any(|l| l
        .ends_with("DEBIAN_FRONTEND=noninteractive /usr/bin/apt install -y htop")
        && l.contains("env -i -C /home/gus -- PATH=")));
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let r7 = find(&list, &rid7.to_string());
    assert_eq!(r7["command"]["state"], "done", "{r7}");
    assert_eq!(r7["command"]["exit_code"], 0);
    assert!(r7["command"]["output_tail"]
        .as_str()
        .unwrap()
        .contains("htop"));

    // 7. The setting leaves the policy: every grant ends at the next check, offline too.
    let (_, p2) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Nothing"})),
    )
    .await;
    let pid2 = p2["id"].as_str().unwrap().to_string();
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid2}/versions"),
        Some(json!({"settings": [{"type": "linux.sysctl@1", "id": "x",
            "value": {"values": {"net.ipv4.ip_forward": "0"}}}]})),
    )
    .await;
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid2, "version": 1, "priority": 10}]})),
    )
    .await;
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(setting().is_none());
    let mut clock = aa::Clock::new();
    aa::tick(&dir, &sys, Some(None), &mut clock, 0, Utc::now()).unwrap();
    assert!(sys.file(RULE_DEV).is_none() && sys.file(RULE_CARL).is_none());
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    for id in [&rid3, &rid4] {
        let r = find(&list, id);
        assert_eq!(r["status"], "removed", "{r}");
        assert_eq!(r["removed_reason"], RemovedReason::Policy.as_str());
    }

    // The audit log has every step.
    let (_, a) = admin(&api, Method::GET, "/api/v1/audit?limit=500", None).await;
    assert_eq!(a["chain_ok"], true);
    let actions: Vec<&str> = a["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for want in [
        "admin_access.requested",
        "admin_access.approved",
        "admin_access.granted",
        "admin_access.revoke_requested",
        "admin_access.removed",
        "admin_access.denied",
        "admin_access.failed",
        "admin_access.expired",
        "admin_access.command_queued",
        "admin_access.command_ran",
        "device.command.grant_admin",
        "device.command.revoke_admin",
    ] {
        assert!(actions.contains(&want), "{want} missing from {actions:?}");
    }
}

/// As `admin`, but with another bearer token (a second admin).
async fn as_token(
    app: &Router,
    token: &str,
    m: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.unwrap_or(Value::Null).to_string()))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

/// Deferred hardening (TODO, 30 Nov review): with two-admin approval on, the first approval
/// keeps the request waiting and the same admin can't give the second; a different admin's
/// approval sends the grant (the shorter length wins). Too many waiting requests from one
/// device are refused at once, and the user is told why.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn two_admin_approval_and_request_limits(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let full = true;
    let _ = full;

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
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-admin-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.put(
        "/etc/sudoers",
        "Defaults env_reset\n@includedir /etc/sudoers.d\n",
    );
    sys.answer("id -Gn -- ann", 0, "ann users\n");
    sys.answer("id -Gn -- dev", 0, "dev users\n");
    sys.answer("id -Gn -- carl", 0, "carl users\n");
    sys.answer(
        "getent passwd -- carl",
        0,
        "carl:x:1002:1002:Carl:/home/carl:/bin/bash\n",
    );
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

    // The generic command endpoint refuses admin grants: they go through /admin-access.
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/commands"),
        Some(json!({"type": "grant_admin", "params": {"request_id": uuid::Uuid::nil()}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Policy: users may ask (with a reason, at most 2 hours); `dev` gets up to 30 minutes at once.
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Admin rights"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "desktop.temporary_admin@1", "id": "default",
            "value": {"max_minutes": 120, "require_reason": true,
                      "auto_approve_accounts": ["dev"], "auto_approve_max_minutes": 30}}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // A value outside the schema is refused at publish.
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "desktop.temporary_admin@1", "id": "default",
            "value": {"max_minutes": 5000}}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;

    let plugins = plugins::all();
    agent::round(&store, &sys, &plugins).await.unwrap();
    let setting = || {
        let st = store.load().unwrap().unwrap();
        aa::setting(&agent::held_merged(&st, Platform::Linux))
    };

    // Two-admin approval on; one waiting request per device.
    let (s, v) = admin(
        &api,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"admin_access.two_admin": true, "admin_access.max_open_per_device": 1}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, t2) = admin(
        &api,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "second admin", "role": "admin"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t2}");
    let second = t2["token"].as_str().unwrap().to_string();

    let s1 = setting().unwrap();
    let ann = caller(1000, "ann");
    let a = aa::request(
        &dir,
        &sys,
        Some(&ann),
        Some(&s1),
        true,
        Some(45),
        Some("printer driver"),
        Utc::now(),
    )
    .unwrap();
    let rid = a.current.unwrap().request_id.to_string();
    agent::round(&store, &sys, &plugins).await.unwrap();
    // Carl asks while Ann's request still waits: refused at once with the reason.
    let carl = caller(1002, "carl");
    let c = aa::request(
        &dir,
        &sys,
        Some(&carl),
        Some(&s1),
        true,
        Some(15),
        Some("update"),
        Utc::now(),
    )
    .unwrap();
    let rid_carl = c.current.unwrap().request_id.to_string();
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let rc = find(&list, &rid_carl);
    assert_eq!(rc["status"], "denied", "{rc}");
    assert!(
        rc["decision_note"]
            .as_str()
            .unwrap()
            .contains("still waiting"),
        "{rc}"
    );

    // First approval (30 minutes): still pending, nothing on the device.
    let (s, r) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid}/approve"),
        Some(json!({"minutes": 30})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["status"], "pending");
    assert_eq!(r["first_approved_by"], "admin:bootstrap-token");
    // The same admin can't give the second.
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid}/approve"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(sys.file(RULE_ANN).is_none(), "no rights after one approval");
    // A different admin approves (asks for 60): the grant goes out with the first's 30 minutes.
    let (s, r) = as_token(
        &api,
        &second,
        Method::POST,
        &format!("/api/v1/admin-access/{rid}/approve"),
        Some(json!({"minutes": 60})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["status"], "approved");
    assert_eq!(r["approved_minutes"], 30);
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        sys.file(RULE_ANN).is_some(),
        "rule added after the second approval"
    );

    // An admin's own grant from the console waits for a second admin too.
    let (s, g) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/admin-access"),
        Some(json!({"account": "carl", "minutes": 15, "reason": "fix"})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{g}");
    assert_eq!(g["status"], "pending");
    let gid2 = g["id"].as_str().unwrap().to_string();
    let (s, r) = as_token(
        &api,
        &second,
        Method::POST,
        &format!("/api/v1/admin-access/{gid2}/approve"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["status"], "approved");
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        sys.file(RULE_CARL).is_some(),
        "carl's grant reached the device"
    );

    let (_, a) = admin(&api, Method::GET, "/api/v1/audit?limit=500", None).await;
    let actions: Vec<&str> = a["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for want in [
        "admin_access.first_approved",
        "admin_access.limited",
        "admin_access.approved",
    ] {
        assert!(actions.contains(&want), "{want} missing from {actions:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
