// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The agent against the real server code over a real socket: enroll, verified policy sync, drift
//! check with ETag, commands with acks, refusal of a tampered response, unenroll. The OS is a
//! `FakeSys`, so nothing on the test machine changes.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::{agent, plugins, state::Store, sys::FakeSys};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::policy::{CommandStatus, CommandType, SettingState};
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;
use x509_parser::prelude::FromDer;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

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

/// A test's own connections. Not from the options sqlx hands out: those share 20 connections
/// among all tests of the program, and a test keeps its share of up to 5 until it ends, so a few
/// of these long tests left the others waiting past the 30 seconds of a pool.
async fn pool_of(connect: PgConnectOptions) -> sqlx::PgPool {
    let opts = PgPoolOptions::new()
        .max_connections(4)
        .idle_timeout(std::time::Duration::from_secs(1));
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap()
}

/// Signing set up as in the lab: offline root, policy and command keys, manifest v1.
async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let (_, v) = admin(
            app,
            Method::POST,
            "/api/v1/keys",
            Some(json!({"role": role})),
        )
        .await;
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

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn linux_agent_end_to_end(_: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool_of(connect).await;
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
        Some(json!({"name": "Linux desktops"})),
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

    // Enroll. HTTPS is required unless the lab flag allows http.
    let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    let args = |allow_http| agent::EnrollArgs {
        server: server.clone(),
        token: t["token"].as_str().unwrap().into(),
        ca_sha256: None,
        detected: Some("os=linux;distro=test".into()),
        allow_http,
        reenroll: false,
    };
    assert!(agent::enroll(&store, &sys, args(false)).await.is_err());
    let st = agent::enroll(&store, &sys, args(true)).await.unwrap();
    assert_eq!(st.trust.manifest_version(), 1);
    assert!(st.offline_secret.is_some());
    assert!(
        agent::enroll(&store, &sys, args(true)).await.is_err(),
        "no silent re-enrollment"
    );
    let (_, d) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{}", st.device_id),
        None,
    )
    .await;
    assert_eq!(d["platform"], "linux", "{d}");

    // A policy with the agent's own numbers.
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Desktop baseline"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 120}}, {"type": "mdm.kiosk_unlock@1", "platforms": ["linux"], "value": {}},
            {"type": "linux.sysctl@1", "id": "hardening", "value": {"values": {"net.ipv4.ip_forward": 0}}},
            {"type": "windows.registry@1", "platforms": ["windows", "linux"], "value": {"values": [{"key": r"HKLM\SOFTWARE\X", "name": "a", "type": "dword", "data": 1}]}},
            {"type": "windows.registry@1", "id": "windows-only", "value": {"values": [{"key": r"HKLM\SOFTWARE\Y", "name": "a", "type": "dword", "data": 1}]}},
            {"type": "android.password@1", "value": {"passwordMinimumLength": 6}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let plugins = plugins::all();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let state = |t: &str| {
        r.settings
            .iter()
            .find(|s| s.setting_type == t)
            .map(|s| s.state)
    };
    assert_eq!(state("mdm.agent_config@1"), Some(SettingState::Compliant));
    assert_eq!(
        state("mdm.kiosk_unlock@1"),
        Some(SettingState::Unsupported),
        "no plugin: reported, not failed"
    );
    assert_eq!(
        state("windows.registry@1"),
        Some(SettingState::Unsupported),
        "sent to Linux by an explicit platforms list: reported as not available"
    );
    // Without a platforms list the server tags each setting with its schema's platforms, so a
    // Linux device skips Windows and Android settings instead of reporting them.
    assert!(
        !r.settings.iter().any(|s| s.id == "windows-only"),
        "{:?}",
        r.settings
    );
    assert_eq!(state("android.password@1"), None);
    // sysctl ran; the fake kernel doesn't change, so it reports why it isn't compliant.
    assert_eq!(state("linux.sysctl@1"), Some(SettingState::Failed));
    assert!(sys
        .file("/etc/sysctl.d/90-mydm-hardening.conf")
        .unwrap()
        .contains("net.ipv4.ip_forward = 0"));
    sys.put("/proc/sys/net/ipv4/ip_forward", "0\n"); // now the "kernel" has the value
    assert_eq!(r.next_secs, 120, "policy sets the poll interval");
    let st = store.load().unwrap().unwrap();
    assert!(st.merged_sha256.is_some());
    assert!(!st.inventory_hashes.is_empty(), "inventory sent");
    // The signed discovery document was read and verified (contract §8).
    assert!(st.discovery_at.is_some(), "signed discovery read");
    assert_eq!(st.server_device_api, vec![1]);

    // The user's apps see the status over the local socket (agent_local@1), without secrets.
    let nudge = std::sync::Arc::new(tokio::sync::Notify::new());
    let local = mdm_agent::local::Local::new(
        store.dir.clone(),
        nudge.clone(),
        std::sync::Arc::new(mdm_agent::sys::FakeSys::new(mdm_core::Platform::Linux)),
    );
    let addr = if cfg!(windows) {
        format!(r"\\.\pipe\MyDM.Test.{}", uuid::Uuid::new_v4())
    } else {
        store.dir.join("agent.sock").display().to_string()
    };
    tokio::spawn(mdm_agent::local::serve_at(local.clone(), addr.clone()));
    let (status, first, second, adm) = tokio::task::spawn_blocking(move || {
        let mut c = (0..50)
            .find_map(|_| {
                std::thread::sleep(std::time::Duration::from_millis(20));
                mdm_ui_core::Client::connect_to(&addr, false).ok()
            })
            .expect("local socket");
        assert_eq!(c.v, 1);
        (
            c.status().unwrap(),
            c.sync_now().unwrap(),
            c.sync_now().unwrap(),
            c.admin_status().unwrap(),
        )
    })
    .await
    .unwrap();
    assert!(status.enrolled);
    assert_eq!(status.device_id, Some(st.device_id.to_string()));
    assert_eq!(
        status.compliance,
        mdm_core::local::Compliance::NonCompliant,
        "sysctl failed"
    );
    assert_eq!(status.settings.len(), 4);
    let text = serde_json::to_string(&status).unwrap();
    assert!(!text.contains(&st.credential), "no device credential");
    if let Some(sec) = &st.offline_secret {
        assert!(!text.contains(sec.as_str()), "no offline secret");
    }
    assert!(first.started && !second.started, "sync_now is rate limited");
    // Temporary admin rights: not in this policy. On Windows the pipe names the caller from its
    // token (this test's own account).
    assert!(!adm.available);
    if cfg!(windows) {
        let me = adm
            .account
            .expect("caller named from the pipe client's token");
        let user = std::env::var("USERNAME").unwrap_or_default();
        assert!(
            // The account name, or its SID when the name lookup failed for a moment.
            me.to_lowercase().ends_with(&user.to_lowercase()) || me.starts_with("S-1-5-21-"),
            "{me} vs {user}"
        );
    }

    // The server got the compliance report and inventory.
    let (_, reps) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{}/reports", st.device_id),
        None,
    )
    .await;
    assert!(reps.to_string().contains("mdm.agent_config@1"), "{reps}");

    // Nothing changed: ETag gives 304, the policy is still re-applied.
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.not_modified);
    assert_eq!(r.settings.len(), 4);

    // A message command: verified, run once, acknowledged.
    let (s, c) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", st.device_id),
        Some(json!({"type": "message", "params": {"body": "Patch tonight"}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(
        r.commands_run,
        vec![(CommandType::Message, CommandStatus::Done)]
    );
    // The text goes on standard input (FreeBSD's and BusyBox's wall take a file name).
    assert!(
        sys.inputs.lock().unwrap().iter().any(|(l, i)| l == "wall"
            && i == b"Message from IT: Patch tonight
"),
        "{:?}",
        sys.ran()
    );
    let (_, cmds) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{}/commands", st.device_id),
        None,
    )
    .await;
    assert!(cmds.to_string().contains("\"done\""), "{cmds}");
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.commands_run.is_empty(), "never run twice");

    // This computer doesn't start with GRUB, so it can't be erased: the server refuses the wipe
    // and the device never hears of it (contract §53; `tests/erase.rs` has the ones that can).
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", st.device_id),
        Some(json!({"type": "wipe"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let n = sys.ran().len();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.commands_run.is_empty(), "{:?}", r.commands_run);
    // Only the look at the installed packages that ends every round (mdm_agent::provenance), and
    // whether this is a container (mdm_agent::network_boot): once per run of a real agent, in
    // every round of a test.
    let ran: Vec<String> = sys.ran()[n..]
        .iter()
        .filter(|c| {
            ![
                "dpkg-query -W ",
                "rpm -qa ",
                "opkg list-installed",
                "systemd-detect-virt ",
            ]
            .iter()
            .any(|q| c.starts_with(q))
        })
        .cloned()
        .collect();
    assert!(ran.is_empty(), "nothing ran: {ran:?}");

    // Unlock a locked-out account: the name is checked by the server, then faillock resets it.
    let (s, c) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", st.device_id),
        Some(json!({"type": "unlock_account", "params": {"account": "alice; rm -rf /"}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{c}");
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", st.device_id),
        Some(json!({"type": "unlock_account", "params": {"account": "alice"}})),
    )
    .await;
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(
        r.commands_run,
        vec![(CommandType::UnlockAccount, CommandStatus::Done)]
    );
    assert!(sys
        .ran()
        .contains(&"faillock --user alice --reset".to_string()));

    // Unenroll: settings undone, state removed, then the agent removes its own package.
    sys.answer("dpkg-query", 0, "install ok installed");
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", st.device_id),
        Some(json!({"type": "unenroll"})),
    )
    .await;
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.unenrolled);
    assert!(store.load().unwrap().is_none());
    assert!(
        sys.file("/etc/sysctl.d/90-mydm-hardening.conf").is_none(),
        "settings undone at unenroll"
    );
    assert!(r.remove_agent);
    assert!(
        sys.ran()
            .last()
            .is_some_and(|l| l.starts_with("systemd-run") && l.contains("dpkg --purge mydm-agent")),
        "{:?}",
        sys.ran()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A setting that cuts the device off from the server: the round ends before its report, and what
/// the plugin changed is still written down, so safe apply can put it back (contract §26.1; found
/// in the lab on 16 Dec 2026).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_setting_that_cuts_the_connection_is_written_down(
    _: PgPoolOptions,
    connect: PgConnectOptions,
) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static CUT: AtomicBool = AtomicBool::new(false);
    struct Cutter;
    impl plugins::Plugin for Cutter {
        fn name(&self) -> &'static str {
            "linux.sysctl"
        }
        fn majors(&self) -> &'static [u32] {
            &[1]
        }
        fn platforms(&self) -> &'static [Platform] {
            &[Platform::Linux]
        }
        fn apply(
            &self,
            _: &dyn mdm_agent::sys::Sys,
            _: &str,
            _: &Value,
            _: Option<&Value>,
        ) -> plugins::Applied {
            CUT.store(true, Ordering::SeqCst);
            plugins::Applied::ok(true, Some(json!({"before": "connected"})))
        }
        fn remove(&self, _: &dyn mdm_agent::sys::Sys, _: &Value) -> Result<(), String> {
            Ok(())
        }
    }

    let pool = pool_of(connect).await;
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()).with_kek(kek)).layer(
        axum::middleware::from_fn(
            |req: axum::extract::Request, next: axum::middleware::Next| async move {
                if CUT.load(Ordering::SeqCst) {
                    return axum::response::IntoResponse::into_response(StatusCode::BAD_GATEWAY);
                }
                next.run(req).await
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Cut off"})),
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
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Cuts the device off"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "linux.sysctl@1", "id": "cut", "value": {"values": {"net.ipv4.ip_forward": 0}}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    agent::enroll(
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
    let plugins: Vec<Box<dyn plugins::Plugin>> = vec![Box::new(Cutter)];
    let r = agent::round(&store, &sys, &plugins).await;
    assert!(
        CUT.load(Ordering::SeqCst) && r.is_err(),
        "the round ends at its report"
    );
    let st = store.load().unwrap().unwrap();
    assert!(
        st.applied.values().any(|v| v["before"] == "connected"),
        "{:?}",
        st.applied
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Unenroll with `params.settings: "keep"` (contract §21): the server refuses it for an agent that
/// doesn't list the capability and for bad values; the agent keeps the hardening, saves the undo
/// records, stays installed with `keep_agent`, and `restore-settings` puts the originals back.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn unenroll_keeps_the_hardening(_: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool_of(connect).await;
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
        Some(json!({"name": "Hardened"})),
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
    let dir = std::env::temp_dir().join(format!("mdm-agent-keep-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.put("/proc/sys/kernel/kptr_restrict", "0\n");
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
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Hardening"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [
            {"type": "linux.sysctl@1", "id": "hardening", "value": {"values": {"kernel.kptr_restrict": 2}}}
        ]})),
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
    agent::round(&store, &sys, &plugins).await.unwrap();
    let conf = "/etc/sysctl.d/90-mydm-hardening.conf";
    assert!(sys.file(conf).is_some());
    let cmds = format!("/api/v1/devices/{}/commands", st.device_id);

    // Bad values are refused.
    for params in [json!({"settings": "maybe"}), json!({"keep_agent": "yes"})] {
        let (s, v) = admin(
            &api,
            Method::POST,
            &cmds,
            Some(json!({"type": "unenroll", "params": params})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    // An agent that doesn't list the capability (an older release) never gets `keep`.
    sqlx::query("UPDATE device_inventory SET data = data - 'capabilities', sha256 = 'old' WHERE device_id = $1 AND section = 'mdm'")
        .bind(st.device_id)
        .execute(&pool)
        .await
        .unwrap();
    let keep = json!({"type": "unenroll", "params": {"settings": "keep", "keep_agent": true}});
    let (s, v) = admin(&api, Method::POST, &cmds, Some(keep.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    // The next inventory round reports it again (the section's hash changed).
    let mut stt = store.load().unwrap().unwrap();
    stt.inventory_at = None;
    stt.inventory_hashes.clear();
    store.save(&stt).unwrap();
    agent::round(&store, &sys, &plugins).await.unwrap();
    let (s, v) = admin(&api, Method::POST, &cmds, Some(keep)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.unenrolled);
    assert!(!r.remove_agent, "keep_agent");
    assert!(store.load().unwrap().is_none(), "enrollment forgotten");
    assert!(sys.file(conf).is_some(), "the hardening stays");
    let (_, list) = admin(&api, Method::GET, &format!("{cmds}?limit=5"), None).await;
    let ack = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "unenroll" && c["status"] == "done")
        .expect("acknowledged");
    assert!(
        ack["result_detail"]
            .as_str()
            .unwrap()
            .contains("settings kept: linux.sysctl#hardening"),
        "{ack}"
    );
    let (_, d) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{}", st.device_id),
        None,
    )
    .await;
    assert_eq!(d["status"], "retired");

    // Later, offline: the original value comes back.
    let (undone, errors) = mdm_agent::kept::restore(&dir, &plugins, &sys).unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(undone, vec!["linux.sysctl#hardening".to_string()]);
    assert!(sys.file(conf).is_none());
    assert!(sys
        .ran()
        .contains(&"sysctl -w kernel.kptr_restrict=0".to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A device that leaves a group stops applying that group's policies (contract §7, `group_ids`):
/// the agent drops the manifests of groups the server no longer names and undoes their settings.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn leaving_a_group_drops_its_policies(_: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool_of(connect).await;
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(mdm_device::AppState::new(pool.clone()).with_kek(kek.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    let mut gids = vec![];
    for name in ["Old group", "New group"] {
        let (_, g) = admin(
            &api,
            Method::POST,
            "/api/v1/device-groups",
            Some(json!({"name": name})),
        )
        .await;
        gids.push(g["id"].as_str().unwrap().to_string());
    }
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gids[0]})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-agent-leave-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.put("/proc/sys/kernel/kptr_restrict", "0\n");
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
    // The old group hardens the kernel; the new group sets only the agent's check-in interval.
    let mut pids = vec![];
    for (name, setting) in [
        (
            "Hardening",
            json!({"type": "linux.sysctl@1", "id": "hardening", "value": {"values": {"kernel.kptr_restrict": 2}}}),
        ),
        (
            "Timing",
            json!({"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 120}}),
        ),
    ] {
        let (_, p) = admin(
            &api,
            Method::POST,
            "/api/v1/policies",
            Some(json!({"name": name})),
        )
        .await;
        let pid = p["id"].as_str().unwrap().to_string();
        let (s, v) = admin(
            &api,
            Method::POST,
            &format!("/api/v1/policies/{pid}/versions"),
            Some(json!({"settings": [setting]})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        pids.push(pid);
    }
    for (gid, pid) in gids.iter().zip(&pids) {
        let (s, v) = admin(
            &api,
            Method::PUT,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(json!({"assignments": [{"policy_id": pid, "version": 1, "priority": 10}]})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let plugins = plugins::all();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let conf = "/etc/sysctl.d/90-mydm-hardening.conf";
    assert!(sys.file(conf).is_some());

    // Moved to the new group: the old group's manifest and its setting go, the new one's apply.
    sqlx::query("UPDATE devices SET device_group_id = $2 WHERE id = $1")
        .bind(st.device_id)
        .bind(gids[1].parse::<uuid::Uuid>().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let held = store.load().unwrap().unwrap();
    let groups: Vec<String> = held.group_manifests.keys().map(|g| g.to_string()).collect();
    assert_eq!(groups, [gids[1].clone()]);
    assert!(
        sys.file(conf).is_none(),
        "the old group's setting is undone"
    );
    assert!(sys
        .ran()
        .contains(&"sysctl -w kernel.kptr_restrict=0".to_string()));
    assert!(r
        .settings
        .iter()
        .any(|s| s.setting_type == "mdm.agent_config@1"));
    assert!(!r
        .settings
        .iter()
        .any(|s| s.setting_type == "linux.sysctl@1"));
    // The old group's revision is kept, so a replayed old manifest is still refused.
    assert!(held
        .group_revisions
        .contains_key(&gids[0].parse::<uuid::Uuid>().unwrap()));

    // The list is signed for this device; the agent keeps what it holds unless a list verifies,
    // names this device and is newer than the last one it took.
    let taken = held
        .membership_counter
        .expect("a signed group list was taken");
    let st_device = st.device_id;
    let signer = mdm_signer::Signer::new(pool.clone(), kek);
    let list = |device_id: uuid::Uuid, counter: i64, groups: Vec<uuid::Uuid>| {
        let signer = signer.clone();
        async move {
            let m = mdm_core::policy::GroupMembership {
                format: mdm_core::policy::GROUP_MEMBERSHIP_FORMAT.into(),
                tenant_id: DEFAULT_TENANT_ID,
                device_id,
                issued_at: chrono::Utc::now(),
                counter,
                group_ids: groups,
            };
            signer
                .sign(DEFAULT_TENANT_ID, PayloadType::GroupMembership, &m)
                .await
                .unwrap()
        }
    };
    let answer = |env: Envelope| mdm_core::api::SyncResponse {
        server_time: chrono::Utc::now(),
        key_manifests: vec![],
        group_manifests: vec![],
        group_membership: Some(env),
        policies: vec![],
        commands: vec![],
        cursor: String::new(),
        poll_interval_secs: 60,
        server_trust: None,
    };
    let try_list = |env: Envelope| {
        let mut st = held.clone();
        let out =
            mdm_agent::sync::apply(&mut st, &answer(env), Platform::Linux, chrono::Utc::now());
        (st, out.problems)
    };
    let kept = |st: &mdm_agent::state::State| st.group_manifests.len() == 1;
    // A replayed list (counter not above the last one taken).
    let (st, p) = try_list(list(st_device, taken, vec![]).await);
    assert!(
        kept(&st) && p.iter().any(|p| p.contains("not newer")),
        "{p:?}"
    );
    // Another device's list.
    let (st, p) = try_list(list(uuid::Uuid::new_v4(), taken + 10, vec![]).await);
    assert!(
        kept(&st) && p.iter().any(|p| p.contains("another device")),
        "{p:?}"
    );
    // Changed after signing.
    let mut forged = list(st_device, taken + 10, vec![]).await;
    forged.payload = list(st_device, taken + 11, vec![]).await.payload;
    let (st, p) = try_list(forged);
    assert!(kept(&st) && !p.is_empty(), "{p:?}");
    // Another payload type on it (its signature covers the type, too).
    let mut retyped = list(st_device, taken + 12, vec![]).await;
    retyped.payload_type = PayloadType::GroupManifest;
    let (st, p) = try_list(retyped);
    assert!(kept(&st) && !p.is_empty(), "{p:?}");
    // A newer list for this device is taken: here, no group at all.
    let (st, p) = try_list(list(st_device, taken + 13, vec![]).await);
    assert!(p.is_empty(), "{p:?}");
    assert!(st.group_manifests.is_empty());
    assert_eq!(st.membership_counter, Some(taken + 13));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The offline ceremony for one intermediate role (as in mdm-device's pki_flow test).
async fn intermediate(api: &Router, role: &str, root: &[u8], root_key: &[u8]) {
    let (s, ca) = admin(
        api,
        Method::POST,
        "/api/v1/pki/intermediates",
        Some(json!({"role": role})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ca}");
    let csr = mdm_pki::pem_to_der(ca["csr_pem"].as_str().unwrap()).unwrap();
    let signed = mdm_pki::sign_intermediate(root, root_key, &csr, 5).unwrap();
    let (s, v) = admin(
        api,
        Method::POST,
        &format!(
            "/api/v1/pki/intermediates/{}/certificate",
            ca["id"].as_str().unwrap()
        ),
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&signed)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn https_enrollment_is_pinned_and_logs_in_with_a_certificate(
    _: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = pool_of(connect).await;
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let dstate = mdm_device::AppState::new(mdm_db::roles::as_device(&pool)).with_kek(kek);
    signing(&api).await;
    let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    let (s, _) = admin(
        &api,
        Method::POST,
        "/api/v1/pki/roots",
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&root)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    intermediate(&api, "device_identity", &root, &root_key).await;
    intermediate(&api, "server_tls", &root, &root_key).await;
    let (chain, key) = mdm_device::tls::issue_from_ca(&dstate, &["localhost".into()])
        .await
        .unwrap();
    let cfg = mdm_device::tls::server_config(chain, key).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(mdm_device::tls::serve(
        listener,
        cfg,
        mdm_device::router(dstate),
    ));

    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "max_uses": 5})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    let args = |pin: Option<String>| agent::EnrollArgs {
        server: server.clone(),
        token: t["token"].as_str().unwrap().into(),
        ca_sha256: pin,
        detected: None,
        allow_http: false,
        reenroll: false,
    };
    // No pin, or the pin of another root: refused before the token is sent.
    assert!(agent::enroll(&store, &sys, args(None)).await.is_err());
    let (other, _) = mdm_pki::new_root("Rogue", 1).unwrap();
    let e = agent::enroll(&store, &sys, args(Some(mdm_pki::sha256_hex(&other))))
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("pinned root"), "{e:#}");
    let (_, d) = admin(&api, Method::GET, "/api/v1/devices", None).await;
    assert_eq!(
        d["items"].as_array().map_or(0, |a| a.len()),
        0,
        "token never reached the server: {d}"
    );

    let st = agent::enroll(
        &store,
        &sys,
        args(Some(mdm_pki::sha256_hex(&root).to_uppercase())),
    )
    .await
    .unwrap();
    assert_eq!(st.cert_chain.len(), 2, "device certificate issued");
    assert!(st.device_key.is_some());
    // Rounds now log in with the certificate only.
    let r = agent::round(&store, &sys, &plugins::all()).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);

    // The certificate expires while the device is away: the recovery path renews it.
    let expire = |days: i64, sha: String| {
        let pool = pool.clone();
        async move {
            sqlx::query("UPDATE issued_certs SET not_after = now() - make_interval(days => $1) WHERE sha256 = $2")
                .bind(days as i32)
                .bind(sha)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    let cert_sha = |st: &mdm_agent::state::State| {
        mdm_core::secrets::sha256_hex(
            mdm_agent::net::pem_certs(&st.cert_chain[..1]).unwrap()[0].as_ref(),
        )
    };
    let st = store.load().unwrap().unwrap();
    let old_sha = cert_sha(&st);
    expire(1, old_sha.clone()).await;
    let r = agent::round(&store, &sys, &plugins::all()).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let st = store.load().unwrap().unwrap();
    assert_ne!(
        cert_sha(&st),
        old_sha,
        "new certificate through the recovery path"
    );

    // Beyond the grace window: no renewal, but a pending unenroll still arrives and runs.
    expire(200, cert_sha(&st)).await;
    let (_, c) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", st.device_id),
        Some(json!({"type": "lock"})),
    )
    .await;
    assert!(c["id"].is_string(), "{c}");
    admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{}/commands", st.device_id),
        Some(json!({"type": "unenroll"})),
    )
    .await;
    let r = agent::round(&store, &sys, &plugins::all()).await.unwrap();
    assert_eq!(
        r.commands_run,
        vec![(CommandType::Unenroll, CommandStatus::Done)],
        "only unenroll, not lock"
    );
    assert!(r.unenrolled);
    assert!(store.load().unwrap().is_none());

    // CRL of the device identity CA lists a revoked certificate.
    let (ca_id, serial): (uuid::Uuid, String) = sqlx::query_as(
        "SELECT ca_id, serial_hex FROM issued_certs WHERE device_id = $1 ORDER BY created_at LIMIT 1",
    )
    .bind(st.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE issued_certs SET revoked_at = now(), not_after = now() + interval '1 day' WHERE serial_hex = $1")
        .bind(&serial)
        .execute(&pool)
        .await
        .unwrap();
    let client = mdm_agent::net::Client::new(
        &server,
        Some(mdm_agent::net::Tls {
            roots: &st.root_cas,
            revoked: mdm_agent::net::NO_REVOKED,
            identity: None,
        }),
        None,
    )
    .unwrap();
    let crl = client
        .get(&format!("/pki/crl/{ca_id}"), None)
        .await
        .unwrap()
        .ok()
        .unwrap();
    let (_, list) =
        x509_parser::revocation_list::CertificateRevocationList::from_der(&crl.body).unwrap();
    let listed: Vec<String> = list
        .iter_revoked_certificates()
        .map(|r| hex::encode(r.raw_serial()))
        .collect();
    assert!(
        listed
            .iter()
            .any(|s| s.trim_start_matches('0') == serial.trim_start_matches('0')),
        "{listed:?} vs {serial}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A desktop app from the content store: downloaded once and hash-checked, installed from the
/// local copy, reinstalled from the cache with the server gone, and the cache pruned when the
/// policy drops it (desktop.applications@1).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn desktop_app_from_the_content_store(_: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool_of(connect).await;
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let blobs = std::env::temp_dir().join(format!("mdm-blobs-{}", uuid::Uuid::new_v4()));
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(mdm_content::ContentStore::new(&blobs)),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(mdm_content::ContentStore::new(&blobs)),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Apps"})),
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
    let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    agent::enroll(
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

    // Upload the package (raw bytes) and reference it by hash.
    let pkg = b"!<arch>\ndebian-binary   pretend package".to_vec();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/content")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(
            header::CONTENT_TYPE,
            "application/vnd.debian.binary-package",
        )
        .body(Body::from(pkg.clone()))
        .unwrap();
    let resp = api.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let b: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let sha = b["sha256"].as_str().unwrap().to_string();
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Apps"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let app = json!({"type": "desktop.applications@1", "id": "htop", "value": {
        "name": "htop", "action": "install", "format": "deb", "package_name": "htop",
        "mdm": {"sha256": sha}}});
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [app]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // A hash that is not in the store is refused at publish.
    let mut bad = app.clone();
    bad["value"]["mdm"]["sha256"] = json!("0".repeat(64));
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [bad]})),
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

    // Not installed yet: downloaded, hash-checked, installed from the cached file.
    sys.answer("dpkg-query", 1, "");
    let plugins = plugins::all();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let cached = dir.join("content").join(format!("{sha}.deb"));
    assert_eq!(std::fs::read(&cached).unwrap(), pkg);
    let install = format!(
        "env DEBIAN_FRONTEND=noninteractive apt-get install -y -q {}",
        cached.display()
    );
    assert!(sys.ran().contains(&install), "{:?}", sys.ran());

    // The App Store lists it as the organization's, and takes no request for it.
    let local = mdm_agent::local::Local::new(
        store.dir.clone(),
        Default::default(),
        std::sync::Arc::new(FakeSys::new(Platform::Linux)),
    );
    let page = local.answer(r#"{"v":1,"op":"store_list"}"#).store.unwrap();
    assert_eq!((page.total, page.apps[0].required), (1, true));
    assert_eq!(page.apps[0].name, "htop");
    let icon = local.answer(r#"{"v":1,"op":"store_icon","id":"htop"}"#);
    assert!(icon.icon.is_some());
    let e = local.answer(r#"{"v":1,"op":"install_app","id":"htop"}"#);
    assert_eq!(e.error.unwrap().code, "not_offered");
    assert!(local.status().apps.is_empty());

    // Removed by hand while the server is gone: reinstalled from the cache.
    srv.abort();
    let _ = srv.await;
    let n = sys.ran().len();
    agent::enforce_offline(&store, &sys, &plugins).unwrap();
    assert!(sys.ran()[n..].contains(&install), "{:?}", &sys.ran()[n..]);

    // Installed: compliant, nothing runs, the cache stays.
    sys.answer("dpkg-query", 0, "install ok installed\t3.3.0-4");
    let n = sys.ran().len();
    let reps = agent::enforce_offline(&store, &sys, &plugins).unwrap();
    assert_eq!(reps[0].state, SettingState::Compliant);
    assert!(!sys.ran()[n..].iter().any(|c| c.contains("apt-get")));
    assert!(cached.exists());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&blobs);
}

/// Install plans (`mdm.install_plan@1`, contract §38): under `require` a new app version is
/// installed only after the server's signed approval; while the plan endpoint can't answer, a
/// new app is held and reported pending, online and offline, and the installed one stays; under
/// `prefer` it is installed anyway.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn install_plans_gate_new_versions(_: PgPoolOptions, connect: PgConnectOptions) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let pool = pool_of(connect).await;
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let blobs = std::env::temp_dir().join(format!("mdm-blobs-{}", uuid::Uuid::new_v4()));
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(mdm_content::ContentStore::new(&blobs)),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(mdm_content::ContentStore::new(&blobs)),
    );
    // The plan endpoint can be made to fail (503) while the rest of the device API answers.
    let blocked = std::sync::Arc::new(AtomicBool::new(false));
    let b = blocked.clone();
    let device = Router::new()
        .fallback_service(device)
        .layer(axum::middleware::from_fn(
            move |req: Request<Body>, next: axum::middleware::Next| {
                let b = b.clone();
                async move {
                    if b.load(Ordering::SeqCst) && req.uri().path().ends_with("/install-plans") {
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
    let srv = tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Plans"})),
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
    let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    agent::enroll(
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
    let mut shas = vec![];
    for body in [&b"!<arch>\nhtop package"[..], &b"!<arch>\nmeld package"[..]] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/content")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .header(
                header::CONTENT_TYPE,
                "application/vnd.debian.binary-package",
            )
            .body(Body::from(body.to_vec()))
            .unwrap();
        let resp = api.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let b: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        shas.push(b["sha256"].as_str().unwrap().to_string());
    }
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Plans"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let app = |id: &str, sha: &str| {
        json!({"type": "desktop.applications@1", "id": id, "value": {
            "name": id, "action": "install", "format": "deb", "package_name": id,
            "version": "1.0", "mdm": {"sha256": sha}}})
    };
    let publish = |settings: Value, version: u32| {
        let api = api.clone();
        let (pid, gid) = (pid.clone(), gid.clone());
        async move {
            let (s, v) = admin(
                &api,
                Method::POST,
                &format!("/api/v1/policies/{pid}/versions"),
                Some(json!({ "settings": settings })),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            let (s, v) = admin(
                &api,
                Method::PUT,
                &format!("/api/v1/device-groups/{gid}/policies"),
                Some(json!({"assignments": [{"policy_id": pid, "version": version, "priority": 10}]})),
            )
            .await;
            assert!(s.is_success(), "{v}");
        }
    };
    let state_of = |reps: &[mdm_core::api::SettingReport], id: &str| {
        reps.iter()
            .find(|r| r.id == id)
            .map(|r| (r.state, r.detail.clone()))
            .unwrap()
    };
    let installs = |sys: &FakeSys, from: usize, pkg: &str| {
        sys.ran()[from..]
            .iter()
            .any(|c| c.contains("apt-get install") && c.contains(pkg))
    };
    let require = json!({"type": "mdm.install_plan@1", "value": {"mode": "require"}});
    let prefer = json!({"type": "mdm.install_plan@1", "value": {"mode": "prefer"}});
    let plugins = plugins::all();
    let htop_q = "dpkg-query -W -f=${Status}\t${Version} htop";
    let meld_q = "dpkg-query -W -f=${Status}\t${Version} meld";

    // `require`, the server answers: htop is approved and installed.
    publish(json!([app("htop", &shas[0]), require.clone()]), 1).await;
    sys.answer(htop_q, 1, "");
    let n = sys.ran().len();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    assert!(installs(&sys, n, &shas[0]), "{:?}", &sys.ran()[n..]);
    sys.answer(htop_q, 0, "install ok installed\t1.0");
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(state_of(&r.settings, "htop").0, SettingState::Compliant);

    // A new app while the plan endpoint fails: held and pending; htop stays compliant.
    blocked.store(true, std::sync::atomic::Ordering::SeqCst);
    publish(
        json!([
            app("htop", &shas[0]),
            app("meld", &shas[1]),
            require.clone()
        ]),
        2,
    )
    .await;
    sys.answer(meld_q, 1, "");
    let n = sys.ran().len();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    let (state, detail) = state_of(&r.settings, "meld");
    assert_eq!(state, SettingState::Pending, "{detail:?}");
    assert!(detail.is_some());
    assert_eq!(state_of(&r.settings, "htop").0, SettingState::Compliant);
    assert!(!installs(&sys, n, &shas[1]), "{:?}", &sys.ran()[n..]);

    // Offline enforcement holds it too.
    let n = sys.ran().len();
    let reps = agent::enforce_offline(&store, &sys, &plugins).unwrap();
    assert_eq!(state_of(&reps, "meld").0, SettingState::Pending);
    assert!(!installs(&sys, n, &shas[1]), "{:?}", &sys.ran()[n..]);

    // `prefer`: without an answer the new app is installed anyway.
    publish(
        json!([app("htop", &shas[0]), app("meld", &shas[1]), prefer]),
        3,
    )
    .await;
    let n = sys.ran().len();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        installs(&sys, n, &shas[1]),
        "{:?} {:?}",
        r.settings,
        &sys.ran()[n..]
    );
    srv.abort();
    let _ = srv.await;
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&blobs);
}

/// The desktop app store: an app the policy offers (`desktop.store_app@1`) is neither downloaded
/// nor installed until the user asks over the local socket; then the next round fetches and
/// installs it, the request ends, and the store shows it installed.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn desktop_app_store_installs_on_request(_: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool_of(connect).await;
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let blobs = std::env::temp_dir().join(format!("mdm-blobs-{}", uuid::Uuid::new_v4()));
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(mdm_content::ContentStore::new(&blobs)),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(mdm_content::ContentStore::new(&blobs)),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Store"})),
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
    let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    agent::enroll(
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
    let pkg = b"!<arch>\ndebian-binary   pretend store package".to_vec();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/content")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(
            header::CONTENT_TYPE,
            "application/vnd.debian.binary-package",
        )
        .body(Body::from(pkg.clone()))
        .unwrap();
    let resp = api.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let b: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let sha = b["sha256"].as_str().unwrap().to_string();
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Store"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "desktop.store_app@1", "id": "htop", "value": {
            "name": "htop", "format": "deb", "package_name": "htop",
            "version": "3.3.0", "mdm": {"sha256": sha}}}]}),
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

    // Offered only: nothing downloaded, nothing installed, compliant.
    sys.answer("dpkg-query", 1, "");
    let plugins = plugins::all();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    assert_eq!(r.settings[0].state, SettingState::Compliant);
    let cached = dir.join("content").join(format!("{sha}.deb"));
    assert!(
        !cached.exists(),
        "offers aren't downloaded before a request"
    );
    assert!(!sys.ran().iter().any(|c| c.contains("apt-get")));
    let local = mdm_agent::local::Local::new(
        store.dir.clone(),
        Default::default(),
        std::sync::Arc::new(FakeSys::new(Platform::Linux)),
    );
    let st = local.status();
    assert_eq!(st.apps.len(), 1);
    assert_eq!(st.apps[0].state, mdm_core::local::StoreState::Available);
    // The full-screen store pages through `store_list`; `brief` status leaves the list out.
    let p = local
        .answer(r#"{"v":1,"op":"store_list","query":"ht","filter":"available","limit":10}"#)
        .store
        .unwrap();
    assert_eq!((p.total, p.counts.all, p.counts.available), (1, 1, 1));
    assert_eq!(p.apps[0].id, "htop");
    assert!(!p.unapproved_allowed);
    let p = local
        .answer(r#"{"v":1,"op":"store_list","query":"vim"}"#)
        .store
        .unwrap();
    assert_eq!(p.total, 0);
    let s = local
        .answer(r#"{"v":1,"op":"status","brief":true}"#)
        .status
        .unwrap();
    assert!(s.enrolled && s.apps.is_empty());
    // Unapproved apps need the policy's permission.
    let e = local
        .answer_remote(
            &serde_json::from_str(r#"{"v":1,"op":"store_catalog"}"#).unwrap(),
            None,
        )
        .await;
    assert_eq!(e.error.unwrap().code, "not_offered");
    // No icon of its own: its category's icon from the set (mdm_core::store_icons).
    let icon = local
        .answer(r#"{"v":1,"op":"store_icon","id":"htop"}"#)
        .icon
        .expect("the category icon");
    assert_eq!(icon.media_type, "image/png");
    // An app the policy doesn't offer has none.
    assert_eq!(
        local
            .answer(r#"{"v":1,"op":"store_icon","id":"vim"}"#)
            .error
            .unwrap()
            .code,
        "not_found"
    );
    // Icons by kind (`kind:<name>`): any known name, nothing for others.
    assert!(local
        .answer(r#"{"v":1,"op":"store_icon","id":"kind:install"}"#)
        .icon
        .is_some());
    assert!(local
        .answer(r#"{"v":1,"op":"store_icon","id":"kind:mail/communication"}"#)
        .icon
        .is_some());
    assert!(local
        .answer(r#"{"v":1,"op":"store_icon","id":"kind:nope"}"#)
        .icon
        .is_none());

    // Asked for: queued; anything the policy doesn't offer is refused.
    let a = local.answer(r#"{"v":1,"op":"install_app","id":"htop"}"#);
    assert!(a.install.unwrap().queued);
    let e = local.answer(r#"{"v":1,"op":"install_app","id":"vim"}"#);
    assert_eq!(e.error.unwrap().code, "not_offered");
    assert_eq!(
        local.status().apps[0].state,
        mdm_core::local::StoreState::Installing
    );

    // The next round downloads and installs it; the request ends.
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(std::fs::read(&cached).unwrap(), pkg);
    let install = format!(
        "env DEBIAN_FRONTEND=noninteractive apt-get install -y -q {}",
        cached.display()
    );
    assert!(sys.ran().contains(&install), "{:?}", sys.ran());
    assert!(mdm_agent::appstore::load(&store.dir).is_empty());

    // Installed: shown as installed, and not reinstalled if removed (it's the user's choice).
    sys.answer("dpkg-query", 0, "install ok installed\t3.3.0-4");
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(
        local.status().apps[0].state,
        mdm_core::local::StoreState::Installed
    );
    sys.answer("dpkg-query", 1, "");
    let n = sys.ran().len();
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(!sys.ran()[n..].iter().any(|c| c.contains("apt-get")));

    // The history (contract §72) has every change, newest first. The first round failed: this
    // system said "not installed" right after apt-get ran.
    let h = local.answer(r#"{"v":1,"op":"store_history"}"#);
    let h = h.history.unwrap_or_else(|| panic!("{:?}", h.error));
    use mdm_core::store::HistoryAction::{Failed, Installed, Removed};
    let got: Vec<_> = h.items.iter().map(|e| (e.action, e.id.as_str())).collect();
    assert_eq!(
        got,
        [(Removed, "htop"), (Installed, "htop"), (Failed, "htop")]
    );
    assert_eq!(h.items[0].version.as_deref(), Some("3.3.0-4"));
    assert!(!h.items[0].required);
    let r = local.answer(r#"{"v":1,"op":"store_history","query":"vim"}"#);
    assert_eq!(r.history.unwrap().total, 0);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&blobs);
}

/// Self-update (agent_release@1): an offline release key in the key manifest, a release signed
/// with it and stored by the server after its checks, the agent verifying it, downloading and
/// hash-checking its package and starting the update script; a rolled-back version is remembered
/// and never tried again.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn self_update_with_a_signed_release(_: PgPoolOptions, connect: PgConnectOptions) {
    let pool = pool_of(connect).await;
    use mdm_core::keys::{signing_kid, KeyRole};
    use sha2::Digest;
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let blobs = std::env::temp_dir().join(format!("mdm-blobs-{}", uuid::Uuid::new_v4()));
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(mdm_content::ContentStore::new(&blobs)),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(mdm_content::ContentStore::new(&blobs)),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;

    // The offline release key: registered by its public half, listed in manifest v2, activated.
    let root = SigningKey::from_bytes(&[7; 32]);
    let release = SigningKey::from_bytes(&[9; 32]);
    let pk = release.verifying_key();
    let pk64 = mdm_core::envelope::b64(pk.as_bytes());
    let kid = signing_kid(KeyRole::Release, 1, pk.as_bytes());
    let wrong = signing_kid(KeyRole::Release, 2, pk.as_bytes());
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/key-manifests/offline-keys",
        Some(json!({"role": "release", "public_key": pk64, "kid": wrong})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a kid for the wrong version is refused: {v}"
    );
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/key-manifests/offline-keys",
        Some(json!({"role": "release", "public_key": pk64, "kid": kid})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, draft) = admin(&api, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let root_kid = m.trust_roots[0].kid.clone();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = admin(
        &api,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/keys/{kid}/activate"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Enroll a Debian-packaged agent.
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux"})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.answer("dpkg-query", 0, "mydm-agent install ok installed");
    agent::enroll(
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

    // The new package, uploaded as an agent release, then the signed release.
    let pkg = mdm_pkginfo::build::deb(
        "mydm-agent",
        "99.0.0",
        match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86" => "i386",
            _ => "amd64",
        },
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/api/v1/agent-releases/desktop?package=deb&arch={}&version=99.0.0",
            mdm_agent::update::package_arch(std::env::consts::ARCH)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(pkg.clone()))
        .unwrap();
    let resp = api.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let sha = hex::encode(sha2::Sha256::digest(&pkg));
    let now = chrono::Utc::now();
    let rel = |version: &str, sha: &str| mdm_core::release::AgentRelease {
        format: mdm_core::release::RELEASE_FORMAT.into(),
        tenant_id: DEFAULT_TENANT_ID,
        version: version.into(),
        issued_at: now,
        expires_at: now + chrono::Duration::days(30),
        packages: vec![mdm_core::release::ReleasePackage {
            flavour: format!("deb-{}", std::env::consts::ARCH),
            sha256: sha.into(),
            size: pkg.len() as u64,
            os: vec![],
        }],
        notes: None,
    };
    let post = |env: Envelope| {
        let api = api.clone();
        async move {
            admin(
                &api,
                Method::POST,
                "/api/v1/agent-releases/signed",
                Some(json!({ "envelope": env })),
            )
            .await
        }
    };
    // Signed by another key under the release kid: refused.
    let forged =
        Envelope::sign(PayloadType::AgentRelease, &kid, &root, &rel("99.0.0", &sha)).unwrap();
    assert_eq!(post(forged).await.0, StatusCode::BAD_REQUEST);
    // A package that was never uploaded: refused.
    let unknown = Envelope::sign(
        PayloadType::AgentRelease,
        &kid,
        &release,
        &rel("99.0.0", &"b".repeat(64)),
    )
    .unwrap();
    assert_eq!(post(unknown).await.0, StatusCode::BAD_REQUEST);
    let good = Envelope::sign(
        PayloadType::AgentRelease,
        &kid,
        &release,
        &rel("99.0.0", &sha),
    )
    .unwrap();
    let (s, v) = post(good).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // The agent verifies, downloads, checks the hash and starts the update script.
    let plugins = plugins::all();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let st = store.load().unwrap().unwrap();
    let p = st.update.pending.clone().expect("update pending");
    assert_eq!(p.to, "99.0.0");
    assert!(
        sys.ran().iter().any(|c| c
            .starts_with("systemd-run --no-block --collect --unit=mydm-agent-update sh ")),
        "{:?}",
        sys.ran()
    );
    let script = sys
        .files
        .lock()
        .unwrap()
        .iter()
        .find(|(k, _)| k.to_string_lossy().ends_with("update.sh"))
        .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        .unwrap();
    assert!(script.contains("dpkg -i"));
    assert_eq!(
        std::fs::read(dir.join("update").join("mydm-agent-99.0.0.deb")).unwrap(),
        pkg
    );
    assert!(
        dir.join("update-health").exists(),
        "a successful round marks the agent healthy"
    );

    // The script rolled back: reported, remembered, not tried again.
    std::fs::write(dir.join("update").join("result"), "rolled-back 99.0.0\n").unwrap();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(
        r.problems.iter().any(|p| p.contains("rolled back")),
        "{:?}",
        r.problems
    );
    let st = store.load().unwrap().unwrap();
    assert!(st.update.pending.is_none());
    assert_eq!(st.update.failed, vec!["99.0.0".to_string()]);
    let n = sys
        .ran()
        .iter()
        .filter(|c| c.contains("mydm-agent-update"))
        .count();
    let mut st2 = st.clone();
    st2.update.checked_at = None;
    store.save(&st2).unwrap();
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert_eq!(
        sys.ran()
            .iter()
            .filter(|c| c.contains("mydm-agent-update"))
            .count(),
        n,
        "not retried"
    );

    // Another version ran the last round (as right after an update): this round asks for the
    // whole policy instead of taking a 304, and the server learns the version at once.
    let device_id = st.device_id;
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.not_modified, "settled before");
    sqlx::query("UPDATE devices SET agent_version = '0.0.1' WHERE id = $1")
        .bind(device_id)
        .execute(&pool)
        .await
        .unwrap();
    let mut old = store.load().unwrap().unwrap();
    assert_eq!(
        old.round_version.as_deref(),
        Some(mdm_agent::net::AGENT_VERSION)
    );
    old.round_version = Some("0.0.1".into());
    old.inventory_hashes.remove("mdm"); // what the older version reported was another section
    store.save(&old).unwrap();
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(!r.not_modified, "the whole policy is asked for");
    let (_, d) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{device_id}"),
        None,
    )
    .await;
    assert_eq!(d["agent_version"], mdm_agent::net::AGENT_VERSION);
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.not_modified, "once only");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&blobs);
}

/// The tray's **Change password…** (`agent_local@1` `change_password`, contract §19): only for
/// an account MyDM sign-in made, the server checks the current password, the local account gets
/// the new one on standard input, a wrong password changes nothing.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn user_changes_their_mydm_password_from_the_tray(
    _: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = pool_of(connect).await;
    use mdm_core::local::{Op, Pin, Request as LocalReq};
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
        Some(json!({"name": "Sign-in"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Sign-in"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "desktop.user_signin@1", "value": {"who": "any_user"}}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (s, u) = admin(
        &api,
        Method::POST,
        "/api/v1/end-users",
        Some(json!({"username": "bob", "display_name": "Bob"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let uid = u["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/end-users/{uid}/password"),
        Some(json!({"password": "bobs-password-1", "must_change": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = std::sync::Arc::new(FakeSys::new(Platform::Linux));
    // No account of that name exists yet (the fake answers every other command with success).
    sys.answer("id -u", 1, "");
    agent::enroll(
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
    agent::round(&store, sys.as_ref(), &plugins::all())
        .await
        .unwrap();
    let local = mdm_agent::local::Local::new(
        dir.clone(),
        std::sync::Arc::new(tokio::sync::Notify::new()),
        sys.clone(),
    );
    let change = |old: &str, new: &str| {
        let mut r = LocalReq::new(1, Op::ChangePassword);
        r.password = Some(Pin(old.into()));
        r.new_password = Some(Pin(new.into()));
        r
    };
    // Before sign-in made an account, no OS account may change a MyDM password here.
    let r = local
        .change_password(
            &change("bobs-password-1", "bobs-password-2"),
            Some("bob".into()),
        )
        .await;
    assert_eq!(r.error.unwrap().code, "not_allowed");

    let r = mdm_agent::signin::answer(
        &store,
        sys.as_ref(),
        r#"{"v":1,"op":"signin","username":"bob","password":"bobs-password-1"}"#,
    )
    .await;
    assert_eq!(r.result, mdm_core::user_signin::LocalResult::Ok, "{r:?}");
    let account = r.account.unwrap();
    sys.inputs.lock().unwrap().clear();

    // Another OS account (not made by MyDM): the system's own settings, nothing sent.
    let r = local
        .change_password(&change("x", "bobs-password-2"), Some("root".into()))
        .await;
    assert_eq!(r.error.unwrap().code, "not_allowed");
    // Wrong current password: refused by the server, the local account untouched.
    let r = local
        .change_password(
            &change("wrong-one", "bobs-password-2"),
            Some(account.clone()),
        )
        .await;
    assert_eq!(
        r.error.unwrap().code,
        "bad_credentials",
        "{:?}",
        r.password_changed
    );
    assert!(sys.inputs.lock().unwrap().is_empty());
    // The right one: server and local account both get the new password.
    let r = local
        .change_password(
            &change("bobs-password-1", "bobs-password-2"),
            Some(account.clone()),
        )
        .await;
    assert_eq!(r.password_changed, Some(true), "{:?}", r.error);
    let inputs = sys.inputs.lock().unwrap().clone();
    let (cmd, input) = inputs.last().unwrap();
    assert!(cmd.starts_with("chpasswd"), "{cmd}");
    assert_eq!(input, format!("{account}:bobs-password-2\n").as_bytes());
    assert!(!sys.ran().join("\n").contains("bobs-password"));
    // The server takes the new password from now on, and the old one no more.
    let r = local
        .change_password(
            &change("bobs-password-1", "bobs-password-3"),
            Some(account.clone()),
        )
        .await;
    assert_eq!(r.error.unwrap().code, "bad_credentials");
    let r = local
        .change_password(&change("bobs-password-2", "bobs-password-3"), Some(account))
        .await;
    assert_eq!(r.password_changed, Some(true), "{:?}", r.error);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Work account (contract §23.8): the sign-in screen asks the agent for a broker request, the
/// person approves on their phone, the agent hands in the ticket by itself and creates the
/// account with the password picked on the screen. The password never reaches the server.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn work_account_signs_in_through_the_broker(_: PgPoolOptions, connect: PgConnectOptions) {
    use mdm_core::user_signin::LocalResult;
    let pool = pool_of(connect).await;
    mdm_agent::net::install_crypto();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_signin_url("https://mdm.lan/"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, device).await.unwrap() });
    signing(&api).await;
    let (_, g) = admin(
        &api,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Work accounts"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Work accounts"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [{"type": "desktop.user_signin@1",
            "value": {"work_account": true, "mydm_password": false}}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (_, t) = admin(
        &api,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": "linux", "device_group_id": gid})),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("mdm-agent-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = FakeSys::new(Platform::Linux);
    sys.answer("id -u", 1, "");
    agent::enroll(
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
    agent::round(&store, &sys, &plugins::all()).await.unwrap();
    let ask = |line: String| {
        let (store, sys) = (&store, &sys);
        async move { mdm_agent::signin::answer(store, sys, &line).await }
    };

    // The tile shows for the work account only: the MyDM password is off.
    let r = ask(r#"{"v":1,"op":"status"}"#.into()).await;
    assert_eq!(r.result, LocalResult::Status, "{r:?}");
    assert!(r.work_account && !r.enabled);
    let r = ask(r#"{"v":1,"op":"signin","username":"x","password":"y"}"#.into()).await;
    assert_eq!(r.result, LocalResult::NotEnabled);

    // A request to show; polling waits until the person decides.
    let r = ask(r#"{"v":1,"op":"signin_request"}"#.into()).await;
    assert_eq!(r.result, LocalResult::Waiting, "{r:?}");
    let shown = r.broker.unwrap();
    assert_eq!(shown.url, format!("https://mdm.lan/s/{}", shown.code));
    let poll = format!(
        r#"{{"v":1,"op":"signin_poll","request_id":"{}"}}"#,
        shown.request_id
    );
    assert_eq!(ask(poll.clone()).await.result, LocalResult::Waiting);
    let complete = |pw: &str| {
        format!(
            r#"{{"v":1,"op":"signin_complete","request_id":"{}","new_password":"{pw}"}}"#,
            shown.request_id
        )
    };
    assert_eq!(
        ask(complete("a-long-local-password")).await.result,
        LocalResult::Expired,
        "nothing to complete before the approval"
    );
    let other = format!(
        r#"{{"v":1,"op":"signin_poll","request_id":"{}"}}"#,
        uuid::Uuid::now_v7()
    );
    assert_eq!(ask(other).await.result, LocalResult::Expired, "not ours");

    // Ana approves at the identity provider (the broker's page is tested in mdm-device); the
    // server makes the ticket at the next poll and hands it to the agent once.
    sqlx::query(
        "UPDATE signin_requests SET status = 'approved', idp_subject = 'sub-ana',
                display_name = 'Ana Lee', upn = 'ana@example.test', decided_at = now()
          WHERE id = $1",
    )
    .bind(shown.request_id)
    .execute(&pool)
    .await
    .unwrap();
    let r = ask(poll.clone()).await;
    assert_eq!(r.result, LocalResult::Approved, "{r:?}");
    assert_eq!(r.account.as_deref(), Some("ana"));
    assert_eq!(r.display_name.as_deref(), Some("Ana Lee"));
    let min = r.password_min_length.unwrap();
    // Asking again keeps the approval (the ticket is used once, by the agent).
    assert_eq!(ask(poll.clone()).await.result, LocalResult::Approved);

    // Too short a password is refused before anything is made.
    let r = ask(complete("short")).await;
    assert_eq!(r.result, LocalResult::PasswordRejected, "{r:?}");
    assert_eq!(r.password_min_length, Some(min));
    assert!(sys.inputs.lock().unwrap().is_empty());

    let r = ask(complete("a-long-local-password")).await;
    assert_eq!(r.result, LocalResult::Ok, "{r:?}");
    assert_eq!(r.account.as_deref(), Some("ana"));
    let inputs = sys.inputs.lock().unwrap().clone();
    let (cmd, input) = inputs.last().unwrap();
    assert!(cmd.starts_with("chpasswd"), "{cmd}");
    assert_eq!(input, b"ana:a-long-local-password\n");
    assert!(!sys.ran().join("\n").contains("a-long-local-password"));
    let made = mdm_agent::signin::load_accounts(&dir);
    assert_eq!(made.len(), 1);
    assert!(made[0].work_account);
    assert_eq!(made[0].username, "ana@example.test");
    // The server knows Ana as the device's user and never saw the password.
    let primary: Option<uuid::Uuid> = sqlx::query_scalar("SELECT primary_user_id FROM devices")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(primary, Some(made[0].end_user_id));
    let logged: Vec<Value> = sqlx::query_scalar("SELECT detail FROM audit_log")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(!format!("{logged:?}").contains("a-long-local-password"));

    // Done: the approval is used, and with one account the tile steps aside.
    assert_eq!(
        ask(complete("a-long-local-password")).await.result,
        LocalResult::Expired
    );
    let r = ask(r#"{"v":1,"op":"status"}"#.into()).await;
    assert_eq!(r.result, LocalResult::NotEnabled);
    let _ = std::fs::remove_dir_all(&dir);
}
