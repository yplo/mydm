// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The Ask IT tile in the Windows administrator prompt end to end (`desktop.temporary_admin@1`
//! `uac_tile`, docs/contracts/v1.md §18): the agent (FakeSys Windows, with an Administrators
//! group it keeps in memory) against the real server code. The policy turns the tile on and the
//! agent registers it; ann asks from a prompt for `setup tool.exe /S`; the request reaches the
//! console with the program Windows named, marked as coming from the prompt; an approval without
//! the program's digest is refused; with it, the signed grant adds ann to Administrators and the
//! agent starts the program once, as ann, elevated, in her session; a second prompt during the
//! grant starts at once and is recorded; the tile goes when the setting does. Every step is in
//! the audit log.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::admin_access::{self as aa, Caller, PromptCaller};
use mdm_agent::sys::{FakeSys, Output, RegValue, Sys};
use mdm_agent::{agent, plugins, state::Store};
use mdm_core::admin_access::{Account, GrantState};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::policy::SettingState;
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::io;
use std::path::Path;
use std::sync::Mutex;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const ANN: &str = "S-1-5-21-1-2-3-1001";
const SETUP: &str = r"C:\Users\ann\Downloads\setup tool.exe";
const MMC: &str = r"C:\Windows\System32\mmc.exe";

/// Windows with an Administrators group in memory: the agent's PowerShell adds and removes by
/// SID; only its members get an elevated token.
struct WinSys {
    inner: FakeSys,
    admins: Mutex<Vec<String>>,
}

impl WinSys {
    fn member(&self, sid: &str) -> bool {
        self.admins.lock().unwrap().iter().any(|s| s == sid)
    }
}

impl Sys for WinSys {
    fn platform(&self) -> Platform {
        Platform::Windows
    }
    fn read(&self, p: &Path) -> io::Result<Option<Vec<u8>>> {
        self.inner.read(p)
    }
    fn write(&self, p: &Path, d: &[u8], m: u32) -> io::Result<()> {
        self.inner.write(p, d, m)
    }
    fn remove(&self, p: &Path) -> io::Result<()> {
        self.inner.remove(p)
    }
    fn list_dir(&self, p: &Path) -> io::Result<Vec<String>> {
        self.inner.list_dir(p)
    }
    fn exists(&self, p: &Path) -> bool {
        self.inner.exists(p)
    }
    fn run(&self, program: &str, args: &[&str]) -> io::Result<Output> {
        let script = args.last().copied().unwrap_or("");
        let mut out = String::new();
        if let Some(i) = script.find(".Add('WinNT://") {
            let sid: String = script[i + 14..]
                .chars()
                .take_while(|c| *c != '\'')
                .collect();
            self.admins.lock().unwrap().push(sid);
        } else if let Some(i) = script.find(".Remove('WinNT://") {
            let sid: String = script[i + 17..]
                .chars()
                .take_while(|c| *c != '\'')
                .collect();
            self.admins.lock().unwrap().retain(|s| *s != sid);
        } else if script.contains("Invoke('Members')") {
            out = self.admins.lock().unwrap().join("\n");
        } else {
            return self.inner.run(program, args);
        }
        Ok(Output {
            code: 0,
            stdout: out,
            stderr: String::new(),
        })
    }
    fn run_input(&self, p: &str, a: &[&str], _: &[u8]) -> io::Result<Output> {
        self.run(p, a)
    }
    fn reg_get(&self, k: &str, n: &str) -> io::Result<Option<RegValue>> {
        self.inner.reg_get(k, n)
    }
    fn reg_set(&self, k: &str, n: &str, v: &RegValue) -> io::Result<()> {
        self.inner.reg_set(k, n, v)
    }
    fn reg_delete(&self, k: &str, n: &str) -> io::Result<()> {
        self.inner.reg_delete(k, n)
    }
    fn reg_key_exists(&self, k: &str) -> io::Result<bool> {
        self.inner.reg_key_exists(k)
    }
    fn prompt_program(&self, pid: u32) -> io::Result<Vec<String>> {
        self.inner.prompt_program(pid)
    }
    fn start_elevated(
        &self,
        sid: &str,
        session: u32,
        argv: &[String],
        cwd: Option<&str>,
    ) -> io::Result<u32> {
        if !self.member(sid) {
            return Err(io::Error::other("not an administrator: no elevated token"));
        }
        self.inner.start_elevated(sid, session, argv, cwd)
    }
}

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

/// ann, at the administrator prompt `consent_pid` in session 2.
fn ann_at(consent_pid: u32) -> Caller {
    Caller {
        account: Account {
            id: ANN.into(),
            name: r"PC1\ann".into(),
        },
        groups: vec!["S-1-5-32-545".into()],
        prompt: Some(PromptCaller {
            consent_pid,
            session: 2,
        }),
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn ask_it_tile_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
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
        Some(json!({"name": "Windows laptops"})),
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
    let dir = std::env::temp_dir().join(format!("mdm-uac-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = WinSys {
        inner: FakeSys::new(Platform::Windows),
        admins: Mutex::new(vec!["S-1-5-21-1-2-3-500".into()]),
    };
    sys.inner.put(SETUP, "setup v1");
    sys.inner.put(MMC, "mmc");
    sys.inner.put(&aa::provider_dll(), "dll");
    sys.inner
        .prompts
        .lock()
        .unwrap()
        .insert(77, vec![SETUP.into(), "/S".into()]);
    sys.inner
        .prompts
        .lock()
        .unwrap()
        .insert(78, vec![MMC.into(), "compmgmt.msc".into()]);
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

    // Policy: the tile on, a reason required.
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
            "value": {"uac_tile": true, "require_reason": true}}]}),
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
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    let s = r
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.temporary_admin@1")
        .unwrap();
    assert!(
        matches!(s.state, SettingState::Applied | SettingState::Compliant),
        "{s:?}"
    );
    let provider = format!(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{}",
        aa::PROVIDER_CLSID
    );
    assert!(sys.reg_key_exists(&provider).unwrap(), "tile registered");

    let setting = || {
        let st = store.load().unwrap().unwrap();
        aa::setting(&agent::held_merged(&st, Platform::Windows))
    };
    let s1 = setting().unwrap();

    // 1. The tile asks the agent what the prompt is for; ann asks with a reason.
    let me = aa::status(&dir, &sys, Some(&ann_at(77)), Some(&s1), true);
    assert!(me.uac_tile && me.available, "{me:?}");
    assert_eq!(
        me.prompt_program.unwrap(),
        vec![SETUP.to_string(), "/S".into()]
    );
    let a = aa::prompt_request(
        &dir,
        &sys,
        Some(&ann_at(77)),
        Some(&s1),
        true,
        Some(30),
        Some("install the label printer"),
        Utc::now(),
    )
    .unwrap();
    let rid = a.current.unwrap().request_id.to_string();
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let r = list.iter().find(|r| r["id"] == rid.as_str()).unwrap();
    assert_eq!(r["status"], "pending");
    assert_eq!(r["command"]["via"], "uac_prompt");
    assert_eq!(r["command"]["argv"], json!([SETUP, "/S"]));
    assert_eq!(
        r["command"]["program_sha256"],
        mdm_core::secrets::sha256_hex(b"setup v1")
    );
    let digest = r["command_digest"].as_str().unwrap().to_string();

    // 2. Approving without the program's digest is refused; with it, granted and started once.
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid}/approve"),
        Some(json!({"minutes": 30})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/admin-access/{rid}/approve"),
        Some(json!({"minutes": 30, "command_digest": digest})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(sys.member(ANN), "ann is in Administrators");
    aa::launch_due(&dir, &sys, false);
    aa::launch_due(&dir, &sys, false);
    assert_eq!(
        sys.inner.elevated.lock().unwrap().clone(),
        vec![(ANN.to_string(), 2, vec![SETUP.to_string(), "/S".into()])]
    );
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let r = list.iter().find(|r| r["id"] == rid.as_str()).unwrap();
    assert_eq!(r["status"], "granted");
    assert_eq!(r["command"]["state"], "done", "{r}");

    // 3. Another prompt during the grant: started at once, recorded on the request.
    let a = aa::prompt_request(
        &dir,
        &sys,
        Some(&ann_at(78)),
        Some(&s1),
        true,
        None,
        None,
        Utc::now(),
    )
    .unwrap();
    assert_eq!(a.current.unwrap().state, GrantState::Granted);
    aa::launch_due(&dir, &sys, false);
    assert_eq!(sys.inner.elevated.lock().unwrap().len(), 2);
    agent::round(&store, &sys, &plugins).await.unwrap();
    let list = requests(&api, dev).await;
    let r = list.iter().find(|r| r["id"] == rid.as_str()).unwrap();
    let l = &r["launches"][0];
    assert_eq!(l["argv"], json!([MMC, "compmgmt.msc"]), "{r}");
    assert_eq!(l["state"], "done");

    // 4. ann gives the rights back; the setting goes and the tile with it.
    aa::end(&dir, &sys, Some(&ann_at(78)), Some(&s1), true, Utc::now()).unwrap();
    assert!(!sys.member(ANN));
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "mdm.agent_config@1", "id": "default",
            "value": {"poll_interval_secs": 60}}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    admin(
        &api,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 2, "priority": 10}]})),
    )
    .await;
    agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(sys
        .inner
        .ran()
        .iter()
        .any(|l| l.contains("reg.exe delete") && l.contains("Credential Providers")));

    // The audit log has every step, with the program and where it came from.
    let (_, a) = admin(&api, Method::GET, "/api/v1/audit?limit=500", None).await;
    assert_eq!(a["chain_ok"], true);
    let items = a["items"].as_array().unwrap();
    let actions: Vec<&str> = items
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for want in [
        "admin_access.requested",
        "admin_access.command_queued",
        "admin_access.approved",
        "admin_access.granted",
        "admin_access.command_ran",
        "admin_access.launch_started",
        "admin_access.removed",
    ] {
        assert!(actions.contains(&want), "{want} missing: {actions:?}");
    }
    let ran = items
        .iter()
        .find(|e| e["action"] == "admin_access.command_ran")
        .unwrap();
    assert_eq!(ran["detail"]["via"], "uac_prompt", "{ran}");
    let _ = std::fs::remove_dir_all(&dir);
}
