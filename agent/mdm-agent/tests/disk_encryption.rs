// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Disk encryption and the startup PIN end to end (docs/contracts/v1.md §22): the Windows agent
//! against the real server code, with WMI answered by FakeSys. An unencrypted system drive gets
//! its recovery key escrowed and added first, then the TPM protector, then encryption; the user is
//! asked for a startup PIN through the local socket, which reaches the OS on standard input only;
//! the setting turns compliant once the TPM + PIN unlock is there. Also: an agent without the
//! setting's plugin reports it unsupported, which counts as compliant (AGENTS.md rule 5).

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
use mdm_core::policy::SettingState;
use mdm_core::vault::{self, RotateReason};
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::sync::Arc;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const PS: &str = "powershell.exe -NoProfile -NonInteractive -Command ";
const OS_VOL: &str = "6a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b";
const K1: &str = "{1A2B3C4D-0000-4E5F-9A8B-000000000001}";
const TPM: &str = "{2A2B3C4D-0000-4E5F-9A8B-000000000002}";
const TPM_PIN: &str = "{3A2B3C4D-0000-4E5F-9A8B-000000000003}";

async fn call(
    app: &Router,
    token: &str,
    m: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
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

/// What WMI shows: the system drive C: with these protectors (id, WMI type), and the TPM.
fn wmi(sys: &FakeSys, conversion: i64, protectors: &[(&str, i64)]) {
    let p: Vec<Value> = protectors
        .iter()
        .map(|(id, t)| json!({"id": id, "type": t}))
        .collect();
    let vol = json!({"id": format!(r"\\?\Volume{{{OS_VOL}}}\"), "mount": "C:", "type": 0,
                     "conversion": conversion, "protectors": p});
    sys.answer(
        &format!("{PS}$op = 'dlist'"),
        0,
        &json!({"tpm_ready": true, "volumes": [vol]}).to_string(),
    );
    // The recovery-key list the vault round reads.
    let rec: Vec<&str> = protectors
        .iter()
        .filter(|(_, t)| *t == 3)
        .map(|(id, _)| *id)
        .collect();
    sys.answer(
        &format!("{PS}$op = 'list'"),
        0,
        &json!([{"id": format!(r"\\?\Volume{{{OS_VOL}}}\"), "mount": "C:", "type": 0,
                 "conversion": conversion, "recovery": rec}])
        .to_string(),
    );
}

fn ops(sys: &FakeSys) -> Vec<String> {
    sys.ran()
        .iter()
        .filter_map(|c| {
            let i = c.find("$op = '")? + 7;
            Some(c[i..].split('\'').next()?.to_string())
        })
        .filter(|o| !matches!(o.as_str(), "dlist" | "list"))
        .collect()
}

/// Whether a tool was given anything in its environment besides its language, which is how
/// secrets reach systemd-cryptenroll.
fn enrolled(sys: &FakeSys) -> bool {
    let envs = sys.envs.lock().unwrap();
    envs.iter().any(|(l, env)| {
        l.contains("cryptenroll") || env.iter().any(|(k, _)| k != "LC_ALL" && k != "LANG")
    })
}

fn setting_state(r: &agent::Round, t: &str) -> SettingState {
    r.settings
        .iter()
        .find(|s| s.setting_type.starts_with(t))
        .map(|s| s.state)
        .unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn disk_encryption_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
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
    let dir = std::env::temp_dir().join(format!("mdm-diskenc-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = Arc::new(FakeSys::new(Platform::Windows));
    wmi(&sys, 0, &[]);
    sys.answer(&format!("{PS}$op = 'add'"), 0, &format!("{K1}\r\n"));
    let st = agent::enroll(
        &store,
        sys.as_ref(),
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
    let acc = format!("bitlocker:{OS_VOL}");

    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Encryption"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "mdm.disk_encryption@1", "id": "enc",
            "value": {"startup_unlock": "tpm_pin", "min_pin_length": 6}}]}),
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

    // 1. Round one: not encrypted yet (pending); the recovery key is made, escrowed and added;
    //    encryption waits until WMI shows the escrowed key on the drive.
    let r = agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    assert_eq!(
        setting_state(&r, "mdm.disk_encryption"),
        SettingState::Pending
    );
    assert_eq!(r.rotated, vec![(acc.clone(), 1, RotateReason::Initial)]);
    let added = sys.inputs.lock().unwrap().clone();
    let recovery = String::from_utf8(added[0].1.clone()).unwrap();
    assert!(vault::valid_recovery_password(recovery.trim()));
    assert!(
        !ops(&sys).contains(&"encrypt".to_string()),
        "never encrypted before the key is stored and on the drive: {:?}",
        ops(&sys)
    );

    // 2. WMI now lists the escrowed key: TPM protector, then encryption.
    wmi(&sys, 0, &[(K1, 3)]);
    let r = agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    let o = ops(&sys);
    let (tpm, enc) = (
        o.iter().position(|x| x == "tpm").expect("TPM added"),
        o.iter().position(|x| x == "encrypt").expect("encrypted"),
    );
    assert!(tpm < enc, "{o:?}");
    assert!(sys
        .ran()
        .iter()
        .any(|c| c.contains("EncryptionMethod = [uint32]7; EncryptionFlags = [uint32]1")));
    assert!(
        r.problems.iter().all(|p| !p.contains("disk encryption")),
        "{:?}",
        r.problems
    );

    // 3. Encrypting with the TPM alone: the user is asked for a PIN through the local socket.
    wmi(&sys, 2, &[(K1, 3), (TPM, 1)]);
    let r = agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    assert_eq!(
        setting_state(&r, "mdm.disk_encryption"),
        SettingState::Pending
    );
    let local = mdm_agent::local::Local::new(store.dir.clone(), Default::default(), sys.clone());
    let status = local.status();
    let need = status.startup_pin.expect("PIN asked for");
    assert_eq!(need.min_length, 6);
    // A bad PIN is refused; a good one replaces the TPM protector, on standard input only.
    let e = local.answer(r#"{"v":1,"op":"set_startup_pin","pin":"123"}"#);
    assert_eq!(e.error.unwrap().code, "refused");
    let ok = local.answer(r#"{"v":1,"op":"set_startup_pin","pin":"482913"}"#);
    assert_eq!(ok.startup_pin_set, Some(true), "{:?}", ok.error);
    assert!(
        !sys.ran().join("\n").contains("482913"),
        "PIN on a command line"
    );
    let inputs = sys.inputs.lock().unwrap().clone();
    let last = inputs.last().unwrap();
    assert!(last.0.contains("ProtectKeyWithTPMAndPIN"));
    assert_eq!(last.1, b"482913\r\n");
    assert!(sys
        .ran()
        .iter()
        .any(|c| c.contains("$op = 'delprot'") && c.contains(TPM)));
    let state_file = std::fs::read_to_string(store.state_path()).unwrap();
    assert!(!state_file.contains("482913"), "the PIN is never stored");

    // 4. Next round: TPM + PIN present, fully encrypted: compliant, nothing asked any more.
    wmi(&sys, 1, &[(K1, 3), (TPM_PIN, 4)]);
    let r = agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    assert_eq!(
        setting_state(&r, "mdm.disk_encryption"),
        SettingState::Compliant
    );
    assert!(local.status().startup_pin.is_none());
    let e = local.answer(r#"{"v":1,"op":"set_startup_pin","pin":"482913"}"#);
    assert_eq!(e.error.unwrap().code, "refused", "no PIN needed now");

    // 5. The server holds the report and the recovery key (with its key ID); never the PIN.
    let (_, reps) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/reports"),
        None,
    )
    .await;
    assert!(reps.to_string().contains("mdm.disk_encryption@1"), "{reps}");
    let (_, c) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/credentials"),
        None,
    )
    .await;
    assert!(c.to_string().contains(K1), "{c}");
    let (_, audit) = admin(&api, Method::GET, "/api/v1/audit?limit=200", None).await;
    assert!(!audit.to_string().contains("482913"));
    std::fs::remove_dir_all(&dir).ok();
}

/// Linux (LUKS2 root): the user gives the drive's passphrase and a PIN through the local
/// socket; the next round escrows a recovery key first and adds it as a key slot, then enrols
/// the TPM with the PIN. Secrets reach the tools only in their environment.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn linux_tpm_enrolment_end_to_end(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    const UUID: &str = "8b0f0c0a-1111-4222-8333-444455556666";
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
        Some(json!({"name": "Linux"})),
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
    let dir = std::env::temp_dir().join(format!("mdm-luks-test-{}", uuid::Uuid::new_v4()));
    let store = Store::new(&dir);
    let sys = Arc::new(FakeSys::new(Platform::Linux));
    sys.answer(
        "lsblk",
        0,
        &format!(
            r#"{{"blockdevices":[{{"name":"/dev/mapper/root","type":"crypt","fstype":"ext4","mountpoint":"/","uuid":null,"children":[
            {{"name":"/dev/sda3","type":"part","fstype":"crypto_LUKS","mountpoint":null,"uuid":"{UUID}"}}]}}]}}"#
        ),
    );
    sys.answer(
        "cryptsetup luksDump --dump-json-metadata /dev/sda3",
        0,
        r#"{"keyslots":{"0":{}},"tokens":{}}"#,
    );
    sys.answer(
        "systemd-cryptenroll /dev/sda3 --password",
        0,
        "New password enrolled as key slot 1.",
    );
    sys.put("/sys/class/tpm/tpm0/tpm_version_major", "2\n");
    sys.put("/usr/bin/systemd-cryptenroll", "");
    sys.put("/usr/bin/dracut", "");
    sys.put("/usr/bin/tpm2", "");
    sys.put("/etc/crypttab", &format!("root UUID={UUID} none luks\n"));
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
    let dev = st.device_id;
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "LUKS"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(
            json!({"settings": [{"type": "mdm.disk_encryption@1", "id": "enc",
            "value": {"startup_unlock": "tpm_pin"}}]}),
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

    // 1. Nothing can change without the user's passphrase: the tray is asked for it and a PIN.
    let r = agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    assert_eq!(
        setting_state(&r, "mdm.disk_encryption"),
        SettingState::Pending
    );
    assert!(!enrolled(&sys), "nothing enrolled yet");
    let local = mdm_agent::local::Local::new(store.dir.clone(), Default::default(), sys.clone());
    let need = local.status().startup_pin.expect("asked");
    assert!(need.passphrase && need.pin);

    // 2. The user answers; the next round escrows, adds the key slot, enrols the TPM + PIN.
    let ok =
        local.answer(r#"{"v":1,"op":"set_startup_pin","pin":"482913","passphrase":"lab pass"}"#);
    assert_eq!(ok.startup_pin_set, Some(true), "{:?}", ok.error);
    let r = agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    let acc = format!("luks:{UUID}");
    assert!(
        r.rotated.iter().any(|(a, n, _)| *a == acc && *n == 1),
        "{:?} {:?}",
        r.rotated,
        r.problems
    );
    let envs = sys.envs.lock().unwrap().clone();
    let add = envs
        .iter()
        .find(|(l, _)| l.ends_with("--password"))
        .expect("recovery key added");
    let key = add
        .1
        .iter()
        .find(|(k, _)| k == "NEWPASSWORD")
        .unwrap()
        .1
        .clone();
    assert!(vault::valid_luks_recovery_key(&key), "{key}");
    let tpm = envs
        .iter()
        .find(|(l, _)| l.contains("--tpm2-device=auto"))
        .expect("TPM enrolled");
    assert!(tpm.1.contains(&("NEWPIN".into(), "482913".into())));
    let ran = sys.ran().join("\n");
    assert!(!ran.contains("482913") && !ran.contains("lab pass") && !ran.contains(&key));
    let (_, c) = admin(
        &api,
        Method::GET,
        &format!("/api/v1/devices/{dev}/credentials"),
        None,
    )
    .await;
    let a = c["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["account"] == acc)
        .cloned()
        .unwrap();
    assert_eq!(a["current_counter"], 1, "{c}");
    assert_eq!(a["label"], "/", "{c}");
    assert!(!c.to_string().contains(&key));

    // 3. The TPM + PIN is in place (slot 2) and the recovery key in slot 1. After "Rotate now"
    //    the vault needs the passphrase again; the tray asks for it alone, without a new PIN.
    sys.answer(
        "cryptsetup luksDump --dump-json-metadata /dev/sda3",
        0,
        r#"{"keyslots":{"0":{},"1":{},"2":{}},"tokens":{"0":{"type":"systemd-tpm2","tpm2-pin":true,"keyslots":["2"]}}}"#,
    );
    let r = agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    assert_eq!(
        setting_state(&r, "mdm.disk_encryption"),
        SettingState::Compliant,
        "{:?}",
        r.problems
    );
    assert!(local.status().startup_pin.is_none(), "nothing to ask");
    let (s, _) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/devices/{dev}/credentials/{acc}/rotate"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    sys.envs.lock().unwrap().clear();
    let r = agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    assert!(
        r.problems.iter().any(|p| p.contains("passphrase")),
        "{:?}",
        r.problems
    );
    assert!(!enrolled(&sys), "nothing changed");
    let need = local.status().startup_pin.expect("asked again");
    assert!(need.passphrase && !need.pin, "{need:?}");
    sys.answer(
        "systemd-cryptenroll /dev/sda3 --password",
        0,
        "New password enrolled as key slot 3.",
    );
    let ok = local.answer(r#"{"v":1,"op":"set_startup_pin","passphrase":"lab pass"}"#);
    assert_eq!(ok.startup_pin_set, Some(true), "{:?}", ok.error);
    let r = agent::round(&store, sys.as_ref(), &plugins).await.unwrap();
    assert!(
        r.rotated.iter().any(|(a, n, _)| *a == acc && *n == 2),
        "{:?} {:?}",
        r.rotated,
        r.problems
    );
    let envs = sys.envs.lock().unwrap().clone();
    assert!(envs.iter().any(|(l, _)| l.ends_with("--password")));
    assert!(
        envs.iter().any(|(l, _)| l.ends_with("--wipe-slot=1")),
        "old recovery key removed: {envs:?}"
    );
    assert!(
        !envs.iter().any(|(l, _)| l.contains("--tpm2-device")),
        "TPM left alone"
    );
    assert!(local.status().startup_pin.is_none());
    std::fs::remove_dir_all(&dir).ok();
}

/// An agent without the plugin (an older release) reports the setting unsupported, which the
/// device's compliance counts as fine (AGENTS.md rule 5).
#[test]
fn agents_without_the_plugin_stay_compliant() {
    let all = plugins::all();
    let older: Vec<_> = all
        .into_iter()
        .filter(|p| p.name() != "mdm.disk_encryption")
        .collect();
    let setting: mdm_core::policy::Setting = serde_json::from_value(
        json!({"type": "mdm.disk_encryption@1", "id": "enc", "value": {"startup_unlock": "tpm_pin"}}),
    )
    .unwrap();
    let merged = mdm_core::policy::MergedPolicy {
        settings: vec![mdm_core::policy::MergedSetting {
            setting,
            policy_id: uuid::Uuid::nil(),
            policy_version: 1,
            priority: 0,
        }],
        overridden: vec![],
    };
    let sys = FakeSys::new(Platform::Windows);
    let mut applied = Default::default();
    let reports = plugins::apply_all(&older, &sys, &merged, &mut applied);
    assert_eq!(reports[0].state, SettingState::Unsupported);
    let status: Vec<mdm_core::local::SettingStatus> = reports
        .iter()
        .map(|s| mdm_core::local::SettingStatus {
            setting_type: s.setting_type.clone(),
            id: s.id.clone(),
            state: s.state,
            detail: None,
            name: None,
            app: None,
        })
        .collect();
    assert_eq!(
        mdm_core::local::compliance_of(true, &status, true),
        mdm_core::local::Compliance::Compliant
    );
}
