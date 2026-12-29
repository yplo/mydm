// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A reinstall that starts the computer from the network once (`network_boot_once`): asked for
//! only where the agent reported it can, sent as a signed command, taken back when the reinstall
//! is cancelled, and never left waiting for a computer that got to the boot menu by itself.

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{b64, Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::net::SocketAddr;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn raw(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, String) {
    let mut r = Request::builder().method(m).uri(uri);
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let mut r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    };
    let from: SocketAddr = "192.168.50.10:40000".parse().unwrap();
    r.extensions_mut().insert(ConnectInfo(from));
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, String::from_utf8_lossy(&b).into_owned())
}

struct Lab {
    api: Router,
    dev: Router,
    profile: String,
}

impl Lab {
    async fn admin(&self, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let (s, t) = raw(&self.api, m, uri, Some(ADMIN), body).await;
        (s, serde_json::from_str(&t).unwrap_or(Value::Null))
    }
    async fn post(&self, uri: &str, body: Value) -> Value {
        let (s, v) = self.admin(Method::POST, uri, Some(body)).await;
        assert!(s.is_success(), "{uri}: {s} {v}");
        v
    }
}

async fn lab(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-netstart-{}", uuid::Uuid::now_v7()));
    let store = mdm_content::ContentStore::new(&dir);
    let files = [
        ("vmlinuz", b"KERNEL".as_slice()),
        ("initrd", b"INITRD".as_slice()),
    ];
    let iso = mdm_netboot::iso::testing::build_iso("casper", &files);
    let stored = store.put_bytes(&iso, 1 << 30).await.unwrap();
    mdm_db::apps::register_blob(
        &mut pool.acquire().await.unwrap(),
        DEFAULT_TENANT_ID,
        &stored.sha256,
        stored.size as i64,
        "application/x-iso9660-image",
        Some("ubuntu.iso"),
        "test",
    )
    .await
    .unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_content(store.clone())
            .with_kek(kek.clone()),
    );
    let dev = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(store)
            .with_boot(mdm_device::boot::BootConfig {
                base_url: "http://mdm.lan:8081".into(),
                base_url6: None,
                tenant_id: DEFAULT_TENANT_ID,
                upstream: false,
                bootstrap_url: "http://mdm.lan:8081".into(),
                server_url: "https://mdm.lan:8443".into(),
                ca_sha256: Some("ab".repeat(32)),
                loader_dir: None,
            }),
    );
    let mut l = Lab {
        api,
        dev,
        profile: String::new(),
    };
    // Signing keys.
    let root = SigningKey::from_bytes(&[9; 32]);
    let v = l
        .post(
            "/api/v1/key-manifests/trust-roots",
            json!({"public_key": b64(root.verifying_key().as_bytes())}),
        )
        .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let k = l.post("/api/v1/keys", json!({ "role": role })).await;
        kids.push(k["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = l
        .admin(Method::GET, "/api/v1/key-manifests/draft", None)
        .await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    l.post("/api/v1/key-manifests", json!({ "envelope": env }))
        .await;
    for kid in kids {
        l.post(&format!("/api/v1/keys/{kid}/activate"), json!({}))
            .await;
    }
    // A boot profile.
    let img = l
        .post(
            "/api/v1/boot/images",
            json!({"name": "Ubuntu 24.04", "os_family": "ubuntu", "version": "24.04", "sha256": stored.sha256}),
        )
        .await;
    let g = l
        .post("/api/v1/device-groups", json!({"name": "Lab PCs"}))
        .await;
    let p = l
        .post(
            "/api/v1/boot/profiles",
            json!({"name": "Ubuntu", "image_id": img["id"], "device_group_id": g["id"],
                   "settings": {"hostname": "pc-{serial}", "accounts": [{"name": "labadmin", "admin": true}]}}),
        )
        .await;
    l.profile = p["id"].as_str().unwrap().into();
    l
}

struct Pc<'a> {
    l: &'a Lab,
    id: String,
    cred: String,
    serial: &'a str,
}

impl<'a> Pc<'a> {
    async fn enroll(l: &'a Lab, serial: &'a str) -> Pc<'a> {
        let t = l
            .post("/api/v1/enrollment-tokens", json!({"platform": "linux"}))
            .await;
        let body = json!({"token": t["token"], "platform": "linux", "serial": serial, "hostname": serial.to_lowercase()});
        let (s, e) = raw(&l.dev, Method::POST, "/device/v1/enroll", None, Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{e}");
        let e: Value = serde_json::from_str(&e).unwrap();
        Pc {
            l,
            id: e["device_id"].as_str().unwrap().into(),
            cred: e["device_credential"].as_str().unwrap().into(),
            serial,
        }
    }
    async fn device(&self, m: Method, uri: &str, body: Option<Value>) -> Value {
        let (s, t) = raw(&self.l.dev, m, uri, Some(&self.cred), body).await;
        assert!(s.is_success(), "{uri}: {s} {t}");
        serde_json::from_str(&t).unwrap_or(Value::Null)
    }
    async fn report(&self, capable: bool, network_boot: Value) {
        let caps = if capable {
            json!([mdm_core::network_boot::CAPABILITY])
        } else {
            json!([])
        };
        let sections = json!({"mdm": {"capabilities": caps}, "network_boot": network_boot});
        self.device(
            Method::POST,
            "/device/v1/inventory",
            Some(json!({ "sections": sections })),
        )
        .await;
    }
    fn uri(&self) -> String {
        format!("/api/v1/devices/{}/reinstall", self.id)
    }
    async fn view(&self) -> Value {
        let (s, v) = self.l.admin(Method::GET, &self.uri(), None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }
    async fn arm(&self, extra: Value) -> (StatusCode, Value) {
        let mut b = extra;
        b["profile_id"] = json!(self.l.profile);
        self.l.admin(Method::POST, &self.uri(), Some(b)).await
    }
    async fn cancel(&self) {
        let (s, v) = self.l.admin(Method::DELETE, &self.uri(), None).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    }
    /// The commands the device gets, checked against nothing: the agent's tests do that.
    async fn commands(&self) -> Vec<mdm_core::policy::Command> {
        let v = self.device(Method::GET, "/device/v1/sync?km=0", None).await;
        v["commands"]
            .as_array()
            .unwrap_or_else(|| panic!("{v}"))
            .iter()
            .map(|e| {
                let env: Envelope = serde_json::from_value(e.clone()).unwrap();
                serde_json::from_slice(&env.payload_bytes().unwrap()).unwrap()
            })
            .collect()
    }
    async fn ack(&self, id: uuid::Uuid, status: &str, detail: &str) {
        let r =
            json!({"command_id": id, "status": status, "detail": detail, "at": chrono::Utc::now()});
        self.device(
            Method::POST,
            "/device/v1/acks",
            Some(json!({ "results": [r] })),
        )
        .await;
    }
    async fn boots_from_the_network(&self) -> String {
        let uri = format!(
            "/boot/v1/menu.ipxe?mac=00-0c-29-aa-bb-01&uuid=&serial={}&platform=efi&arch=x86_64&ip=192.168.50.10",
            self.serial
        );
        let (s, t) = raw(&self.l.dev, Method::GET, &uri, None, None).await;
        assert_eq!(s, StatusCode::OK, "{t}");
        t
    }
}

fn able() -> Value {
    json!({"firmware": "uefi", "secure_boot": false, "entry": {"number": "0003", "name": "EFI Network"}})
}

fn able_and_set() -> Value {
    let mut v = able();
    v["set_until"] = json!("2099-01-01T00:00:00Z");
    v
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn only_where_the_computer_can(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let pc = Pc::enroll(&l, "SER-2001").await;
    let ask = || pc.arm(json!({"network_start": true, "restart": "now"}));
    // An older agent reports nothing; one that was put back to an older release lost the ability.
    let mut cases = vec![
        (None, "not_reported"),
        (Some((false, able())), "not_reported"),
    ];
    for (v, o) in [
        (json!({"firmware": "bios"}), "legacy_bios"),
        (
            json!({"firmware": "uefi", "secure_boot": true, "entry": {"number": "0003", "name": "x"}}),
            "secure_boot",
        ),
        (
            json!({"firmware": "uefi", "secure_boot": false}),
            "no_network_entry",
        ),
        (json!({"firmware": "uefi", "error": "x"}), "unreadable"),
    ] {
        cases.push((Some((true, v)), o));
    }
    for (report, obstacle) in cases {
        if let Some((capable, v)) = report {
            pc.report(capable, v).await;
        }
        let v = pc.view().await;
        assert_eq!(v["obstacle"], obstacle, "{v}");
        assert!(v["obstacle_text"].as_str().is_some_and(|t| t.len() > 10));
        let (s, v) = ask().await;
        assert_eq!(s, StatusCode::CONFLICT, "{obstacle}: {v}");
        // Refused as a whole: nothing is armed.
        assert_eq!(pc.view().await["armed_until"], Value::Null);
    }
    assert!(pc.commands().await.is_empty());
    // Armed as before, for somebody who starts it by hand: no command.
    let (s, v) = pc.arm(json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(pc.commands().await.is_empty());
    let v = pc.view().await;
    assert!(v["armed_until"].is_string() && v["network_start"].is_null());
    pc.cancel().await;
    assert!(pc.commands().await.is_empty());
    // Not through the general command endpoint, which needs fewer rights.
    let (s, v) = l
        .admin(
            Method::POST,
            &format!("/api/v1/devices/{}/commands", pc.id),
            Some(json!({"type": "network_boot_once", "params": {"action": "set"}})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    use mdm_api::rbac::required;
    let path = "/api/v1/devices/{id}/reinstall";
    assert_eq!(required(&Method::GET, path), Some("boot.view"));
    assert_eq!(required(&Method::POST, path), Some("boot.approve"));
    assert_eq!(required(&Method::DELETE, path), Some("boot.approve"));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn set_shown_and_taken_back(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let pc = Pc::enroll(&l, "SER-2002").await;
    pc.report(true, able()).await;
    let v = pc.view().await;
    assert_eq!(v["obstacle"], Value::Null, "{v}");
    assert_eq!(v["entry"]["name"], "EFI Network");

    let state = || async { pc.view().await["network_start"]["state"].clone() };
    let (s, v) = pc
        .arm(json!({"network_start": true, "restart": "now", "hours": 2}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(state().await, "waiting");
    let c = pc.commands().await;
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].command_type.as_str(), "network_boot_once");
    assert_eq!(c[0].params["action"], "set");
    assert_eq!(c[0].params["restart"], "now");
    let until: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(c[0].params["until"].clone()).unwrap();
    let left = until - chrono::Utc::now();
    assert!(left.num_minutes() >= 118 && left.num_minutes() <= 120);

    // Done, then used without reaching the menu.
    pc.ack(
        c[0].command_id,
        "done",
        "the next start is from the network",
    )
    .await;
    assert_eq!(state().await, "set");
    pc.report(true, able_and_set()).await;
    assert_eq!(state().await, "set");
    pc.report(true, able()).await;
    assert_eq!(state().await, "missed");

    // Cancelled: the agent may still hold it, so it is told.
    pc.cancel().await;
    let c = pc.commands().await;
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].params["action"], "clear");
    pc.ack(c[0].command_id, "done", "").await;
    // Once is enough.
    pc.cancel().await;
    assert!(pc.commands().await.is_empty());

    // Armed again by hand: the old start doesn't show.
    pc.arm(json!({})).await;
    assert_eq!(pc.view().await["network_start"], Value::Null);

    // A refusal from the firmware shows with its reason.
    pc.arm(json!({"network_start": true})).await;
    let c = pc.commands().await;
    assert_eq!(c[0].params["restart"], "never");
    pc.ack(c[0].command_id, "failed", "the firmware refused it")
        .await;
    let v = pc.view().await;
    assert_eq!(v["network_start"]["state"], "failed");
    assert_eq!(v["network_start"]["detail"], "the firmware refused it");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_waiting_start_never_outlives_its_reinstall(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    let pc = Pc::enroll(&l, "SER-2003").await;
    pc.report(true, able()).await;
    let ask = || pc.arm(json!({"network_start": true, "restart": "now"}));
    let actions = || async {
        let c = pc.commands().await;
        c.iter()
            .map(|c| c.params["action"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    // Asked for twice: one command.
    ask().await;
    ask().await;
    assert_eq!(actions().await, ["set"]);
    // Armed again without it: withdrawn, and cleared in case the device had fetched it.
    pc.arm(json!({})).await;
    assert_eq!(actions().await, ["clear"]);

    // Somebody starts it from the network first: the menu installs, and the command that would
    // only restart it again is gone.
    ask().await;
    assert_eq!(actions().await, ["clear", "set"]);
    let menu = pc.boots_from_the_network().await;
    assert!(menu.contains("kernel "), "{menu}");
    assert_eq!(actions().await, ["clear"]);
}

/// Without somebody at the computer a reinstall is a remote wipe: a role that may only approve
/// network installs still arms one, for a start by hand.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn needs_the_right_to_wipe(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let pc = Pc::enroll(&l, "SER-2004").await;
    pc.report(true, able()).await;
    let t = l
        .post(
            "/api/v1/api-tokens",
            json!({"name": "helpdesk", "role": "helpdesk"}),
        )
        .await;
    let token = t["token"].as_str().unwrap();
    for (extra, want) in [
        (json!({"network_start": true}), StatusCode::FORBIDDEN),
        (
            json!({"network_start": true, "restart": "now"}),
            StatusCode::FORBIDDEN,
        ),
        (json!({}), StatusCode::OK),
    ] {
        let mut b = extra;
        b["profile_id"] = json!(l.profile);
        let (s, v) = raw(&l.api, Method::POST, &pc.uri(), Some(token), Some(b)).await;
        assert_eq!(s, want, "{v}");
        assert_eq!(
            pc.view().await["armed_until"].is_null(),
            s != StatusCode::OK
        );
        assert!(pc.commands().await.is_empty());
    }
}
