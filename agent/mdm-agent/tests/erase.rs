// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Erasing a computer end to end (docs/contracts/v1.md §53): the agent (FakeSys, so nothing is
//! erased) against the real server code. The signed command reaches the PC, the PC checks itself,
//! the server retires it, and only then the last step runs; a server that doesn't confirm, or a
//! check that fails, leaves the PC as it was.

use axum::{
    body::Body,
    extract::{ConnectInfo, Request as AxumRequest},
    http::{header, Method, Request, StatusCode},
    middleware::{self, Next},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_agent::sys::{FakeSys, RegValue};
use mdm_agent::{agent, plugins, state::Store};
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::policy::{CommandStatus, CommandType};
use mdm_core::{Platform, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const CUSTOM: &str = "/boot/grub/custom.cfg";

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

async fn post(app: &Router, uri: &str, body: Value) -> Value {
    let (s, v) = admin(app, Method::POST, uri, Some(body)).await;
    assert!(s.is_success(), "{uri}: {s} {v}");
    v
}

async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[9; 32]);
    let v = post(
        app,
        "/api/v1/key-manifests/trust-roots",
        json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())}),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let v = post(app, "/api/v1/keys", json!({"role": role})).await;
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    post(app, "/api/v1/key-manifests", json!({"envelope": env})).await;
    for k in kids {
        post(app, &format!("/api/v1/keys/{k}/activate"), json!({})).await;
    }
}

struct Lab {
    pool: PgPool,
    api: Router,
    device: Router,
    server: String,
    profile: String,
    /// While set, the server answers every ack with 503.
    no_acks: Arc<AtomicBool>,
}

async fn lab(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
    mdm_agent::net::install_crypto();
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-erase-srv-{}", uuid::Uuid::new_v4()));
    let store = mdm_content::ContentStore::new(&dir);
    let iso = mdm_netboot::iso::testing::build_iso(
        "casper",
        &[
            ("vmlinuz", b"KERNEL".as_slice()),
            ("initrd", b"INITRD".as_slice()),
        ],
    );
    let stored = store.put_bytes(&iso, 1 << 30).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::apps::register_blob(
        &mut conn,
        DEFAULT_TENANT_ID,
        &stored.sha256,
        stored.size as i64,
        "application/x-iso9660-image",
        Some("ubuntu.iso"),
        "test",
    )
    .await
    .unwrap();
    drop(conn);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_kek(kek.clone())
            .with_content(store.clone())
            .with_netboot_url(&server),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(pool.clone())
            .with_kek(kek)
            .with_content(store)
            .with_boot(mdm_device::boot::BootConfig {
                base_url: server.clone(),
                base_url6: None,
                tenant_id: DEFAULT_TENANT_ID,
                upstream: false,
                bootstrap_url: server.clone(),
                server_url: "https://mdm.lan:8443".into(),
                ca_sha256: Some("ab".repeat(32)),
                loader_dir: None,
            }),
    );
    let no_acks = Arc::new(AtomicBool::new(false));
    let stop = no_acks.clone();
    let served = device
        .clone()
        .layer(middleware::from_fn(move |r: AxumRequest, next: Next| {
            let refuse = stop.load(Ordering::SeqCst) && r.uri().path() == "/device/v1/acks";
            async move {
                if refuse {
                    return axum::response::IntoResponse::into_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                    );
                }
                next.run(r).await
            }
        }));
    tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
    signing(&api).await;
    let img = post(
        &api,
        "/api/v1/boot/images",
        json!({"name": "Ubuntu 24.04", "os_family": "ubuntu", "version": "24.04", "sha256": stored.sha256}),
    )
    .await;
    let p = post(
        &api,
        "/api/v1/boot/profiles",
        json!({"name": "Spare PC", "image_id": img["id"],
               "settings": {"hostname": "spare-{serial}", "accounts": [{"name": "labadmin", "admin": true}]}}),
    )
    .await;
    Lab {
        pool,
        api,
        device,
        server,
        profile: p["id"].as_str().unwrap().into(),
        no_acks,
    }
}

/// A Linux PC that starts with GRUB, as `mdm_agent::erase` looks for it.
fn linux_pc() -> FakeSys {
    let sys = FakeSys::new(Platform::Linux);
    sys.put(
        "/boot/grub/grub.cfg",
        "if [ \"${next_entry}\" ]; then\nsource $prefix/custom.cfg\n",
    );
    for t in ["reboot", "editenv", "mkrelpath", "probe"] {
        sys.put(&format!("/usr/bin/grub-{t}"), "");
    }
    // Where this test's host reads the serial number: Linux, or Windows on the dev PC.
    sys.put("/sys/class/dmi/id/product_serial", "SN-ERASE-01\n");
    sys.answer(
        "powershell.exe -NoProfile -NonInteractive -Command (Get-CimInstance Win32_BIOS)",
        0,
        "SN-ERASE-01\n",
    );
    sys.answer(
        "df -Pk /boot",
        0,
        "h\n/dev/sda2 1000000 1 900000 1% /boot\n",
    );
    sys.answer("grub-probe --target=fs_uuid", 0, "1234-abcd\n");
    sys.answer("grub-mkrelpath", 0, "/mydm-erase\n");
    sys.answer(
        "grub-editenv /boot/grub/grubenv list",
        0,
        "next_entry=mydm-erase\n",
    );
    sys
}

async fn enroll(l: &Lab, sys: &FakeSys, platform: &str) -> (Store, uuid::Uuid) {
    let t = post(
        &l.api,
        "/api/v1/enrollment-tokens",
        json!({"platform": platform}),
    )
    .await;
    let store =
        Store::new(std::env::temp_dir().join(format!("mdm-erase-agent-{}", uuid::Uuid::new_v4())));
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
    (store, st.device_id)
}

async fn status(l: &Lab, dev: uuid::Uuid) -> String {
    admin(&l.api, Method::GET, &format!("/api/v1/devices/{dev}"), None)
        .await
        .1["status"]
        .as_str()
        .unwrap()
        .into()
}

fn started(sys: &FakeSys) -> usize {
    sys.ran()
        .iter()
        .filter(|c| c.starts_with("grub-reboot") || c.contains("MDM_RemoteWipe"))
        .count()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn linux_erases_itself_only_after_the_server_confirmed(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    let sys = linux_pc();
    let plugins = plugins::all();
    let (store, dev) = enroll(&l, &sys, "linux").await;
    post(
        &l.api,
        &format!("/api/v1/devices/{dev}/commands"),
        json!({"type": "wipe", "boot_profile_id": l.profile}),
    )
    .await;

    // The result can't be delivered: nothing is erased and nothing stays behind.
    l.no_acks.store(true, Ordering::SeqCst);
    assert!(agent::round(&store, &sys, &plugins).await.is_err());
    assert_eq!(started(&sys), 0);
    assert_eq!(sys.file(CUSTOM), None);
    assert_eq!(sys.file("/boot/mydm-erase/kernel"), None);
    assert_eq!(status(&l, dev).await, "active");

    // The next round gets the same command again.
    l.no_acks.store(false, Ordering::SeqCst);
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.erasing, "{r:?}");
    assert_eq!(
        r.commands_run,
        vec![(CommandType::Wipe, CommandStatus::Done)]
    );
    assert_eq!(started(&sys), 1);
    assert_eq!(
        sys.file("/boot/mydm-erase/kernel").as_deref(),
        Some("KERNEL")
    );
    assert_eq!(status(&l, dev).await, "retired");

    // The installer's answers are there for the key in the GRUB entry, and for no other.
    let cfg = sys.file(CUSTOM).unwrap();
    let key = cfg
        .split("/boot/v1/s/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();
    for (k, want) in [
        ("x".repeat(64), StatusCode::NOT_FOUND),
        (key.clone(), StatusCode::OK),
    ] {
        let mut req = Request::builder()
            .uri(format!("/boot/v1/s/{k}/user-data"))
            .body(Body::empty())
            .unwrap();
        let from: std::net::SocketAddr = "192.168.50.10:40000".parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(from));
        let resp = l.device.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), want);
        if want == StatusCode::OK {
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8_lossy(&b).into_owned();
            assert!(
                text.contains("dd if=/dev/zero"),
                "the drives are overwritten"
            );
        }
    }
    // The server never held the key itself.
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM boot_sessions s WHERE position($1 in s::text) > 0",
    )
    .bind(&key)
    .fetch_one(&l.pool)
    .await
    .unwrap();
    assert_eq!(held, 0);

    // Still here: the server refuses it, and nothing else is enforced or erased twice at once.
    assert!(agent::round(&store, &sys, &plugins).await.is_err());
    assert_eq!(started(&sys), 1);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn windows_resets_itself_or_says_why_not(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let sys = FakeSys::new(Platform::Windows);
    let cv = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    for (n, v) in [
        ("CurrentBuildNumber", "26100"),
        ("CurrentBuild", "26100"),
        ("InstallationType", "Client"),
        ("EditionID", "Professional"),
    ] {
        use mdm_agent::sys::Sys;
        sys.reg_set(cv, n, &RegValue::String(v.into())).unwrap();
    }
    let on = r"location: \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE";
    sys.answer("reagentc.exe /info", 0, on);
    let plugins = plugins::all();
    let (store, dev) = enroll(&l, &sys, "windows").await;
    let uri = format!("/api/v1/devices/{dev}/commands");

    // Turned off since the last inventory: the answer is the reason, and the PC stays managed.
    post(&l.api, &uri, json!({"type": "wipe"})).await;
    sys.answer("reagentc.exe /info", 0, "Disabled");
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(!r.erasing);
    assert_eq!(started(&sys), 0);
    assert_eq!(status(&l, dev).await, "active");
    let (_, c) = admin(&l.api, Method::GET, &uri, None).await;
    assert!(c.to_string().contains("recovery environment"), "{c}");

    // Turned on again: the server hears of it with the next inventory.
    sys.answer("reagentc.exe /info", 0, on);
    let mut st = store.load().unwrap().unwrap();
    st.inventory_at = None;
    store.save(&st).unwrap();
    agent::round(&store, &sys, &plugins).await.unwrap();
    post(&l.api, &uri, json!({"type": "wipe"})).await;
    let r = agent::round(&store, &sys, &plugins).await.unwrap();
    assert!(r.erasing);
    assert_eq!(started(&sys), 1);
    assert_eq!(status(&l, dev).await, "retired");
}
