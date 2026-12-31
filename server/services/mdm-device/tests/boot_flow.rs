// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Network boot installs and recovery end to end against PostgreSQL (PLAN.md, Network boot
//! installs and recovery (PXE)): an unknown machine pairs and installs, its first boot enrolls
//! with the session's hardware-bound token, a known device boots its disk until a reinstall is
//! armed, the reinstall replaces the old record in the same group, enrolment codes and
//! registered hardware start installs, and session URLs only work from the machine that booted.

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::net::SocketAddr;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const BASE: &str = "http://mdm.lan:8081";
const PC: &str = "192.168.50.10";

struct Lab {
    admin: Router,
    device: Router,
    _dir: std::path::PathBuf,
    image_id: String,
    group_id: String,
    profile_id: String,
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    ip: &str,
    bearer: Option<&str>,
    body: Option<(&str, String)>,
) -> (StatusCode, String) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let mut req = match body {
        Some((ct, b)) => req
            .header(header::CONTENT_TYPE, ct)
            .body(Body::from(b))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let addr: SocketAddr = format!("{ip}:40000").parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn admin(lab: &Lab, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let (s, t) = send(
        &lab.admin,
        method,
        uri,
        "127.0.0.1",
        Some(ADMIN),
        body.map(|b| ("application/json", b.to_string())),
    )
    .await;
    (s, serde_json::from_str(&t).unwrap_or(Value::Null))
}

async fn get(lab: &Lab, uri: &str, ip: &str) -> String {
    let (s, t) = send(&lab.device, Method::GET, uri, ip, None, None).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {t}");
    t
}

/// The text between `prefix` and the next character in `stop`.
fn between(s: &str, prefix: &str, stop: &[char]) -> String {
    let i = s
        .find(prefix)
        .unwrap_or_else(|| panic!("`{prefix}` not in:\n{s}"))
        + prefix.len();
    s[i..]
        .split(|c| stop.contains(&c))
        .next()
        .unwrap()
        .to_string()
}

fn menu_uri(mac: &str, serial: &str) -> String {
    format!("/boot/v1/menu.ipxe?mac={mac}&uuid=&serial={serial}&manufacturer=VMware%2C%20Inc.&product=VMware7%2C1&platform=efi&arch=x86_64&ip=192.168.50.10&mask=255.255.255.0&gw=192.168.50.1&dhcp=192.168.50.10&ip6=fd00%3A%3A10&len6=64&slaac=fd00%3A%3A10&gw6=&dns=192.168.50.1&dns6=fd00%3A%3A53&domain=lab.example")
}

async fn lab(pool: &PgPool) -> Lab {
    let dir = std::env::temp_dir().join(format!("mdm-boot-{}", uuid::Uuid::now_v7()));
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
    let admin = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_content(store.clone()),
    );
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(pool))
            .with_content(store)
            .with_boot(mdm_device::boot::BootConfig {
                base_url: BASE.into(),
                base_url6: None,
                tenant_id: DEFAULT_TENANT_ID,
                upstream: false,
                bootstrap_url: BASE.into(),
                server_url: "https://mdm.lan:8443".into(),
                ca_sha256: Some("ab".repeat(32)),
                loader_dir: None,
            }),
    );
    let mut lab = Lab {
        admin,
        device,
        _dir: dir,
        image_id: String::new(),
        group_id: String::new(),
        profile_id: String::new(),
    };
    let (s, img) = admin_call(&lab, "/api/v1/boot/images", json!({"name": "Ubuntu 24.04", "os_family": "ubuntu", "version": "24.04", "sha256": stored.sha256})).await;
    assert_eq!(s, StatusCode::CREATED, "{img}");
    lab.image_id = img["id"].as_str().unwrap().into();
    let (s, g) = admin_call(&lab, "/api/v1/device-groups", json!({"name": "Lab PCs"})).await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    lab.group_id = g["id"].as_str().unwrap().into();
    let (s, p) = admin_call(
        &lab,
        "/api/v1/boot/profiles",
        json!({"name": "Ubuntu desktop", "image_id": lab.image_id, "device_group_id": lab.group_id,
               "settings": {"hostname": "pc-{serial}", "accounts": [{"name": "labadmin", "admin": true}, {"name": "alice", "full_name": "Alice"}]}}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    lab.profile_id = p["id"].as_str().unwrap().into();
    lab
}

async fn admin_call(lab: &Lab, uri: &str, body: Value) -> (StatusCode, Value) {
    admin(lab, Method::POST, uri, Some(body)).await
}

/// Run an install script's answer-file step and the first boot's enrollment.
async fn install_and_enroll(lab: &Lab, script: &str, ip: &str, serial: &str) -> (String, Value) {
    assert!(
        script.contains(&format!(
            "kernel {BASE}/boot/v1/images/{}/casper/vmlinuz",
            lab.image_id
        )),
        "{script}"
    );
    let key = between(script, "/boot/v1/s/", &['/']);
    // The installer fetches kernel and initrd straight out of the ISO.
    assert_eq!(
        get(
            lab,
            &format!("/boot/v1/images/{}/casper/vmlinuz", lab.image_id),
            ip
        )
        .await,
        "KERNEL"
    );
    let ud = get(lab, &format!("/boot/v1/s/{key}/user-data"), ip).await;
    assert!(ud.starts_with("#cloud-config"));
    assert!(ud.contains("- name: labadmin") && ud.contains("passwd -d alice"));
    assert!(!ud.contains("password:"));
    // The installer may come up with a new lease: the first other address to fetch claims the
    // session; any further address can't read the answer file.
    for _ in 0..2 {
        let (s, _) = send(
            &lab.device,
            Method::GET,
            &format!("/boot/v1/s/{key}/meta-data"),
            "192.168.50.98",
            None,
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, _) = send(
        &lab.device,
        Method::GET,
        &format!("/boot/v1/s/{key}/user-data"),
        "192.168.50.99",
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Installer progress.
    let (s, _) = send(&lab.device, Method::POST, &format!("/boot/v1/s/{key}/events"), ip, None,
        Some(("application/json", json!({"event_type": "finish", "name": "subiquity/Install", "result": "SUCCESS", "description": "installing system"}).to_string()))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let token = format!(
        "mdmenr_{}",
        between(&ud, "' mdmenr_", &[';', ' ', '\\', '"', '|'])
    );
    // The installed system reports the name the installer gave it.
    let hostname = match ud.find("    hostname: ") {
        Some(_) => between(&ud, "    hostname: ", &['\n']),
        None => "ubuntu".to_string(),
    };
    // The token only works for the hardware that booted.
    let (s, _) = send(
        &lab.device,
        Method::POST,
        "/device/v1/enroll",
        ip,
        None,
        Some((
            "application/json",
            json!({"token": token, "platform": "linux", "serial": "OTHER-SERIAL-1"}).to_string(),
        )),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, t) = send(
        &lab.device,
        Method::POST,
        "/device/v1/enroll",
        ip,
        None,
        Some((
            "application/json",
            json!({"token": token, "platform": "linux", "serial": serial, "hostname": hostname})
                .to_string(),
        )),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let enrolled: Value = serde_json::from_str(&t).unwrap();
    // Single use.
    let (s, _) = send(
        &lab.device,
        Method::POST,
        "/device/v1/enroll",
        ip,
        None,
        Some((
            "application/json",
            json!({"token": token, "platform": "linux", "serial": serial}).to_string(),
        )),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    (key, enrolled)
}

#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn unknown_machine_pairs_installs_and_recovers(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;
    let serial = "VMware-56%204d%2012%20ab";
    let serial_plain = "VMware-56 4d 12 ab";

    // 1. Unknown machine: menu with local disk as default, pairing and code entries.
    let menu = get(&lab, &menu_uri("00-0c-29-aa-bb-01", serial), PC).await;
    assert!(menu.contains("choose --default disk"), "{menu}");
    assert!(menu.contains("item --key 2 pair   2.  Install") && menu.contains("item --key 3 code"));
    let host = between(&menu, "/boot/v1/pair?host=", &['&']);
    // The IP configuration the loader reported is kept for the console (IPv4 and IPv6).
    let (_, hosts) = admin(&lab, Method::GET, "/api/v1/boot/hosts", None).await;
    let net = &hosts.as_array().unwrap()[0]["network"];
    assert_eq!(net["ipv4"]["address"], "192.168.50.10", "{hosts}");
    assert_eq!(net["ipv4"]["source"], "dhcp");
    assert_eq!(net["ipv6"]["address"], "fd00::10");
    assert_eq!(net["ipv6"]["prefix"], 64);
    assert_eq!(net["ipv6"]["source"], "slaac");
    assert_eq!(net["dns"]["ipv4"][0], "192.168.50.1");
    assert_eq!(net["dns"]["ipv6"][0], "fd00::53");
    assert_eq!(net["domain"], "lab.example");

    // 2. Pairing: only from the machine that showed the menu.
    let other = get(
        &lab,
        &format!("/boot/v1/pair?host={host}&kind=new"),
        "192.168.50.99",
    )
    .await;
    assert!(other.contains("own boot menu"));
    let wait = get(&lab, &format!("/boot/v1/pair?host={host}&kind=new"), PC).await;
    // Shown spaced out in a colour: "3 4 2 7 6 1".
    let number =
        between(&wait, "Pairing number${esc:string}[3;22H${warn}", &['$']).replace(' ', "");
    let pkey = between(&wait, "/boot/v1/pair/", &[' ', '\n']);
    assert_eq!(number.len(), 6);
    assert!(get(&lab, &format!("/boot/v1/pair/{pkey}"), PC)
        .await
        .contains("Waiting for approval"));
    assert!(get(&lab, &format!("/boot/v1/pair/{pkey}"), "192.168.50.99")
        .await
        .contains("another machine"));

    // 3. The admin sees it and approves with the number on screen.
    let (s, list) = admin(&lab, Method::GET, "/api/v1/boot/pairings", None).await;
    assert_eq!(s, StatusCode::OK);
    let pid = list[0]["id"].as_str().unwrap().to_string();
    assert_eq!(list[0]["host"]["product"], "VMware7,1");
    let (s, _) = admin_call(
        &lab,
        &format!("/api/v1/boot/pairings/{pid}/approve"),
        json!({"profile_id": lab.profile_id, "number": "000000x"}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = admin_call(
        &lab,
        &format!("/api/v1/boot/pairings/{pid}/approve"),
        json!({"profile_id": lab.profile_id, "number": number, "hostname": "lab-pc-1"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // 4. The machine continues with the install; the approval is single use.
    let script = get(&lab, &format!("/boot/v1/pair/{pkey}"), PC).await;
    assert!(script.contains("prompt --timeout 10000"), "{script}");
    assert!(!get(&lab, &format!("/boot/v1/pair/{pkey}"), PC)
        .await
        .contains("kernel"));
    let (_, enrolled) = install_and_enroll(&lab, &script, PC, serial_plain).await;
    let dev1 = enrolled["device_id"].as_str().unwrap().to_string();
    let (_, d) = admin(&lab, Method::GET, &format!("/api/v1/devices/{dev1}"), None).await;
    assert_eq!(d["device_group_id"].as_str(), Some(lab.group_id.as_str()));
    let (_, sessions) = admin(&lab, Method::GET, "/api/v1/boot/sessions", None).await;
    assert_eq!(sessions[0]["status"], "enrolled");
    assert_eq!(sessions[0]["hostname"], "lab-pc-1");
    assert_eq!(sessions[0]["device_id"].as_str(), Some(dev1.as_str()));

    // 5. Known device, nothing armed: local disk by default, reinstall only by request.
    let menu = get(&lab, &menu_uri("00-0c-29-aa-bb-01", serial), PC).await;
    assert!(
        menu.contains("choose --default disk") && menu.contains("Request a reinstall of"),
        "{menu}"
    );
    assert!(!menu.contains("item --key 3 code"));

    // 6. An admin arms a reinstall: the next boot installs and the device comes back in its group.
    let (s, v) = admin_call(
        &lab,
        &format!("/api/v1/devices/{dev1}/reinstall"),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let script = get(&lab, &menu_uri("00-0c-29-aa-bb-01", serial), PC).await;
    assert!(script.contains("kernel "), "{script}");
    // Single use: the boot after that is back to the menu.
    let (_, enrolled) = install_and_enroll(&lab, &script, PC, serial_plain).await;
    let dev2 = enrolled["device_id"].as_str().unwrap().to_string();
    assert_ne!(dev1, dev2);
    let (_, old) = admin(&lab, Method::GET, &format!("/api/v1/devices/{dev1}"), None).await;
    assert_eq!(old["status"], "retired");
    let (_, new) = admin(&lab, Method::GET, &format!("/api/v1/devices/{dev2}"), None).await;
    assert_eq!(new["device_group_id"].as_str(), Some(lab.group_id.as_str()));
    let (_, sessions) = admin(&lab, Method::GET, "/api/v1/boot/sessions", None).await;
    assert_eq!(sessions[0]["kind"], "recover");
    assert_eq!(sessions[0]["hostname"], "lab-pc-1");
    let menu = get(&lab, &menu_uri("00-0c-29-aa-bb-01", serial), PC).await;
    assert!(menu.contains("choose --default disk"), "{menu}");

    // 7. Audit trail.
    let (_, audit) = admin(&lab, Method::GET, "/api/v1/audit?limit=200", None).await;
    let actions: Vec<&str> = audit["items"]
        .as_array()
        .or(audit.as_array())
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    for a in [
        "boot.pairing.approved",
        "boot.session.started",
        "boot.session.enrolled",
        "boot.reinstall.armed",
        "device.retire",
    ] {
        assert!(actions.contains(&a), "missing {a} in {actions:?}");
    }
}

#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn codes_and_registered_hardware_start_installs(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;

    // Enrolment code typed at the menu, sent as a POST form.
    let (s, c) = admin_call(
        &lab,
        "/api/v1/boot/codes",
        json!({"profile_id": lab.profile_id, "max_uses": 1}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    let code = c["code"].as_str().unwrap().to_string();
    let menu = get(
        &lab,
        &menu_uri("00-0c-29-aa-bb-02", "SER-CODE-0002"),
        "192.168.50.11",
    )
    .await;
    let host = between(&menu, "/boot/v1/pair?host=", &['&']);
    let form = |code: &str| {
        Some((
            "application/x-www-form-urlencoded",
            format!("host={host}&code={code}"),
        ))
    };
    // Wrong address, then a wrong code, then the right one typed in lower case without dashes.
    let (_, t) = send(
        &lab.device,
        Method::POST,
        "/boot/v1/code",
        "192.168.50.99",
        None,
        form(&code),
    )
    .await;
    assert!(t.contains("own boot menu"));
    let (_, t) = send(
        &lab.device,
        Method::POST,
        "/boot/v1/code",
        "192.168.50.11",
        None,
        form("AAAA-BBBB-CC"),
    )
    .await;
    assert!(t.contains("not valid"));
    let typed = code.replace('-', "").to_lowercase();
    let (s, script) = send(
        &lab.device,
        Method::POST,
        "/boot/v1/code",
        "192.168.50.11",
        None,
        form(&typed),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    install_and_enroll(&lab, &script, "192.168.50.11", "SER-CODE-0002").await;
    // Used up.
    let (_, t) = send(
        &lab.device,
        Method::POST,
        "/boot/v1/code",
        "192.168.50.11",
        None,
        form(&code),
    )
    .await;
    assert!(t.contains("not valid"));
    // Five wrong codes lock the address out for a while.
    for _ in 0..5 {
        send(
            &lab.device,
            Method::POST,
            "/boot/v1/code",
            "192.168.50.11",
            None,
            form("ZZZZ-ZZZZ-ZZ"),
        )
        .await;
    }
    let (_, t) = send(
        &lab.device,
        Method::POST,
        "/boot/v1/code",
        "192.168.50.11",
        None,
        form("ZZZZ-ZZZZ-ZZ"),
    )
    .await;
    assert!(t.contains("too many wrong codes"), "{t}");

    // Registered hardware installs with nobody at the keyboard.
    let (s, h) = admin_call(
        &lab,
        "/api/v1/boot/hosts",
        json!({"macs": ["00:0C:29:AA:BB:03"], "profile_id": lab.profile_id}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{h}");
    let script = get(
        &lab,
        &menu_uri("00-0c-29-aa-bb-03", "SER-REG-0003"),
        "192.168.50.12",
    )
    .await;
    assert!(script.contains("kernel "), "{script}");
    let (_, enrolled) = install_and_enroll(&lab, &script, "192.168.50.12", "SER-REG-0003").await;
    let (_, sessions) = admin(&lab, Method::GET, "/api/v1/boot/sessions", None).await;
    assert_eq!(sessions[0]["started_via"], "registered");
    // The host name rule used the serial.
    assert_eq!(sessions[0]["hostname"], "pc-serreg0003");
    // Once enrolled, the same hardware boots its disk.
    let menu = get(
        &lab,
        &menu_uri("00-0c-29-aa-bb-03", "SER-REG-0003"),
        "192.168.50.12",
    )
    .await;
    assert!(menu.contains("choose --default disk"), "{menu}");
    assert!(enrolled["device_id"].is_string());

    // Profiles reject unsafe values; read-only callers can't approve.
    let (s, _) = admin_call(
        &lab,
        "/api/v1/boot/profiles",
        json!({"name": "bad", "image_id": lab.image_id, "settings": {"timezone": "UTC; reboot"}}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = admin_call(
        &lab,
        "/api/v1/boot/images",
        json!({"name": "bad", "os_family": "ubuntu", "sha256": "00".repeat(32)}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn hardware_list_registers_only_unknown_machines(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;
    let one = |mac: &str| json!({"macs": [mac], "profile_id": lab.profile_id});

    // A machine installed over the network and enrolled, and one that is registered already.
    let (s, _) = admin_call(&lab, "/api/v1/boot/hosts", one("00:0c:29:aa:cc:01")).await;
    assert_eq!(s, StatusCode::CREATED);
    let uri = menu_uri("00-0c-29-aa-cc-01", "LIST-ENROLLED");
    let script = get(&lab, &uri, "192.168.50.60").await;
    install_and_enroll(&lab, &script, "192.168.50.60", "LIST-ENROLLED").await;
    let (s, _) = admin_call(&lab, "/api/v1/boot/hosts", one("00:0c:29:aa:cc:02")).await;
    assert_eq!(s, StatusCode::CREATED);

    let machines = json!([
        {"serial": "LIST-0001", "macs": ["00:0C:29:AA:CC:10"], "profile_id": lab.profile_id, "hostname": "list-1"},
        // The enrolled machine by its network card, then by the device's serial number.
        one("00:0c:29:aa:cc:01"),
        {"serial": "LIST-ENROLLED", "profile_id": lab.profile_id},
        one("00:0c:29:aa:cc:02"),
        // The first row's machine again.
        one("00:0c:29:aa:cc:10"),
        {"serial": "To be filled by O.E.M.", "profile_id": lab.profile_id},
        {"serial": "LIST-0002"},
        {"serial": "LIST-0003", "profile_id": Uuid::new_v4()},
        {"serial": "LIST-0004", "profile_id": lab.profile_id, "hostname": "no spaces allowed"},
    ]);
    let results = [
        "registered",
        "enrolled",
        "enrolled",
        "exists",
        "exists",
        "invalid",
        "invalid",
        "invalid",
        "invalid",
    ];
    let count = || async {
        let (_, hosts) = admin(&lab, Method::GET, "/api/v1/boot/hosts", None).await;
        hosts.as_array().unwrap().len()
    };
    let before = count().await;
    for dry_run in [true, false] {
        let (s, r) = admin_call(
            &lab,
            "/api/v1/boot/hosts/import",
            json!({"machines": machines, "dry_run": dry_run}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{r}");
        let got: Vec<&str> = r["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["result"].as_str().unwrap())
            .collect();
        assert_eq!(got, results, "{r}");
        assert_eq!(
            [
                &r["registered"],
                &r["existing"],
                &r["enrolled"],
                &r["invalid"]
            ],
            [&json!(1), &json!(2), &json!(2), &json!(4)],
            "{r}"
        );
        assert_eq!(count().await, before + usize::from(!dry_run));
    }
    // It installs at its next network boot, and the enrolled one still boots its disk.
    let script = get(
        &lab,
        &menu_uri("00-0c-29-aa-cc-10", "LIST-0001"),
        "192.168.50.61",
    )
    .await;
    assert!(script.contains("kernel "), "{script}");
    let menu = get(&lab, &uri, "192.168.50.60").await;
    assert!(menu.contains("choose --default disk"), "{menu}");

    // One audit entry for the import (a dry run writes none), and limits on its size.
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'boot.host.import'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 1);
    let (s, _) = admin_call(&lab, "/api/v1/boot/hosts/import", json!({"machines": []})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[test]
fn rbac_covers_boot_routes() {
    use axum::http::Method;
    use mdm_api::rbac::{required, Role};
    assert_eq!(
        required(&Method::POST, "/api/v1/boot/pairings/{id}/approve"),
        Some("boot.approve")
    );
    assert_eq!(
        required(&Method::POST, "/api/v1/devices/{id}/reinstall"),
        Some("boot.approve")
    );
    assert_eq!(
        required(&Method::POST, "/api/v1/boot/profiles"),
        Some("boot.manage")
    );
    assert_eq!(
        required(&Method::POST, "/api/v1/boot/hosts/import"),
        Some("boot.manage")
    );
    assert!(!Role::ReadOnly.grants("boot.approve"));
}

#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn windows_install_from_registered_hardware(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;
    // A Windows medium: wimboot needs boot/bcd and sources/boot.wim, pe-install sources/install.wim.
    let store = mdm_content::ContentStore::new(&lab._dir);
    let iso = mdm_netboot::iso::testing::build_iso_dirs(&[
        (
            "boot",
            &[("bcd", b"BCD".as_slice()), ("boot.sdi", b"SDI".as_slice())],
        ),
        (
            "sources",
            &[
                ("boot.wim", b"MSWIM-boot".as_slice()),
                ("install.wim", b"MSWIM-install".as_slice()),
            ],
        ),
    ]);
    let stored = store.put_bytes(&iso, 1 << 30).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::apps::register_blob(
        &mut conn,
        DEFAULT_TENANT_ID,
        &stored.sha256,
        stored.size as i64,
        "application/x-iso9660-image",
        Some("win11.iso"),
        "test",
    )
    .await
    .unwrap();
    let (s, img) = admin_call(
        &lab,
        "/api/v1/boot/images",
        json!({"name": "Windows 11", "os_family": "windows", "sha256": stored.sha256}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{img}");
    let image_id = img["id"].as_str().unwrap().to_string();
    let (s, p) = admin_call(
        &lab,
        "/api/v1/boot/profiles",
        json!({"name": "Windows desktop", "image_id": image_id, "device_group_id": lab.group_id,
               "settings": {"windows_edition": "Windows 11 Pro", "windows_timezone": "GMT Standard Time", "accounts": [{"name": "itadmin", "full_name": "IT Admin", "admin": true}]}}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let (s, _) = admin_call(
        &lab,
        "/api/v1/boot/hosts",
        json!({"serial": "WIN-SER-0001", "profile_id": p["id"], "hostname": "win-pc-1"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    let ip = "192.168.50.20";
    let script = get(&lab, &menu_uri("00-0c-29-aa-bb-20", "WIN-SER-0001"), ip).await;
    assert!(
        script.contains(&format!("kernel {BASE}/boot/v1/loader/wimboot")),
        "{script}"
    );
    assert!(script.contains(&format!(
        "{BASE}/boot/v1/images/{image_id}/sources/boot.wim boot.wim"
    )));
    assert_eq!(
        get(
            &lab,
            &format!("/boot/v1/images/{image_id}/sources/boot.wim"),
            ip
        )
        .await,
        "MSWIM-boot"
    );
    // An installer whose connection dropped asks for the rest.
    let mut req = Request::builder()
        .uri(format!("/boot/v1/images/{image_id}/sources/install.wim"))
        .header(header::RANGE, "bytes=6-")
        .body(Body::empty())
        .unwrap();
    let addr: SocketAddr = format!("{ip}:40000").parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));
    let resp = lab.device.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers()[header::CONTENT_RANGE], "bytes 6-12/13");
    let rest = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&rest[..], b"install");
    let key = between(&script, "/boot/v1/s/", &['/']);
    assert!(get(&lab, &format!("/boot/v1/s/{key}/winpeshl.ini"), ip)
        .await
        .contains("mdmpe.cmd"));
    assert!(get(&lab, &format!("/boot/v1/s/{key}/mdmpe.cmd"), ip)
        .await
        .contains(&format!("pe-install --session-url {BASE}/boot/v1/s/{key}")));
    let pe: Value =
        serde_json::from_str(&get(&lab, &format!("/boot/v1/s/{key}/pe.json"), ip).await).unwrap();
    assert_eq!(pe["install_image"], "sources/install.wim");
    assert_eq!(pe["edition"], "Windows 11 Pro");
    let unattend = get(&lab, &format!("/boot/v1/s/{key}/unattend.xml"), ip).await;
    assert!(
        unattend.contains("<ComputerName>win-pc-1</ComputerName>")
            && unattend.contains("<Name>itadmin</Name>")
    );
    assert!(unattend.contains("<TimeZone>GMT Standard Time</TimeZone>"));
    let fb = get(&lab, &format!("/boot/v1/s/{key}/firstboot.ps1"), ip).await;
    let token = format!(
        "mdmenr_{}",
        between(&fb, "-Token mdmenr_", &[' ', ';', '}', '\r', '\n'])
    );
    // Windows token: not for Linux, only for this serial.
    let (s, _) = send(
        &lab.device,
        Method::POST,
        "/device/v1/enroll",
        ip,
        None,
        Some((
            "application/json",
            json!({"token": token, "platform": "linux", "serial": "WIN-SER-0001"}).to_string(),
        )),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, t) = send(&lab.device, Method::POST, "/device/v1/enroll", ip, None,
        Some(("application/json", json!({"token": token, "platform": "windows", "serial": "WIN-SER-0001", "hostname": "win-pc-1"}).to_string()))).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let (_, sessions) = admin(&lab, Method::GET, "/api/v1/boot/sessions", None).await;
    assert_eq!(sessions[0]["status"], "enrolled");
    // No loader directory configured, and no Windows agent MSI yet.
    let (s, _) = send(
        &lab.device,
        Method::GET,
        "/boot/v1/loader/wimboot",
        ip,
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = send(
        &lab.device,
        Method::GET,
        "/boot/v1/agent/mdm-agent.exe",
        ip,
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// Bazzite (a bootc container image) from a Fedora netinstall ISO: the profile must name the
/// image, the boot loads Anaconda with `inst.stage2`, and the kickstart deploys the image with
/// `ostreecontainer` and a single-use token for the registered serial
/// (docs/NETBOOT.md, "Bazzite and other bootc images").
#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn bazzite_install_from_fedora_netinstall(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;
    let store = mdm_content::ContentStore::new(&lab._dir);
    let iso = mdm_netboot::iso::testing::build_iso_dirs(&[(
        "images",
        &[("install.img", b"STAGE2".as_slice())],
    )]);
    let stored = store.put_bytes(&iso, 1 << 30).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::apps::register_blob(
        &mut conn,
        DEFAULT_TENANT_ID,
        &stored.sha256,
        stored.size as i64,
        "application/x-iso9660-image",
        Some("fedora-netinst.iso"),
        "test",
    )
    .await
    .unwrap();
    let (s, img) = admin(
        &lab,
        Method::POST,
        "/api/v1/boot/images",
        Some(
            json!({"name": "Fedora 45 netinstall", "os_family": "fedora", "version": "45",
               "sha256": stored.sha256, "kernel_path": "images/install.img",
               "initrd_path": "images/install.img"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{img}");
    let image_id = img["id"].as_str().unwrap().to_string();
    // A Fedora image installs only container images; a bad reference and an image on Ubuntu are
    // refused.
    for (image, settings) in [
        (image_id.as_str(), json!({})),
        (
            image_id.as_str(),
            json!({"bootc_image": "ghcr.io/ublue-os/bazzite:stable;reboot"}),
        ),
        (
            lab.image_id.as_str(),
            json!({"bootc_image": "ghcr.io/ublue-os/bazzite:stable"}),
        ),
    ] {
        let (s, e) = admin_call(
            &lab,
            "/api/v1/boot/profiles",
            json!({"name": "bad", "image_id": image, "settings": settings}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{settings} {e}");
    }
    let (s, p) = admin_call(
        &lab,
        "/api/v1/boot/profiles",
        json!({"name": "Bazzite", "image_id": image_id, "device_group_id": lab.group_id,
               "settings": {"bootc_image": "ghcr.io/ublue-os/bazzite-gnome:stable",
                            "accounts": [{"name": "player", "full_name": "Player", "admin": true}]}}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let (s, _) = admin_call(
        &lab,
        "/api/v1/boot/hosts",
        json!({"serial": "BAZ-SER-0001", "profile_id": p["id"], "hostname": "game-1"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    let ip = "192.168.50.30";
    let script = get(&lab, &menu_uri("00-0c-29-aa-bb-30", "BAZ-SER-0001"), ip).await;
    assert!(script.contains("Bazzite (gnome)"), "{script}");
    assert!(
        script.contains(&format!(
            "inst.stage2={BASE}/boot/v1/images/{image_id} inst.ks="
        )),
        "{script}"
    );
    let key = between(&script, "/boot/v1/s/", &['/']);
    let ks = get(&lab, &format!("/boot/v1/s/{key}/ks.cfg"), ip).await;
    assert!(ks.contains(
        "ostreecontainer --url=ghcr.io/ublue-os/bazzite-gnome:stable --transport=registry"
    ));
    assert!(ks.contains("autopart --type=btrfs") && !ks.contains("%packages"));
    assert!(ks.contains("network --bootproto=dhcp --activate --hostname=game-1"));
    assert!(ks.contains("user --name=player --gecos=\"Player\" --groups=wheel --lock"));
    let token = format!(
        "mdmenr_{}",
        between(&ks, "' mdmenr_", &[';', ' ', '\n', '|'])
    );
    let (s, t) = send(&lab.device, Method::POST, "/device/v1/enroll", ip, None,
        Some(("application/json", json!({"token": token, "platform": "linux", "serial": "BAZ-SER-0001", "hostname": "game-1"}).to_string()))).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let (_, sessions) = admin(&lab, Method::GET, "/api/v1/boot/sessions", None).await;
    assert_eq!(sessions[0]["status"], "enrolled");
}

/// Debian (docs/design/network-boot-installs-and-recovery-pxe.md, "Debian"): the loader puts the
/// ISO, its loop driver, the answer file and the scripts into the installer's memory. Only the
/// last script holds the token, and an ISO without the driver is not installed.
#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn debian_install_from_its_iso(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;
    let store = mdm_content::ContentStore::new(&lab._dir);
    let udeb = "loop-modules-6.12.117+deb13-amd64-di_6.12.117-1_amd64.udeb";
    let boot: &[(&str, &[u8])] = &[("vmlinuz", b"KERNEL"), ("initrd.gz", b"INITRD")];
    let complete = mdm_netboot::iso::testing::build_iso_dirs(&[
        ("install.amd", boot),
        ("pool", &[]),
        ("pool/main", &[]),
        ("pool/main/l", &[]),
        ("pool/main/l/linux-signed-amd64", &[(udeb, b"LOOP")]),
    ]);
    let without_driver = mdm_netboot::iso::testing::build_iso_dirs(&[("install.amd", boot)]);
    let mut profiles = vec![];
    for (name, iso) in [
        ("Debian 13", complete),
        ("Not an installer", without_driver),
    ] {
        let stored = store.put_bytes(&iso, 1 << 30).await.unwrap();
        let mut conn = pool.acquire().await.unwrap();
        mdm_db::apps::register_blob(
            &mut conn,
            DEFAULT_TENANT_ID,
            &stored.sha256,
            stored.size as i64,
            "application/x-iso9660-image",
            Some("debian.iso"),
            "test",
        )
        .await
        .unwrap();
        drop(conn);
        let (s, img) = admin_call(
            &lab,
            "/api/v1/boot/images",
            json!({"name": name, "os_family": "debian", "version": "13", "sha256": stored.sha256}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{img}");
        let (s, p) = admin_call(
            &lab,
            "/api/v1/boot/profiles",
            json!({"name": name, "image_id": img["id"], "device_group_id": lab.group_id,
                   "settings": {"accounts": [{"name": "labadmin", "admin": true}, {"name": "alice"}]}}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{p}");
        profiles.push((img["id"].clone(), p["id"].clone()));
    }
    for (serial, (_, profile)) in ["DEB-SER-0001", "DEB-SER-0002"].iter().zip(&profiles) {
        let (s, _) = admin_call(
            &lab,
            "/api/v1/boot/hosts",
            json!({"serial": serial, "profile_id": profile, "hostname": "deb-1"}),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
    }

    let refused = get(
        &lab,
        &menu_uri("00-0c-29-aa-bb-41", "DEB-SER-0002"),
        "192.168.50.41",
    )
    .await;
    assert!(
        refused.contains("not a Debian installation ISO") && !refused.contains("ERASED"),
        "{refused}"
    );

    let ip = "192.168.50.40";
    let script = get(&lab, &menu_uri("00-0c-29-aa-bb-40", "DEB-SER-0001"), ip).await;
    let image_id = profiles[0].0.as_str().unwrap();
    let udeb_url = format!("/boot/v1/images/{image_id}/pool/main/l/linux-signed-amd64/{udeb}");
    assert!(
        script.contains(&format!("{BASE}{udeb_url} /mydm-loop.udeb")),
        "{script}"
    );
    assert!(script.contains(&format!("/boot/v1/iso/{image_id}/image.iso /mydm.iso")));
    assert!(script.contains("initrd=initrd.magic"));
    assert_eq!(get(&lab, &udeb_url, ip).await, "LOOP");
    let key = between(&script, "/boot/v1/s/", &['/']);
    let preseed = get(&lab, &format!("/boot/v1/s/{key}/preseed.cfg"), ip).await;
    assert!(preseed.contains("d-i netcfg/hostname string deb-1\n"));
    assert!(!preseed.contains("mdmenr_"));
    let early = get(&lab, &format!("/boot/v1/s/{key}/debian-early.sh"), ip).await;
    assert!(early.contains("/mydm.iso /cdrom") && !early.contains("mdmenr_"));
    let late = get(&lab, &format!("/boot/v1/s/{key}/debian-late.sh"), ip).await;
    assert!(late.contains("useradd") && late.contains("alice"));
    let token = format!(
        "mdmenr_{}",
        between(&late, "' mdmenr_", &[';', ' ', '\n', '|'])
    );
    // The installer's own events move the session on.
    for (kind, status) in [("installing", "installing"), ("installed", "first_boot")] {
        let (s, _) = send(
            &lab.device,
            Method::POST,
            &format!("/boot/v1/s/{key}/events"),
            ip,
            None,
            Some((
                "application/json",
                json!({"kind": kind, "message": "m"}).to_string(),
            )),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (_, sessions) = admin(&lab, Method::GET, "/api/v1/boot/sessions", None).await;
        assert_eq!(sessions[0]["status"], status);
    }
    let (s, t) = send(&lab.device, Method::POST, "/device/v1/enroll", ip, None,
        Some(("application/json", json!({"token": token, "platform": "linux", "serial": "DEB-SER-0001", "hostname": "deb-1"}).to_string()))).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
}

/// Images and machines carry a processor architecture; a profile whose image is for another one
/// is refused when an admin approves or registers the machine, and at the boot menu.
#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn images_install_only_on_machines_of_their_architecture(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;
    // The lab ISO has no EFI folder: not recorded, so every machine may boot it (as before).
    let (_, images) = admin(&lab, Method::GET, "/api/v1/boot/images", None).await;
    assert!(images[0]["arch"].is_null(), "{images}");
    // An Arm64 image, by the admin's word (aliases accepted), and its profile.
    let (_, img) = admin(&lab, Method::GET, "/api/v1/boot/images", None).await;
    let sha = img[0]["sha256"].as_str().unwrap().to_string();
    let (s, arm) = admin_call(
        &lab,
        "/api/v1/boot/images",
        json!({"name": "Ubuntu Arm", "os_family": "ubuntu", "sha256": sha, "arch": "arm64"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{arm}");
    assert_eq!(arm["arch"], "aarch64");
    let (s, _) = admin_call(
        &lab,
        "/api/v1/boot/images",
        json!({"name": "Bad", "os_family": "ubuntu", "sha256": sha, "arch": "sparc"}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, p) = admin_call(
        &lab,
        "/api/v1/boot/profiles",
        json!({"name": "Ubuntu Arm", "image_id": arm["id"], "device_group_id": lab.group_id}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let arm_profile = p["id"].as_str().unwrap().to_string();

    // An x64 UEFI machine at the menu: its architecture is kept (iPXE names normalised).
    let menu = get(&lab, &menu_uri("00-0c-29-aa-bb-40", "ARCH-0001"), PC).await;
    let host = between(&menu, "/boot/v1/pair?host=", &['&']);
    let (_, hosts) = admin(&lab, Method::GET, "/api/v1/boot/hosts", None).await;
    let h = hosts
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == host.as_str())
        .unwrap();
    assert_eq!(
        (h["arch"].as_str(), h["platform"].as_str()),
        (Some("x86_64"), Some("efi"))
    );

    // Approving it with the Arm64 profile is refused; the x64-or-unknown one is fine.
    let wait = get(&lab, &format!("/boot/v1/pair?host={host}&kind=new"), PC).await;
    let number =
        between(&wait, "Pairing number${esc:string}[3;22H${warn}", &['$']).replace(' ', "");
    let (_, list) = admin(&lab, Method::GET, "/api/v1/boot/pairings", None).await;
    let pid = list[0]["id"].as_str().unwrap().to_string();
    let (s, v) = admin_call(
        &lab,
        &format!("/api/v1/boot/pairings/{pid}/approve"),
        json!({"profile_id": arm_profile, "number": number}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v.to_string().contains("this machine is x64"), "{v}");
    // Giving the known machine the Arm64 profile by hand is refused too.
    let (s, _) = admin(
        &lab,
        Method::PUT,
        &format!("/api/v1/boot/hosts/{host}"),
        Some(json!({"profile_id": arm_profile, "registered": true})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Hardware registered in advance (architecture unknown) with the Arm64 profile: the machine
    // turns out to be x64, so the boot menu explains instead of installing.
    let (s, _) = admin_call(
        &lab,
        "/api/v1/boot/hosts",
        json!({"serial": "ARCH-0002", "profile_id": arm_profile}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let script = get(
        &lab,
        &menu_uri("00-0c-29-aa-bb-41", "ARCH-0002"),
        "192.168.50.41",
    )
    .await;
    assert!(!script.contains("kernel"), "{script}");
    assert!(
        script.contains("the boot image is for Arm64 but this machine is x64"),
        "{script}"
    );
    // An enrolment code for the Arm64 profile, typed at the x64 machine: explained, and not used
    // up (it still works once the profile fits).
    let (s, code) = admin_call(
        &lab,
        "/api/v1/boot/codes",
        json!({"profile_id": arm_profile}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{code}");
    let typed = code["code"].as_str().unwrap().to_string();
    let form = |host: &str| format!("host={host}&code={typed}");
    let (_, body) = send(
        &lab.device,
        Method::POST,
        "/boot/v1/code",
        PC,
        None,
        Some(("application/x-www-form-urlencoded", form(&host))),
    )
    .await;
    assert!(
        body.contains("this machine is x64") && !body.contains("kernel"),
        "{body}"
    );
    let (_, codes) = admin(&lab, Method::GET, "/api/v1/boot/codes", None).await;
    assert_eq!(codes[0]["use_count"], 0, "{codes}");

    // The admin corrects the image (it was an x64 ISO after all): the next boot installs.
    let (s, fixed) = admin(
        &lab,
        Method::PATCH,
        &format!("/api/v1/boot/images/{}", arm["id"].as_str().unwrap()),
        Some(json!({"arch": "x86_64"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{fixed}");
    assert_eq!(fixed["arch"], "x86_64");
    let script = get(
        &lab,
        &menu_uri("00-0c-29-aa-bb-41", "ARCH-0002"),
        "192.168.50.41",
    )
    .await;
    assert!(script.contains("kernel"), "{script}");
}

#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn re_registered_hardware_installs_despite_its_old_entry(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    // Registered, installed once (history), then deleted: the entry stays, unregistered. The
    // same machine registered again by its MAC must install, not boot its disk.
    let lab = lab(&pool).await;
    let mac = "00:0c:29:aa:bb:40";
    let (s, first) = admin_call(
        &lab,
        "/api/v1/boot/hosts",
        json!({"macs": [mac], "profile_id": lab.profile_id}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let ip = "192.168.50.40";
    let script = get(&lab, &menu_uri("00-0c-29-aa-bb-40", "SER-RE-0040"), ip).await;
    assert!(script.contains("kernel "), "{script}");
    let id = first["id"].as_str().unwrap().to_string();
    let (s, _) = admin(
        &lab,
        Method::DELETE,
        &format!("/api/v1/boot/hosts/{id}"),
        None,
    )
    .await;
    assert!(s.is_success(), "{s}");
    let (s, _) = admin_call(
        &lab,
        "/api/v1/boot/hosts",
        json!({"macs": [mac], "profile_id": lab.profile_id}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let again = get(&lab, &menu_uri("00-0c-29-aa-bb-40", "SER-RE-0040"), ip).await;
    assert!(
        again.contains("kernel "),
        "the new registration installs: {again}"
    );
}

#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn registered_machine_rebooting_mid_install_boots_its_disk(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;
    let (s, _) = admin_call(
        &lab,
        "/api/v1/boot/hosts",
        json!({"macs": ["00:0c:29:aa:bb:30"], "profile_id": lab.profile_id}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let ip = "192.168.50.30";
    let script = get(&lab, &menu_uri("00-0c-29-aa-bb-30", "SER-MID-0030"), ip).await;
    assert!(script.contains("kernel "), "{script}");
    let key = between(&script, "/boot/v1/s/", &['/']);
    let (s, _) = send(
        &lab.device,
        Method::POST,
        &format!("/boot/v1/s/{key}/events"),
        ip,
        None,
        Some((
            "application/json",
            json!({"kind": "installed", "message": "OS installed"}).to_string(),
        )),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let again = get(&lab, &menu_uri("00-0c-29-aa-bb-30", "SER-MID-0030"), ip).await;
    assert!(
        again.contains("install is finishing") && !again.contains("kernel "),
        "{again}"
    );
}

/// Windows 7, 8 and 8.1: the first boot downloads the profile's prerequisites and checks the
/// network (`ping`) after Windows PE has applied the image; those two routes open only in the
/// first boot and close again once the install enrolled (lab, 4 Dec 2026: they were closed with
/// the install routes, so a Windows 7 first boot got 404 for its updates).
#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn windows7_first_boot_gets_its_prerequisites(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;
    let store = mdm_content::ContentStore::new(&lab._dir);
    let iso = mdm_netboot::iso::testing::build_iso_dirs(&[
        (
            "boot",
            &[("bcd", b"BCD".as_slice()), ("boot.sdi", b"SDI".as_slice())],
        ),
        (
            "sources",
            &[
                ("boot.wim", b"MSWIM-boot".as_slice()),
                ("install.wim", b"MSWIM-install".as_slice()),
            ],
        ),
    ]);
    let mut conn = pool.acquire().await.unwrap();
    let stored = store.put_bytes(&iso, 1 << 30).await.unwrap();
    mdm_db::apps::register_blob(
        &mut conn,
        DEFAULT_TENANT_ID,
        &stored.sha256,
        stored.size as i64,
        "application/x-iso9660-image",
        Some("win7.iso"),
        "test",
    )
    .await
    .unwrap();
    let msu = store
        .put_bytes(b"MSU-SERVICING-STACK", 1 << 20)
        .await
        .unwrap();
    mdm_db::apps::register_blob(
        &mut conn,
        DEFAULT_TENANT_ID,
        &msu.sha256,
        msu.size as i64,
        "application/octet-stream",
        Some("windows6.1-kb4490628-x64.msu"),
        "test",
    )
    .await
    .unwrap();
    let (s, img) = admin_call(&lab, "/api/v1/boot/images",
        json!({"name": "Windows 7", "os_family": "windows", "version": "6.1.7601", "sha256": stored.sha256})).await;
    assert_eq!(s, StatusCode::CREATED, "{img}");
    let (s, p) = admin_call(&lab, "/api/v1/boot/profiles",
        json!({"name": "Windows 7", "image_id": img["id"], "device_group_id": lab.group_id,
               "settings": {"windows_edition": "Windows 7 ULTIMATE",
                            "windows_prereqs": [{"name": "windows6.1-kb4490628-x64.msu", "sha256": msu.sha256}]}})).await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let (s, _) = admin_call(
        &lab,
        "/api/v1/boot/hosts",
        json!({"serial": "WIN7-SER-0001", "profile_id": p["id"], "hostname": "win7-pc"}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    let ip = "192.168.50.27";
    let script = get(&lab, &menu_uri("00-0c-29-aa-bb-27", "WIN7-SER-0001"), ip).await;
    // Windows PE of Windows 7 boots with MyDM's one-processor BCD and the win7 agent.
    assert!(
        script.contains(&format!(
            "initrd -n BCD {BASE}/boot/v1/loader/bcd-onecpu BCD"
        )),
        "{script}"
    );
    assert!(script.contains("variant=win7"));
    let key = between(&script, "/boot/v1/s/", &['/']);
    let prereq = format!("/boot/v1/s/{key}/prereq/{}", msu.sha256);
    let ping = format!("/boot/v1/s/{key}/ping");
    // While Windows PE installs: not yet.
    let (s, _) = send(&lab.device, Method::GET, &prereq, ip, None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let fb = get(&lab, &format!("/boot/v1/s/{key}/firstboot.ps1"), ip).await;
    assert!(
        fb.contains(&format!("{BASE}/boot/v1/s/{key}")) && fb.contains("/ping"),
        "{fb}"
    );
    assert!(fb.contains("bcdedit.exe /deletevalue '{current}' onecpu"));
    assert!(
        fb.contains("DisableFirstRunCustomize /t REG_DWORD /d 1")
            && fb.contains(r"Control\Network\NewNetworkWindowOff"),
        "IE first-run setup turned off"
    );
    // Windows applied: the first boot gets its updates and its ping, from this address only.
    let (s, _) = send(
        &lab.device,
        Method::POST,
        &format!("/boot/v1/s/{key}/events"),
        ip,
        None,
        Some((
            "application/json",
            json!({"kind": "installed", "message": "Windows applied"}).to_string(),
        )),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = send(&lab.device, Method::GET, &ping, ip, None, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, body) = send(&lab.device, Method::GET, &prereq, ip, None, None).await;
    assert_eq!((s, body.as_str()), (StatusCode::OK, "MSU-SERVICING-STACK"));
    let other = format!("/boot/v1/s/{key}/prereq/{}", stored.sha256);
    let (s, _) = send(&lab.device, Method::GET, &other, ip, None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "only files the profile lists");
    let (s, _) = send(
        &lab.device,
        Method::GET,
        &prereq,
        "192.168.50.199",
        None,
        None,
    )
    .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "the installed Windows may come up with a new lease"
    );
    let (s, _) = send(
        &lab.device,
        Method::GET,
        &prereq,
        "192.168.50.200",
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "but no third address");
    // Enrolled: closed.
    let token = format!(
        "mdmenr_{}",
        between(&fb, "-Token mdmenr_", &[' ', ';', '}', '\r', '\n', '\''])
    );
    let (s, t) = send(&lab.device, Method::POST, "/device/v1/enroll", ip, None,
        Some(("application/json", json!({"token": token, "platform": "windows", "serial": "WIN7-SER-0001", "hostname": "win7-pc"}).to_string()))).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let (s, _) = send(&lab.device, Method::GET, &ping, ip, None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// Machines that booted from the network without a boot profile get one from the hardware list: a
/// new machine installs at its next boot, a PC that enrolled by itself keeps booting its disk until
/// a reinstall is armed, also after its device is retired.
#[sqlx::test(migrations = "../../crates/mdm-db/migrations")]
async fn profiles_are_assigned_to_machines_that_already_booted(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;
    let new_pc = menu_uri("00-0c-29-aa-bb-50", "SER-NEW-0050");
    let own_pc = menu_uri("00-0c-29-aa-bb-51", "SER-OWN-0051");
    let (new_ip, own_ip) = ("192.168.50.50", "192.168.50.51");
    let host_of = |menu: &str| between(menu, "/boot/v1/pair?host=", &['&']);
    let new_host = host_of(&get(&lab, &new_pc, new_ip).await);
    let own_host = host_of(&get(&lab, &own_pc, own_ip).await);

    // The second one runs Linux and enrolled with a one-liner, not through a network install.
    let (s, tok) = admin_call(
        &lab,
        "/api/v1/enrollment-tokens",
        json!({"description": "by hand", "device_group_id": lab.group_id, "max_uses": 9}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let enroll = |serial: &str, platform: &str| {
        json!({"token": tok["token"], "platform": platform, "serial": serial, "hostname": format!("pc-{}", serial.to_lowercase())}).to_string()
    };
    let mut ids = vec![];
    for (serial, platform) in [
        ("SER-OWN-0051", "linux"),
        ("SER-FAR-0052", "linux"),
        ("SER-WIN-0053", "windows"),
    ] {
        let (s, t) = send(
            &lab.device,
            Method::POST,
            "/device/v1/enroll",
            own_ip,
            None,
            Some(("application/json", enroll(serial, platform))),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        let v: Value = serde_json::from_str(&t).unwrap();
        ids.push(v["device_id"].as_str().unwrap().to_string());
    }

    // The list recognises it by its serial number.
    let list = || admin(&lab, Method::GET, "/api/v1/boot/hosts", None);
    let find = |hosts: &Value, id: &str| {
        let all = hosts.as_array().unwrap();
        all.iter().find(|h| h["id"] == id).unwrap().clone()
    };
    let (_, hosts) = list().await;
    assert!(find(&hosts, &new_host)["device"].is_null(), "{hosts}");
    let own = find(&hosts, &own_host);
    assert_eq!(own["device"]["id"], ids[0].as_str(), "{own}");
    assert_eq!(own["device"]["hostname"], "pc-ser-own-0051");
    assert!(own["device_id"].is_null() && own["last_profile_id"].is_null());

    // Both machines, a device that never booted from the network, a Windows device (the profile
    // installs Ubuntu) and an unknown ID, in one go.
    let nobody = uuid::Uuid::now_v7().to_string();
    let (s, r) = admin_call(
        &lab,
        "/api/v1/boot/hosts/assign",
        json!({"profile_id": lab.profile_id, "host_ids": [new_host, own_host, nobody],
               "device_ids": [ids[1], ids[2]]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["assigned"].as_array().unwrap().len(), 3, "{r}");
    let refused = r["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 2, "{r}");
    assert_eq!(refused[0]["id"], nobody.as_str());
    assert!(
        refused[1]["reason"]
            .as_str()
            .unwrap()
            .contains("windows device"),
        "{r}"
    );
    let (_, hosts) = list().await;
    assert_eq!(find(&hosts, &new_host)["registered"], true);
    let own = find(&hosts, &own_host);
    assert_eq!(own["registered"], false);
    assert_eq!(own["profile_id"], lab.profile_id.as_str());
    assert_eq!(own["device_id"], ids[0].as_str());
    // The refused Windows device left no entry behind.
    assert_eq!(hosts.as_array().unwrap().len(), 3, "{hosts}");

    // The new machine installs; the enrolled one boots its disk and is known by name.
    let script = get(&lab, &new_pc, new_ip).await;
    assert!(script.contains("kernel "), "{script}");
    let menu = get(&lab, &own_pc, own_ip).await;
    assert!(
        menu.contains("choose --default disk") && menu.contains("pc-ser-own-0051"),
        "{menu}"
    );
    // Arming a reinstall takes the assigned profile without naming it.
    let uri = format!("/api/v1/devices/{}/reinstall", ids[0]);
    let (s, h) = admin_call(&lab, &uri, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{h}");
    assert_eq!(h["id"], own_host.as_str());
    assert_eq!(h["reinstall_profile_id"], lab.profile_id.as_str());
    let (s, _) = admin(&lab, Method::DELETE, &uri, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // Retiring the device doesn't turn the assignment into an install nobody asked for.
    sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1::uuid")
        .bind(&ids[0])
        .execute(&pool)
        .await
        .unwrap();
    let menu = get(&lab, &own_pc, own_ip).await;
    assert!(
        menu.contains("choose --default disk") && !menu.contains("kernel "),
        "{menu}"
    );

    // Taking the profile away again; nothing to assign is refused.
    let (s, r) = admin_call(
        &lab,
        "/api/v1/boot/hosts/assign",
        json!({"profile_id": null, "host_ids": [new_host]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["assigned"][0]["registered"], false);
    assert!(r["assigned"][0]["profile_id"].is_null());
    // What it was installed with stays known.
    let (_, hosts) = list().await;
    assert_eq!(
        find(&hosts, &new_host)["last_profile_id"],
        lab.profile_id.as_str()
    );
    let (s, _) = admin_call(
        &lab,
        "/api/v1/boot/hosts/assign",
        json!({"profile_id": lab.profile_id}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        mdm_api::rbac::required(&Method::POST, "/api/v1/boot/hosts/assign"),
        Some("boot.manage")
    );
}

/// ISOs of the server's mounted folder (`MDM_BOOT_IMAGE_DIR`) become boot images without an
/// upload: copied into the content store, checked, and never taken by staging.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn images_from_the_servers_folder(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-boot-folder-{}", uuid::Uuid::now_v7()));
    let images = dir.join("images");
    std::fs::create_dir_all(images.join("Linux")).unwrap();
    let iso = mdm_netboot::iso::testing::build_iso(
        "casper",
        &[
            ("vmlinuz", b"KERNEL".as_slice()),
            ("initrd", b"INITRD".as_slice()),
        ],
    );
    std::fs::write(images.join("Linux/ubuntu-24.04-live-server.iso"), &iso).unwrap();
    std::fs::write(images.join("Linux/ubuntu-broken.iso"), b"not an ISO").unwrap();
    std::fs::write(dir.join("ubuntu-outside.iso"), &iso).unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_content(mdm_content::ContentStore::new(dir.join("content")));
    let call = |app: Router, method: Method, body: Option<Value>| async move {
        let (s, t) = send(
            &app,
            method,
            "/api/v1/boot/folder",
            "127.0.0.1",
            Some(ADMIN),
            body.map(|b| ("application/json", b.to_string())),
        )
        .await;
        (s, serde_json::from_str::<Value>(&t).unwrap_or(Value::Null))
    };

    // Without the folder nothing is offered.
    let app = mdm_api::router(state.clone());
    let (s, v) = call(app.clone(), Method::GET, None).await;
    assert_eq!((s, &v["configured"]), (StatusCode::OK, &json!(false)));
    let (s, _) = call(app, Method::POST, Some(json!({"path": "a.iso"}))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);

    let app = mdm_api::router(state.with_boot_image_dir(&images));
    let (_, v) = call(app.clone(), Method::GET, None).await;
    assert_eq!(v["files"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(v["files"][0]["path"], "Linux/ubuntu-24.04-live-server.iso");
    assert_eq!(v["files"][0]["os_family"], "ubuntu");
    assert!(v["files"][0]["last"].is_null());
    let outside = json!({"path": "../ubuntu-outside.iso"});
    let (s, _) = call(app.clone(), Method::POST, Some(outside)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let mut done = vec![];
    for path in [
        "Linux/ubuntu-24.04-live-server.iso",
        "Linux/ubuntu-broken.iso",
    ] {
        let (s, d) = call(app.clone(), Method::POST, Some(json!({"path": path}))).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{d}");
        for _ in 0..100 {
            let (_, v) = call(app.clone(), Method::GET, None).await;
            let files = v["files"].as_array().unwrap();
            let f = files.iter().find(|f| f["path"] == path).unwrap();
            if f["last"]["status"] != "downloading" {
                done.push(f["last"].clone());
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    assert_eq!(done[0]["status"], "added", "{done:?}");
    assert_eq!(done[0]["name"], "ubuntu-24.04-live-server");
    assert_eq!(done[1]["status"], "failed", "{done:?}");
    let kept = mdm_db::boot::images(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(Some(kept[0].sha256.as_str()), done[0]["sha256"].as_str());
    // The folder itself is untouched.
    assert_eq!(
        std::fs::read(images.join("Linux/ubuntu-24.04-live-server.iso")).unwrap(),
        iso
    );

    // A copy a restart cut off is failed by mdm-api, never picked up by staging.
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::boot_downloads::start_folder_copy(
        &mut conn,
        DEFAULT_TENANT_ID,
        "x",
        "ubuntu",
        "folder:x.iso",
        "test",
    )
    .await
    .unwrap()
    .unwrap();
    use mdm_db::boot_downloads as dl;
    assert_eq!(
        dl::requeue_interrupted(&pool, DEFAULT_TENANT_ID)
            .await
            .unwrap(),
        0
    );
    assert!(dl::claim(&pool, DEFAULT_TENANT_ID, 0)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        dl::fail_interrupted_copies(&pool, DEFAULT_TENANT_ID)
            .await
            .unwrap(),
        1
    );
    std::fs::remove_dir_all(dir).ok();
}

/// A boot address belongs to one tenant: at another tenant's address nothing of the first one
/// works, although both use the same database and content store.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn another_tenants_boot_address_knows_nothing(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let lab = lab(&pool).await;
    let second = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'second')")
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();
    let theirs = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_content(mdm_content::ContentStore::new(&lab._dir))
            .with_boot(mdm_device::boot::BootConfig {
                base_url: BASE.into(),
                base_url6: None,
                tenant_id: second,
                upstream: false,
                bootstrap_url: BASE.into(),
                server_url: "https://second.lan:8443".into(),
                ca_sha256: Some("cd".repeat(32)),
                loader_dir: None,
            }),
    );
    let (s, c) = admin_call(
        &lab,
        "/api/v1/boot/codes",
        json!({"profile_id": lab.profile_id, "max_uses": 1}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    let code = c["code"].as_str().unwrap().to_string();
    let (s, h) = admin_call(
        &lab,
        "/api/v1/boot/hosts",
        json!({"macs": ["00:0C:29:AA:BB:07"], "profile_id": lab.profile_id}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{h}");

    // Hardware registered here is an unknown machine there; the code isn't valid there.
    let menu = menu_uri("00-0c-29-aa-bb-07", "SER-ISO-0007");
    let (s, t) = send(&theirs, Method::GET, &menu, PC, None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        !t.contains("kernel ") && !t.contains("Ubuntu desktop"),
        "{t}"
    );
    let their_host = between(&t, "/boot/v1/pair?host=", &['&']);
    let form = |host: &str| {
        Some((
            "application/x-www-form-urlencoded",
            format!("host={host}&code={code}"),
        ))
    };
    let post = |body| send(&theirs, Method::POST, "/boot/v1/code", PC, None, body);
    let (_, t) = post(form(&their_host)).await;
    assert!(t.contains("not valid"), "{t}");
    // A machine recorded here can't be named there.
    let ours = get(&lab, &menu_uri("00-0c-29-aa-bb-08", "SER-ISO-0008"), PC).await;
    let our_host = between(&ours, "/boot/v1/pair?host=", &['&']);
    assert_ne!(our_host, their_host);
    let (s, _) = post(form(&our_host)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let pair = format!("/boot/v1/pair?host={our_host}&kind=new");
    let (s, _) = send(&theirs, Method::GET, &pair, PC, None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let waiting = get(&lab, &pair, PC).await;
    let key = between(&waiting, "/boot/v1/pair/", &['\n', ' ', '?', '/']);
    let poll = format!("/boot/v1/pair/{key}");
    let (_, t) = send(&theirs, Method::GET, &poll, PC, None, None).await;
    assert!(t.contains("unknown pairing"), "{t}");
    assert!(!get(&lab, &poll, PC).await.contains("unknown pairing"));

    // The code still works here, and what it starts can't be read there: not the answer file,
    // not its events, not the image.
    let (_, script) = send(
        &lab.device,
        Method::POST,
        "/boot/v1/code",
        PC,
        None,
        form(&our_host),
    )
    .await;
    let key = between(&script, "/boot/v1/s/", &['/']);
    let image = format!("/boot/v1/images/{}/casper/vmlinuz", lab.image_id);
    for uri in [
        format!("/boot/v1/s/{key}/user-data"),
        format!("/boot/v1/s/{key}/meta-data"),
        format!("/boot/v1/s/{key}/ping"),
        image.clone(),
    ] {
        let (s, t) = send(&theirs, Method::GET, &uri, PC, None, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri}: {t}");
    }
    let event = json!({"event_type": "finish", "name": "subiquity/Install", "result": "SUCCESS"});
    let (s, _) = send(
        &theirs,
        Method::POST,
        &format!("/boot/v1/s/{key}/events"),
        PC,
        None,
        Some(("application/json", event.to_string())),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(get(&lab, &image, PC).await, "KERNEL");
    install_and_enroll(&lab, &script, PC, "SER-ISO-0008").await;
}
