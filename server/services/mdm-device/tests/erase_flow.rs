// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Erasing Windows and Linux devices (docs/contracts/v1.md §53): only devices that say they can
//! get the command, its parameters come from the server, the install session starts with a key
//! only the device knows, and a device that calls in again is noticed without getting access.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use mdm_core::{secrets, DEFAULT_TENANT_ID};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const BASE: &str = "http://mdm.lan:8081";

struct Lab {
    pool: PgPool,
    st: mdm_api::AppState,
    api: Router,
    dev: Router,
    profile: String,
    group: String,
}

async fn raw(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder().method(m).uri(uri);
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let req = match body {
        Some(v) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let r = app.clone().oneshot(req).await.unwrap();
    let s = r.status();
    (
        s,
        r.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
}

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (s, b) = raw(app, m, uri, bearer, body).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn admin(l: &Lab, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call(&l.api, m, uri, Some(ADMIN), body).await
}

async fn signing(app: &Router) {
    let root = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let post = |uri: String, b: Value| {
        let app = app.clone();
        async move {
            let (s, v) = call(&app, Method::POST, &uri, Some(ADMIN), Some(b)).await;
            assert!(s.is_success(), "{uri}: {s} {v}");
            v
        }
    };
    let v = post(
        "/api/v1/key-manifests/trust-roots".into(),
        json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())}),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let v = post("/api/v1/keys".into(), json!({"role": role})).await;
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let (_, draft) = call(
        app,
        Method::GET,
        "/api/v1/key-manifests/draft",
        Some(ADMIN),
        None,
    )
    .await;
    let m: mdm_core::envelope::KeyManifest = serde_json::from_value(draft).unwrap();
    let env = mdm_core::envelope::Envelope::sign(
        mdm_core::keys::PayloadType::KeyManifest,
        &root_kid,
        &root,
        &m,
    )
    .unwrap();
    post("/api/v1/key-manifests".into(), json!({"envelope": env})).await;
    for k in kids {
        post(format!("/api/v1/keys/{k}/activate"), json!({})).await;
    }
}

async fn lab(opts: PgPoolOptions, connect: PgConnectOptions) -> Lab {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-erase-{}", Uuid::now_v7()));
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
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let st = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone())
        .with_content(store.clone())
        .with_netboot_url(BASE);
    let api = mdm_api::router(st.clone());
    let dev = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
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
    signing(&api).await;
    let mut l = Lab {
        pool,
        st,
        api,
        dev,
        profile: String::new(),
        group: String::new(),
    };
    let (_, img) = admin(&l, Method::POST, "/api/v1/boot/images", Some(json!({"name": "Ubuntu 24.04", "os_family": "ubuntu", "version": "24.04", "sha256": stored.sha256}))).await;
    let (_, g) = admin(
        &l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Spares"})),
    )
    .await;
    l.group = g["id"].as_str().unwrap().into();
    let (s, p) = admin(&l, Method::POST, "/api/v1/boot/profiles", Some(json!({"name": "Spare PC", "image_id": img["id"], "device_group_id": l.group, "settings": {"hostname": "spare-{serial}"}}))).await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    l.profile = p["id"].as_str().unwrap().into();
    l
}

/// An enrolled device; `erase` is what its agent reports (`Null`: an older agent).
async fn enroll(l: &Lab, platform: &str, serial: &str, erase: Value) -> (String, String) {
    let (_, t) = admin(
        l,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": platform})),
    )
    .await;
    let mut mdm = json!({"capabilities": []});
    if !erase.is_null() {
        mdm["erase"] = erase;
    }
    let (s, e) = call(
        &l.dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": t["token"], "platform": platform, "serial": serial, "hostname": "pc",
                    "inventory": {"sections": {"mdm": mdm}}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    (
        e["device_id"].as_str().unwrap().into(),
        e["device_credential"].as_str().unwrap().into(),
    )
}

async fn wipe(l: &Lab, id: &str, extra: Value) -> (StatusCode, Value) {
    let mut b = json!({"type": "wipe"});
    for (k, v) in extra.as_object().unwrap() {
        b[k] = v.clone();
    }
    admin(
        l,
        Method::POST,
        &format!("/api/v1/devices/{id}/commands"),
        Some(b),
    )
    .await
}

async fn view(l: &Lab, id: &str) -> Value {
    admin(l, Method::GET, &format!("/api/v1/devices/{id}/erase"), None)
        .await
        .1
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn only_computers_that_can_are_erased(opts: PgPoolOptions, connect: PgConnectOptions) {
    let l = lab(opts, connect).await;
    let (old, _) = enroll(&l, "windows", "SN-OLD1", Value::Null).await;
    let (no, _) = enroll(
        &l,
        "windows",
        "SN-NO1",
        json!({"reason": "Windows' recovery environment is off"}),
    )
    .await;
    let (yes, cred) = enroll(&l, "windows", "SN-YES1", json!({"how": "windows_reset"})).await;
    assert_eq!(view(&l, &old).await["support"], "not_reported");
    let (s, v) = wipe(&l, &old, json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = wipe(&l, &no, json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(v.to_string().contains("recovery environment is off"), "{v}");
    // Nothing a caller sends reaches the signed command.
    let (s, v) = wipe(&l, &yes, json!({"params": {"reinstall": {"cmdline": "x"}}})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["params"], json!({}));
    let cmd = v["id"].as_str().unwrap().to_string();

    // Starting: only the device of the command, only while it is open.
    let start = |c: &str, id: &str| {
        let (dev, c, id) = (l.dev.clone(), c.to_string(), id.to_string());
        async move {
            call(
                &dev,
                Method::POST,
                "/device/v1/erase/start",
                Some(&c),
                Some(json!({"command_id": id})),
            )
            .await
            .0
        }
    };
    let (_, other) = enroll(&l, "windows", "SN-OTHER1", json!({"how": "windows_reset"})).await;
    assert_eq!(start(&other, &cmd).await, StatusCode::NOT_FOUND);
    assert_eq!(start(&cred, &cmd).await, StatusCode::NO_CONTENT);
    assert_eq!(view(&l, &yes).await["last"]["how"], "windows_reset");
    let (s, _) = call(
        &l.dev,
        Method::POST,
        "/device/v1/acks",
        Some(&cred),
        Some(json!({"results": [{"command_id": cmd, "status": "done"}]})),
    )
    .await;
    assert!(s.is_success());
    let (_, d) = admin(&l, Method::GET, &format!("/api/v1/devices/{yes}"), None).await;
    assert_eq!(d["status"], "retired");
    assert_ne!(start(&cred, &cmd).await, StatusCode::NO_CONTENT);

    // The certificate of an erased device shows up again: noticed once, and only later.
    let sha = "cd".repeat(32);
    let ca: Uuid = Uuid::now_v7();
    sqlx::query("INSERT INTO cert_authorities (id, tenant_id, role, status, created_by) VALUES ($1, $2, 'device_identity', 'active', 'test')")
        .bind(ca).bind(DEFAULT_TENANT_ID).execute(&l.pool).await.unwrap();
    sqlx::query("INSERT INTO issued_certs (sha256, tenant_id, ca_id, device_id, serial_hex, subject, not_before, not_after, revoked_at) VALUES ($1, $2, $3, $4, '01', 'x', now(), now() + interval '1 day', now())")
        .bind(&sha).bind(DEFAULT_TENANT_ID).bind(ca).bind(Uuid::parse_str(&yes).unwrap()).execute(&l.pool).await.unwrap();
    assert_eq!(
        mdm_db::erases::came_back(&l.pool, &sha).await.unwrap(),
        None
    );
    sqlx::query("UPDATE device_erases SET started_at = now() - interval '1 hour'")
        .execute(&l.pool)
        .await
        .unwrap();
    assert!(mdm_db::erases::came_back(&l.pool, &sha)
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        mdm_db::erases::came_back(&l.pool, &sha).await.unwrap(),
        None
    );
    assert!(view(&l, &yes).await["last"]["back_at"].is_string());
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn linux_is_reinstalled_from_a_signed_profile(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    let (id, cred) = enroll(&l, "linux", "SN-LNX1", json!({"how": "linux_reinstall"})).await;
    assert_eq!(view(&l, &id).await["needs_boot_profile"], true);
    let (s, v) = wipe(&l, &id, json!({})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = wipe(&l, &id, json!({"boot_profile_id": Uuid::now_v7()})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // Installing an OS needs its own permission: a role with only `device.wipe` is refused.
    let (s, r) = admin(&l, Method::POST, "/api/v1/roles", Some(json!({"name": "Wiper", "permissions": ["device.view", "device.command", "device.wipe"]}))).await;
    assert!(s.is_success(), "{r}");
    let (s, t) = admin(
        &l,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "wiper", "role": r["role"].as_str().unwrap_or("custom:wiper")})),
    )
    .await;
    assert!(s.is_success(), "{t}");
    let (s, v) = call(
        &l.api,
        Method::POST,
        &format!("/api/v1/devices/{id}/commands"),
        t["token"].as_str(),
        Some(json!({"type": "wipe", "boot_profile_id": l.profile})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");

    let (s, v) = wipe(&l, &id, json!({"boot_profile_id": l.profile})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let r: mdm_core::erase::Reinstall =
        serde_json::from_value(v["params"]["reinstall"].clone()).unwrap();
    assert_eq!(r.validate(), Ok(()));
    assert_eq!(r.kernel.sha256, format!("{:x}", Sha256::digest(b"KERNEL")));
    assert!(r.cmdline.contains("http://mdm.lan:8081/boot/v1/s/{key}/"));
    let cmd = v["id"].as_str().unwrap();
    for (file, body) in [("kernel", b"KERNEL"), ("initrd", b"INITRD")] {
        let uri = format!("/device/v1/erase/{cmd}/{file}");
        let (s, b) = raw(&l.dev, Method::GET, &uri, Some(&cred), None).await;
        assert_eq!((s, b.as_slice()), (StatusCode::OK, body.as_slice()));
        let (_, other) = enroll(&l, "linux", &format!("SN-{file}"), Value::Null).await;
        let (s, _) = raw(&l.dev, Method::GET, &uri, Some(&other), None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    // The key stays on the device: the server gets its hash, and the install answers to it.
    let key = secrets::generate_secret("mdmboot");
    assert!(mdm_core::erase::valid_key(
        key.trim_start_matches("mdmboot_")
    ));
    let body = |h: Value| Some(json!({"command_id": cmd, "key_hash": h}));
    let uri = "/device/v1/erase/start";
    let (s, _) = call(&l.dev, Method::POST, uri, Some(&cred), body(Value::Null)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(
        &l.dev,
        Method::POST,
        uri,
        Some(&cred),
        body(json!(secrets::hash_secret(&key))),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    let (host, group, status): (Option<String>, Option<Uuid>, String) = sqlx::query_as(
        "SELECT hostname, device_group_id, status FROM boot_sessions WHERE started_via = 'erase'",
    )
    .fetch_one(&l.pool)
    .await
    .unwrap();
    assert_eq!(host.as_deref(), Some("spare-snlnx1"));
    assert_eq!(group, Some(l.group.parse().unwrap()));
    assert_eq!(status, "approved");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn replacements_erase_only_what_can_be_erased(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    let (old, _) = enroll(&l, "linux", "SN-R1", Value::Null).await;
    let replace = |id: &str, b: Value| {
        let (api, uri) = (l.api.clone(), format!("/api/v1/devices/{id}/replace"));
        async move { call(&api, Method::POST, &uri, Some(ADMIN), Some(b)).await }
    };
    let (_, p) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/devices/{old}/replace/preview"),
        None,
    )
    .await;
    assert_eq!(p["retire_old"], json!(["retire"]), "{p}");
    let (s, v) = replace(&old, json!({"retire_old": "wipe_on_contact"})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = replace(&old, json!({})).await;
    assert!(s.is_success(), "computers are only retired by default: {v}");

    let (id, _) = enroll(&l, "linux", "SN-R2", json!({"how": "linux_reinstall"})).await;
    let (s, _) = replace(&id, json!({"retire_old": "wipe_on_contact"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a boot profile is needed");
    let (s, v) = replace(
        &id,
        json!({"retire_old": "wipe_on_contact", "boot_profile_id": l.profile}),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (s, e) = call(
        &l.dev,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(
            json!({"token": v["token"], "platform": "linux", "serial": "SN-R3", "hostname": "new"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let round = mdm_api::replace::run_once(&l.st).await.unwrap();
    assert_eq!(round.wipes_sent, 1);
    let params: Value =
        sqlx::query_scalar("SELECT params FROM device_commands WHERE device_id = $1")
            .bind(Uuid::parse_str(&id).unwrap())
            .fetch_one(&l.pool)
            .await
            .unwrap();
    assert_eq!(params["reinstall"]["profile_id"], l.profile.as_str());
}

/// With `devices.replace_approval` required, erasing through a replacement waits for a second
/// admin like any other replacement, and the boot profile chosen when asking is the one used.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_erase_through_a_replacement_waits_for_approval(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let l = lab(opts, connect).await;
    let (s, v) = admin(
        &l,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"devices.replace_approval": "required"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, t) = admin(
        &l,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "second", "role": "admin"})),
    )
    .await;
    let second = t["token"].as_str().unwrap().to_string();
    let (id, _) = enroll(&l, "linux", "SN-AP1", json!({"how": "linux_reinstall"})).await;

    let url = format!("/api/v1/devices/{id}/replace");
    let (s, _) = admin(
        &l,
        Method::POST,
        &url,
        Some(json!({"retire_old": "wipe_now"})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a boot profile is needed when asking"
    );
    let (s, r) = admin(
        &l,
        Method::POST,
        &url,
        Some(json!({"retire_old": "wipe_now", "boot_profile_id": l.profile})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{r}");
    assert_eq!(r["replacement"]["status"], "waiting_approval");
    assert!(
        sent_params(&l.pool, &id).await.is_empty(),
        "nothing is erased before the approval"
    );
    let rid = r["replacement_id"].as_str().unwrap().to_string();
    let step = |what: &str| format!("/api/v1/replacements/{rid}/{what}");

    let (s, _) = admin(&l, Method::POST, &step("approve"), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "not by whoever asked");
    let (s, v) = call(&l.api, Method::POST, &step("approve"), Some(&second), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        sent_params(&l.pool, &id).await.is_empty(),
        "approving erases nothing yet"
    );

    let (s, v) = admin(&l, Method::POST, &step("start"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sent = sent_params(&l.pool, &id).await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["reinstall"]["profile_id"], l.profile.as_str());
}

async fn sent_params(pool: &PgPool, device: &str) -> Vec<Value> {
    sqlx::query_scalar("SELECT params FROM device_commands WHERE device_id = $1")
        .bind(Uuid::parse_str(device).unwrap())
        .fetch_all(pool)
        .await
        .unwrap()
}
