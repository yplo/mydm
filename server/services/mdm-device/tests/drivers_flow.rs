// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Driver updates from the MDM's cache (PLAN.md, "Driver updates from Windows Update"): a Windows
//! device reports its hardware (`pnp_devices`), a candidate driver from the catalog counts it, an
//! approval within the cache cap waits until staging kept the file, then the group's managed
//! `Drivers: <group>` policy carries it to the device; rolling back sends `uninstall`. A device
//! whose agent doesn't report `pnp_devices` is simply not counted.
//! Needs `DATABASE_URL`; each test gets a fresh database.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    api::{EnrollResponse, SyncResponse},
    envelope::{Envelope, KeyManifest, TrustStore},
    keys::PayloadType,
    policy::{merge, GroupManifest, PolicyVersion},
    Platform, DEFAULT_TENANT_ID,
};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures/authenticode"
);

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap()
}

/// One content store per test process (files by SHA-256, so tests can share it).
fn store() -> mdm_content::ContentStore {
    mdm_content::ContentStore::new(std::env::temp_dir().join("mdm-drivers-flow-content"))
}

/// Put a file in the content store and register it to the tenant, as an upload would.
async fn upload(pool: &PgPool, bytes: &[u8]) -> String {
    let s = store().put_bytes(bytes, 1 << 20).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::apps::register_blob(
        &mut conn,
        DEFAULT_TENANT_ID,
        &s.sha256,
        bytes.len() as i64,
        "application/vnd.ms-cab-compressed",
        Some("x.cab"),
        "test",
    )
    .await
    .unwrap();
    s.sha256
}

struct Lab {
    state: mdm_api::AppState,
    admin: Router,
    device: Router,
    root: SigningKey,
    root_kid: String,
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    call_h(app, method, uri, bearer, body, None).await
}

async fn call_h(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
    if_none_match: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    if let Some(e) = if_none_match {
        req = req.header(header::IF_NONE_MATCH, e);
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn admin(l: &Lab, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let (s, _, v) = call(&l.admin, method, uri, Some(ADMIN), body).await;
    (s, v)
}

/// The offline ceremony: fetch the draft, sign it with the root, publish.
async fn sign_and_publish_manifest(l: &Lab) -> i64 {
    let (s, draft) = admin(l, Method::GET, "/api/v1/key-manifests/draft", None).await;
    assert_eq!(s, StatusCode::OK, "{draft}");
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &l.root_kid, &l.root, &m).unwrap();
    let (s, v) = admin(
        l,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["version"].as_i64().unwrap()
}

async fn new_online_key(l: &Lab, role: &str) -> String {
    let (s, v) = admin(l, Method::POST, "/api/v1/keys", Some(json!({"role": role}))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["status"], "next");
    v["kid"].as_str().unwrap().to_string()
}

async fn setup(pool: &PgPool) -> Lab {
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    // Driver files must be signed under the test root of mdm-feeds' signed test cabinets.
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone())
        .with_content(store())
        .with_driver_roots(mdm_feeds::authenticode::Roots::from_der(vec![fixture(
            "root.cer",
        )]));
    let admin_app = mdm_api::router(state.clone());
    let device = mdm_device::router(
        mdm_device::AppState::new(mdm_db::roles::as_device(pool))
            .with_kek(kek)
            .with_content(store()),
    );
    let root = SigningKey::from_bytes(&[9; 32]);
    let mut l = Lab {
        state,
        admin: admin_app,
        device,
        root,
        root_kid: String::new(),
    };
    let pk = mdm_core::envelope::b64(l.root.verifying_key().as_bytes());
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["status"], "active");
    l.root_kid = v["kid"].as_str().unwrap().to_string();

    let pk_kid = new_online_key(&l, "policy").await;
    let ck_kid = new_online_key(&l, "command").await;
    // A key can't be activated before a manifest announces it.
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/keys/{pk_kid}/activate"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(sign_and_publish_manifest(&l).await, 1);
    for kid in [&pk_kid, &ck_kid] {
        let (s, v) = admin(
            &l,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    l
}

struct Agent {
    credential: String,
    trust: TrustStore,
}

async fn enroll_windows(l: &Lab, group: &Value, serial: &str) -> Agent {
    enroll_on(l, group, serial, "windows").await
}

async fn enroll_on(l: &Lab, group: &Value, serial: &str, platform: &str) -> Agent {
    let (s, tok) = admin(
        l,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(json!({"platform": platform, "device_group_id": group["id"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/enroll",
        None,
        Some(json!({"token": tok["token"], "platform": platform, "serial": serial, "hostname": format!("pc-{serial}")})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let e: EnrollResponse = serde_json::from_value(v).unwrap();
    let mut trust = TrustStore::new(e.tenant_id, e.trust_roots.clone());
    assert!(trust
        .accept_manifest(e.key_manifest.as_ref().unwrap())
        .unwrap());
    Agent {
        credential: e.device_credential,
        trust,
    }
}

async fn sync(l: &Lab, a: &mut Agent) -> SyncResponse {
    let uri = format!("/device/v1/sync?km={}", a.trust.manifest_version());
    let (s, _, v) = call(&l.device, Method::GET, &uri, Some(&a.credential), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r: SyncResponse = serde_json::from_value(v).unwrap();
    for m in &r.key_manifests {
        a.trust.accept_manifest(m).unwrap();
    }
    r
}

const NIC: &str = "PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086";
const DRIVER: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
const BIG: &str = "22222222-aaaa-4bbb-8ccc-000000000002";

async fn report_hardware(l: &Lab, a: &Agent, version: &str) {
    report_hardware_from(l, a, version, None).await
}

async fn report_hardware_from(l: &Lab, a: &Agent, version: &str, origin: Option<&str>) {
    let mut driver = json!({"inf": "oem12.inf", "provider": "Intel", "version": version});
    if let Some(o) = origin {
        driver["origin"] = json!(o);
    }
    let (s, _, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&a.credential),
        Some(json!({"sections": {
            "hardware": {"manufacturer": "Dell Inc.", "arch": "x86_64"},
            "pnp_devices": {"devices": [
                {"instance_id": "PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086\\3&1&0&FE", "class": "Net",
                 "hardware_ids": [format!("{NIC}&REV_10"), NIC, "PCI\\VEN_8086&DEV_15BB"],
                 "compatible_ids": ["PCI\\CC_020000"], "problem": 0,
                 "driver": driver},
                {"instance_id": "SWD\\MMDEVAPI\\X", "hardware_ids": ["SWD\\MMDEVAPI"]}
            ]}
        }})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["changed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "pnp_devices"),
        "{v}"
    );
}

fn drivers_setting(r: &SyncResponse, a: &Agent) -> Option<Value> {
    setting_on(r, a, Platform::Windows, "windows.driver_updates")
}

fn setting_on(r: &SyncResponse, a: &Agent, platform: Platform, name: &str) -> Option<Value> {
    let now = Utc::now();
    let gm: GroupManifest = a.trust.open(r.group_manifests.last()?, now).ok()?;
    let ps: Vec<PolicyVersion> = r
        .policies
        .iter()
        .map(|e| a.trust.open(e, now).unwrap())
        .collect();
    merge(&gm.policies, &ps, platform)
        .settings
        .into_iter()
        .find(|s| s.setting.type_name() == name)
        .map(|s| s.setting.value)
}

fn candidate(id: &str, title: &str, version: &str, size: i64) -> mdm_db::drivers::Candidate {
    mdm_db::drivers::Candidate {
        update_id: id.into(),
        title: title.into(),
        driver_class: Some("Networking".into()),
        provider: Some("Intel".into()),
        version: Some(version.into()),
        hardware_ids: vec!["pci\\ven_8086&dev_15bb".into()],
        size: Some(size),
        ..Default::default()
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn approved_driver_reaches_the_group_once_kept(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (_, group) = admin(
        &l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Laptops"})),
    )
    .await;
    let group_id = group["id"].as_str().unwrap().to_string();
    let mut a = enroll_windows(&l, &group, "W1").await;
    // An older agent: enrolled, never reports pnp_devices.
    let _old = enroll_windows(&l, &group, "W2").await;
    report_hardware(&l, &a, "12.19.2.66").await;

    // Staging's work list is the fleet's NIC, and it found a candidate.
    let fleet = mdm_db::drivers::fleet_hardware(&pool, DEFAULT_TENANT_ID, None)
        .await
        .unwrap();
    let ids = mdm_db::drivers::lookup_ids(&fleet);
    assert_eq!(ids.keys().collect::<Vec<_>>(), vec![NIC]);
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::drivers::upsert(
        &mut conn,
        DEFAULT_TENANT_ID,
        &candidate(
            DRIVER,
            "Intel Net Driver Update (12.19.2.68)",
            "12.19.2.68",
            295_657,
        ),
        NIC,
    )
    .await
    .unwrap();

    let (s, list) = admin(&l, Method::GET, "/api/v1/drivers", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list["drivers"][0]["devices_needing"], 1, "{list}");
    assert_eq!(list["devices"], json!({"windows": 2, "reporting": 1}));
    assert_eq!(list["drivers"][0]["devices_own_driver"], 0, "{list}");
    // A driver that didn't come from Windows isn't replaced: not counted, and the list says so.
    report_hardware_from(&l, &a, "12.19.2.66", Some("other")).await;
    let (_, own) = admin(&l, Method::GET, "/api/v1/drivers", None).await;
    assert_eq!(own["drivers"][0]["devices_needing"], 0, "{own}");
    assert_eq!(own["drivers"][0]["devices_own_driver"], 1, "{own}");
    report_hardware_from(&l, &a, "12.19.2.66", Some("windows_update")).await;
    let (s, one) = admin(&l, Method::GET, &format!("/api/v1/drivers/{DRIVER}"), None).await;
    assert_eq!(s, StatusCode::OK, "{one}");
    assert_eq!(
        one["devices"][0]["hardware"]["driver"]["version"],
        "12.19.2.66"
    );
    let name = one["devices"][0]["hostname"].as_str().unwrap_or_default();
    assert!(name.starts_with("pc-"), "{one}");

    // Larger than the largest driver file allowed: refused.
    let (s, v) = admin(
        &l,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"drivers.cache_max_file_mb": 1}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    mdm_db::drivers::upsert(
        &mut conn,
        DEFAULT_TENANT_ID,
        &candidate(BIG, "Big driver", "31.0.1", 800 << 20),
        NIC,
    )
    .await
    .unwrap();
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/drivers/{BIG}/approve"),
        Some(json!({"group_id": group_id})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // Approved for the group: nothing for devices until staging kept the file.
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/drivers/{DRIVER}/approve"),
        Some(json!({"group_id": group_id, "reason": "NIC drops"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let r = sync(&l, &mut a).await;
    assert!(drivers_setting(&r, &a).is_none());
    let fetch = mdm_db::drivers::to_fetch(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert_eq!(fetch.len(), 1);
    assert_eq!(fetch[0].update_id, DRIVER);

    let sha = "ab".repeat(32);
    mdm_db::drivers::set_file(
        &mut conn,
        DEFAULT_TENANT_ID,
        DRIVER,
        "https://catalog.s.download.windowsupdate.com/x.cab",
        None,
        &sha,
        295_657,
    )
    .await
    .unwrap();
    assert_eq!(
        mdm_api::drivers::sync_all(&l.state, "system")
            .await
            .unwrap(),
        1
    );
    let r = sync(&l, &mut a).await;
    let v = drivers_setting(&r, &a).expect("drivers delivered");
    assert_eq!(v["exclude_from_windows_update"], true);
    assert_eq!(v["drivers"][0]["update_id"], DRIVER);
    assert_eq!(v["drivers"][0]["action"], "install");
    assert_eq!(v["drivers"][0]["sha256"], sha);
    assert_eq!(v["drivers"][0]["version"], "12.19.2.68");
    // Nothing changed: no new version.
    assert_eq!(
        mdm_api::drivers::sync_all(&l.state, "system")
            .await
            .unwrap(),
        0
    );
    let (_, list) = admin(&l, Method::GET, "/api/v1/drivers", None).await;
    assert_eq!(list["cache"]["bytes"], 295_657);

    // The managed policy can't be changed elsewhere.
    let (_, asg) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/device-groups/{group_id}/policies"),
        None,
    )
    .await;
    let pid = asg["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["priority"] == 0)
        .unwrap()["policy_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": []})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Roll back: the device gets uninstall (no file needed).
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/drivers/{DRIVER}/approve"),
        Some(json!({"group_id": group_id, "action": "uninstall"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let r = sync(&l, &mut a).await;
    let v = drivers_setting(&r, &a).expect("rollback delivered");
    assert_eq!(v["drivers"][0]["action"], "uninstall");
    assert!(v["drivers"][0].get("sha256").is_none());

    // With the new driver in use, the device no longer counts as needing it.
    report_hardware(&l, &a, "12.19.2.68").await;
    let (_, list) = admin(&l, Method::GET, "/api/v1/drivers", None).await;
    let d = list["drivers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["driver"]["update_id"] == DRIVER)
        .unwrap()
        .clone();
    assert_eq!(d["devices_needing"], 0);

    // The catalog's pages changed: the list says so (staging stopped its lookups).
    assert_eq!(list["catalog"]["changed"], false);
    mdm_db::drivers::catalog_changed(
        &mut conn,
        DEFAULT_TENANT_ID,
        "unexpected feed response: no results table",
    )
    .await
    .unwrap();
    let (_, list) = admin(&l, Method::GET, "/api/v1/drivers", None).await;
    assert_eq!(list["catalog"]["changed"], true);
    assert!(list["catalog"]["error"]
        .as_str()
        .unwrap()
        .contains("no results table"));

    // Meanwhile a driver can be added by hand from an uploaded .cab, only when signed under a
    // trusted root.
    let unsigned = upload(&pool, &fixture("unsigned.cab")).await;
    let cab = upload(&pool, &fixture("good.cab")).await;
    let manual = json!({"sha256": cab, "title": "Intel network driver (vendor download)",
        "version": "12.19.2.70", "hardware_ids": ["PCI\\VEN_8086&DEV_15BB"], "driver_class": "Net", "provider": "Intel"});
    let mut not_kept = manual.clone();
    not_kept["sha256"] = json!("cd".repeat(32));
    let (s, _) = admin(&l, Method::POST, "/api/v1/drivers/manual", Some(not_kept)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "not uploaded");
    let mut unsigned_body = manual.clone();
    unsigned_body["sha256"] = json!(unsigned);
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/drivers/manual",
        Some(unsigned_body),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not signed"),
        "{v}"
    );
    // What the package says about itself fills in the form.
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/drivers/inspect",
        Some(json!({"sha256": unsigned})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let read = json!({"sha256": cab});
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/drivers/inspect",
        Some(read.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["signer"], "MyDM Hardware Publisher");
    assert_eq!(v["package"]["version"], "12.19.2.68");
    assert_eq!(v["package"]["date"], "2026-02-08");
    assert_eq!(v["package"]["class"], "Net");
    assert_eq!(v["package"]["architectures"], json!(["AMD64"]));
    assert_eq!(
        v["package"]["hardware_ids"],
        json!([r"PCI\VEN_8086&DEV_15BB", r"PCI\VEN_8086&DEV_15BC"])
    );
    assert_eq!(v["hardware_ids_total"], 2);
    // The device has the hardware and runs this very version: it fits, and isn't an update.
    assert_eq!(v["devices"], json!({"fitting": 1, "needing": 0}));
    assert_eq!(v["existing"], json!([]));
    let mut bad = manual.clone();
    bad["hardware_ids"] = json!(["not an id"]);
    let (s, _) = admin(&l, Method::POST, "/api/v1/drivers/manual", Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = admin(&l, Method::POST, "/api/v1/drivers/manual", Some(manual)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["driver"]["update_id"].as_str().unwrap().to_string();
    assert_eq!(v["driver"]["file_sha256"], cab.as_str());
    assert_eq!(v["driver"]["signer"], "MyDM Hardware Publisher");
    // Added before: said when the file is read again. A copy added by mistake can be removed,
    // a driver from the catalog can't.
    let (_, v) = admin(&l, Method::POST, "/api/v1/drivers/inspect", Some(read)).await;
    assert_eq!(v["existing"][0]["update_id"], id.as_str(), "{v}");
    let copy = json!({"sha256": cab, "title": "Copy", "version": "1.0",
        "version_date": "2026-02-08", "hardware_ids": [r"PCI\VEN_8086&DEV_0000"]});
    let (s, v) = admin(&l, Method::POST, "/api/v1/drivers/manual", Some(copy)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["driver"]["version_date"], "2026-02-08");
    let uri = format!(
        "/api/v1/drivers/{}",
        v["driver"]["update_id"].as_str().unwrap()
    );
    // Added long ago and never approved: cleanup leaves it, since it can't be downloaded again.
    sqlx::query(
        "UPDATE driver_updates SET fetched_at = now() - interval '90 days' WHERE title = 'Copy'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (_, plan) = admin(&l, Method::GET, "/api/v1/cleanup/preview", None).await;
    assert!(
        plan["drivers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["title"] != "Copy"),
        "{plan}"
    );
    let (s, _) = admin(&l, Method::DELETE, &uri, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = admin(&l, Method::GET, &uri, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = admin(
        &l,
        Method::DELETE,
        &format!("/api/v1/drivers/{DRIVER}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, list) = admin(&l, Method::GET, "/api/v1/drivers?needed=true", None).await;
    let m = list["drivers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["driver"]["update_id"] == id.as_str())
        .unwrap()
        .clone();
    assert_eq!(m["devices_needing"], 1);
    // Approved like any other: kept already, so it reaches the group at once.
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/drivers/{id}/approve"),
        Some(json!({"group_id": group_id})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, _) = admin(&l, Method::DELETE, &format!("/api/v1/drivers/{id}"), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "approved drivers stay");
    let r = sync(&l, &mut a).await;
    let v = drivers_setting(&r, &a).expect("manual driver delivered");
    assert!(
        v["drivers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["update_id"] == id.as_str() && d["sha256"] == cab),
        "{v}"
    );

    // Offered instead of required: users pick it in the App store; the file still goes along.
    let (s, v) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/drivers/{id}/approve"),
        Some(json!({"group_id": group_id, "action": "optional"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let r = sync(&l, &mut a).await;
    let v = drivers_setting(&r, &a).expect("optional driver delivered");
    let d = v["drivers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["update_id"] == id.as_str())
        .unwrap()
        .clone();
    assert_eq!(d["action"], "optional");
    assert_eq!(d["sha256"], cab);
    let (s, _) = admin(
        &l,
        Method::POST,
        &format!("/api/v1/drivers/{id}/approve"),
        Some(json!({"group_id": group_id, "action": "maybe"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Nightly cleanup: the rolled-back driver's file (downloaded long ago) is released, the
    // offered one keeps its file.
    sqlx::query("UPDATE driver_updates SET fetched_at = now() - interval '90 days' WHERE update_id = ANY($1)")
        .bind(vec![DRIVER.to_string(), id.clone()])
        .execute(&pool)
        .await
        .unwrap();
    let (s, plan) = admin(&l, Method::GET, "/api/v1/cleanup/preview", None).await;
    assert_eq!(s, StatusCode::OK, "{plan}");
    let ids: Vec<&str> = plan["drivers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["update_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![DRIVER], "{plan}");
    assert!(plan["files"]
        .as_array()
        .unwrap()
        .iter()
        .all(|b| b["sha256"] != cab));
    let (s, run) = admin(&l, Method::POST, "/api/v1/cleanup/run", None).await;
    assert_eq!(s, StatusCode::OK, "{run}");
    assert_eq!(run["summary"]["driver_files_released"], 1, "{run}");
    let (_, d) = admin(&l, Method::GET, &format!("/api/v1/drivers/{DRIVER}"), None).await;
    assert!(d["driver"]["file_sha256"].is_null(), "{d}");
    let (_, m) = admin(&l, Method::GET, &format!("/api/v1/drivers/{id}"), None).await;
    assert_eq!(m["driver"]["file_sha256"], cab);
}

/// Blocks win over approvals, per group and for all; lifting one brings the approved driver back,
/// and a policy that exists only for a block lets Windows Update install drivers again. A driver
/// dated before the one in use isn't an update, whatever its version number.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn blocked_drivers_stay_away(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let mut groups = vec![];
    for name in ["Laptops", "Workstations"] {
        let body = json!({"name": name});
        let (_, g) = admin(&l, Method::POST, "/api/v1/device-groups", Some(body)).await;
        groups.push(g);
    }
    let laptops = groups[0]["id"].clone();
    let mut a = enroll_windows(&l, &groups[0], "W1").await;
    let mut b = enroll_windows(&l, &groups[1], "W2").await;
    for x in [&a, &b] {
        report_hardware(&l, x, "12.19.2.66").await;
    }
    let mut conn = pool.acquire().await.unwrap();
    let mut c = candidate(DRIVER, "Intel Net Driver Update", "12.19.2.68", 1000);
    c.version_date = chrono::NaiveDate::from_ymd_opt(2026, 6, 3);
    mdm_db::drivers::upsert(&mut conn, DEFAULT_TENANT_ID, &c, NIC)
        .await
        .unwrap();
    let sha = "ab".repeat(32);
    mdm_db::drivers::set_file(&mut conn, DEFAULT_TENANT_ID, DRIVER, "u", None, &sha, 1000)
        .await
        .unwrap();
    let approve = format!("/api/v1/drivers/{DRIVER}/approve");
    let blocks = "/api/v1/drivers/blocks";
    let (s, v) = admin(&l, Method::POST, &approve, Some(json!({}))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let v = drivers_setting(&sync(&l, &mut a).await, &a).unwrap();
    assert_eq!(v["drivers"][0]["version_date"], "2026-06-03");

    // What to block must be said, once.
    for bad in [
        json!({}),
        json!({"update_id": DRIVER, "provider": "Intel"}),
        json!({"driver_class": "Net", "all_drivers": true}),
    ] {
        let (s, v) = admin(&l, Method::POST, blocks, Some(bad)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }

    // Network drivers from Intel, for one group: the catalog says "Networking", the admin "Net".
    let one = json!({"group_id": laptops, "driver_class": "Net", "provider": "intel",
        "reason": "maker's own drivers"});
    let (s, block) = admin(&l, Method::POST, blocks, Some(one.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{block}");
    let (s, _) = admin(&l, Method::POST, blocks, Some(one)).await;
    assert_eq!(s, StatusCode::CONFLICT, "already blocked");
    let v = drivers_setting(&sync(&l, &mut a).await, &a).unwrap();
    assert_eq!(v["drivers"], json!([]));
    assert_eq!(v["exclude_from_windows_update"], true);
    let v = drivers_setting(&sync(&l, &mut b).await, &b).unwrap();
    assert_eq!(
        v["drivers"][0]["update_id"], DRIVER,
        "the other group keeps it"
    );
    let (_, list) = admin(&l, Method::GET, "/api/v1/drivers", None).await;
    let row = &list["drivers"][0];
    assert_eq!(
        (&row["devices_needing"], &row["devices_blocked"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(row["blocked"], false);
    assert_eq!(list["blocks"][0]["id"], block["id"]);
    let only = format!(
        "/api/v1/drivers?needed=true&group_id={}",
        laptops.as_str().unwrap()
    );
    let (_, list) = admin(&l, Method::GET, &only, None).await;
    assert_eq!(list["drivers"], json!([]));
    let (s, _) = admin(
        &l,
        Method::POST,
        &approve,
        Some(json!({"group_id": laptops})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "blocked there");

    // Lifted: the approval counts again.
    let uri = format!("{blocks}/{}", block["id"].as_str().unwrap());
    let (s, _) = admin(&l, Method::DELETE, &uri, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = admin(&l, Method::DELETE, &uri, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let v = drivers_setting(&sync(&l, &mut a).await, &a).unwrap();
    assert_eq!(v["drivers"][0]["update_id"], DRIVER);

    // A group without approved drivers: blocking everything turns Windows Update's drivers off,
    // lifting it turns them on again.
    let (_, kiosks) = admin(
        &l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Kiosks"})),
    )
    .await;
    let revoke = list_approval(&l).await;
    let (s, _) = admin(&l, Method::DELETE, &revoke, None).await;
    assert!(s.is_success(), "{s}");
    let mut k = enroll_windows(&l, &kiosks, "W3").await;
    assert!(drivers_setting(&sync(&l, &mut k).await, &k).is_none());
    let all = json!({"group_id": kiosks["id"], "all_drivers": true});
    let (s, block) = admin(&l, Method::POST, blocks, Some(all)).await;
    assert_eq!(s, StatusCode::CREATED, "{block}");
    let v = drivers_setting(&sync(&l, &mut k).await, &k).unwrap();
    assert_eq!(
        v,
        json!({"exclude_from_windows_update": true, "drivers": []})
    );
    let uri = format!("{blocks}/{}", block["id"].as_str().unwrap());
    admin(&l, Method::DELETE, &uri, None).await;
    let v = drivers_setting(&sync(&l, &mut k).await, &k).unwrap();
    assert_eq!(v["exclude_from_windows_update"], false);

    // The maker's own driver in use: a lower number, but a later date.
    let fleet = || mdm_db::drivers::fleet_hardware(&pool, DEFAULT_TENANT_ID, None);
    let d = mdm_db::drivers::get(&pool, DEFAULT_TENANT_ID, DRIVER)
        .await
        .unwrap()
        .unwrap();
    let mut f = fleet().await.unwrap();
    assert_eq!(mdm_db::drivers::devices_needing(&f, &d).len(), 2);
    for h in &mut f {
        for x in &mut h.devices {
            if let Some(u) = &mut x.driver {
                u.date = Some("2026-11-20".into());
            }
        }
    }
    assert!(mdm_db::drivers::devices_needing(&f, &d).is_empty());
}

/// The address that revokes the driver's approval for every group.
async fn list_approval(l: &Lab) -> String {
    let (_, list) = admin(l, Method::GET, "/api/v1/drivers", None).await;
    let id = list["drivers"][0]["approvals"][0]["id"].as_str().unwrap();
    format!("/api/v1/update-approvals/{id}")
}

/// Firmware of Linux devices goes through the same managed policy
/// (docs/design/linux-firmware-updates-fwupd.md): counted for devices whose fwupd answered,
/// approved per group, delivered once the file is kept, and going back names its versions.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn approved_firmware_reaches_linux_devices(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let l = setup(&pool).await;
    let (_, group) = admin(
        &l,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Docks"})),
    )
    .await;
    let mut a = enroll_on(&l, &group, "L1", "linux").await;
    // An older agent: enrolled, never reports firmware.
    let _old = enroll_on(&l, &group, "L2", "linux").await;
    let guid = "2082b5e0-7a64-478a-b1b2-e3404fab6dad";
    let (s, _, v) = call(
        &l.device,
        Method::POST,
        "/device/v1/inventory",
        Some(&a.credential),
        Some(
            json!({"sections": {"firmware": {"answered": true, "devices": [
            {"name": "Dock", "guids": [guid], "version": "1.2.2", "version_format": "triplet",
             "updatable": true}]}}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["changed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "firmware"),
        "{v}"
    );

    let mut conn = pool.acquire().await.unwrap();
    let mut ids = vec![];
    for (version, day) in [("1.2.4", 2), ("1.2.1", 1)] {
        let sha = upload(&pool, format!("dock firmware {version}").as_bytes()).await;
        let r = mdm_db::firmware::NewRelease {
            release_id: format!("com.example.dock:{version}:{}", &sha[..12]),
            component_id: "com.example.dock".into(),
            name: "Dock".into(),
            guids: vec![guid.into()],
            version: version.into(),
            version_format: "triplet".into(),
            released_at: chrono::DateTime::from_timestamp(1_700_000_000 + day * 86_400, 0),
            url: Some(format!("https://fwupd.org/downloads/dock-{version}.cab")),
            cab_digest: sha.clone(),
            size: 19,
            ..Default::default()
        };
        mdm_db::firmware::upsert(&mut conn, DEFAULT_TENANT_ID, &r, "lvfs")
            .await
            .unwrap();
        ids.push((r.release_id, sha));
    }
    let (new, old) = (&ids[0], &ids[1]);
    let (s, list) = admin(&l, Method::GET, "/api/v1/firmware?needed=true", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list["devices"], json!({"linux": 2, "reporting": 1}));
    assert_eq!(list["firmware"].as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list["firmware"][0]["release"]["version"], "1.2.4");
    assert_eq!(list["firmware"][0]["devices_needing"], 1);

    let approve = |body: Value| admin(&l, Method::POST, "/api/v1/firmware/approve", Some(body));
    let (s, v) = approve(json!({"release_id": new.0, "group_id": group["id"]})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let approval = v["id"].as_str().unwrap().to_string();
    let setting =
        |r: &SyncResponse, a: &Agent| setting_on(r, a, Platform::Linux, "linux.firmware_updates");
    // Nothing until staging kept the file.
    let r = sync(&l, &mut a).await;
    assert!(setting(&r, &a).is_none());
    let fetch = mdm_db::firmware::to_fetch(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert_eq!(fetch.len(), 1);
    for (id, sha) in &ids {
        mdm_db::firmware::set_file(&mut conn, DEFAULT_TENANT_ID, id, sha)
            .await
            .unwrap();
    }
    mdm_api::drivers::sync_all(&l.state, "system:test")
        .await
        .unwrap();
    let r = sync(&l, &mut a).await;
    let v = setting(&r, &a).expect("the firmware setting");
    assert_eq!(v["only_approved"], true);
    assert_eq!(v["firmware"][0]["sha256"], json!(new.1), "{v}");
    assert_eq!(v["firmware"][0]["approval"], json!(approval));
    // Not for Windows, and no Windows driver setting for want of drivers.
    assert!(setting_on(&r, &a, Platform::Windows, "linux.firmware_updates").is_none());
    // The device may download exactly what its policy names.
    for (sha, want) in [(&new.1, StatusCode::OK), (&old.1, StatusCode::NOT_FOUND)] {
        let (s, _, _) = call(
            &l.device,
            Method::GET,
            &format!("/device/v1/content/{sha}"),
            Some(&a.credential),
            None,
        )
        .await;
        assert_eq!(s, want);
    }

    // Going back: names the versions, newer ones only, and never against another approval.
    let back = |from: Value| json!({"release_id": old.0, "group_id": group["id"], "action": "downgrade", "from_versions": from});
    for (from, want) in [
        (json!([]), StatusCode::BAD_REQUEST),
        (json!(["1.2.0"]), StatusCode::BAD_REQUEST),
        (json!(["1.2.4"]), StatusCode::CONFLICT),
    ] {
        let (s, v) = approve(back(from)).await;
        assert_eq!(s, want, "{v}");
    }
    let (s, v) = admin(
        &l,
        Method::DELETE,
        &format!("/api/v1/update-approvals/{approval}"),
        None,
    )
    .await;
    assert!(s.is_success(), "{v}");
    let (s, v) = approve(back(json!(["1.2.4"]))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let r = sync(&l, &mut a).await;
    let v = setting(&r, &a).expect("the firmware setting");
    assert_eq!(v["firmware"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["firmware"][0]["action"], "downgrade");
    assert_eq!(v["firmware"][0]["from_versions"], json!(["1.2.4"]));
    let (s, one) = admin(
        &l,
        Method::GET,
        &format!("/api/v1/firmware/{}", old.0),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{one}");
    assert_eq!(one["devices"][0]["version"], "1.2.2");
    // An unsigned file by hand is refused.
    let (s, v) = admin(
        &l,
        Method::POST,
        "/api/v1/firmware/files",
        Some(json!({"sha256": old.1})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}
