// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Apps and updates mirrored through a remote staging machine
//! (docs/design/network-edge-and-staging-sites.md, "Remote staging: design (phase 2)"): the
//! staging machine has its own database and content store and never touches the server's. Two
//! rounds of signed bundles, as an air-gapped machine would carry them: the work bundle brings
//! the tracked app and the fleet's hardware IDs, staging converts the app from a local feed and
//! looks the drivers up in a local catalog, and its results bundle brings the version, the
//! installer and the driver metadata back; in the second round staging learns the server's
//! approvals, converts the new version and fetches the approved, signed driver, and the server
//! rolls the update out with the exact bytes staging downloaded. Then staging replaces its bundle
//! key and hears that an approval was taken back. The same rounds run twice: with bundles
//! carried by hand, and over HTTPS with the machine's certificate. Needs `DATABASE_URL`.

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Form, Router,
};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    policy::PolicyVersion,
    DEFAULT_TENANT_ID,
};
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const INSTALLER: &[u8] = b"MZ\x90\x00 mirrored installer";
const PAGES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures/msucatalog"
);
const SIGNED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures/authenticode"
);
const DRIVER: &str = "11111111-aaaa-4bbb-8ccc-000000000001";

// ---------- a NuGet v2 feed and the Microsoft Update Catalog, both local ----------

/// Versions the feed lists, with their publish times.
type Versions = Arc<Mutex<Vec<(String, DateTime<Utc>)>>>;

#[derive(Clone, Default)]
struct Feed {
    base: String,
    versions: Versions,
}

fn nupkg(base: &str, version: &str) -> Vec<u8> {
    let sum = hex::encode(sha2::Sha256::digest(INSTALLER));
    let script = format!(
        "$packageArgs = @{{\n  packageName = $env:ChocolateyPackageName\n  fileType = 'exe'\n  url64bit = '{base}/files/app-setup.exe'\n  checksum64 = '{sum}'\n  checksumType64 = 'sha256'\n  silentArgs = '/S'\n  softwareName = 'Test App'\n}}\nInstall-ChocolateyPackage @packageArgs\n"
    );
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let o =
            zip::write::SimpleFileOptions::default().last_modified_time(zip::DateTime::default());
        z.start_file("testapp.nuspec", o).unwrap();
        write!(z, r#"<?xml version="1.0"?><package><metadata><id>testapp</id><version>{version}</version><title>Test App</title><authors>Vendor</authors></metadata></package>"#).unwrap();
        z.start_file("tools/chocolateyInstall.ps1", o).unwrap();
        z.write_all(script.as_bytes()).unwrap();
        z.finish().unwrap();
    }
    buf.into_inner()
}

async fn find_by_id(State(f): State<Feed>) -> impl IntoResponse {
    let entries: String = f
        .versions
        .lock()
        .unwrap()
        .iter()
        .map(|(v, published)| {
            let hash = base64::engine::general_purpose::STANDARD
                .encode(sha2::Sha512::digest(nupkg(&f.base, v)));
            format!(
                r#"<entry><title type="text">testapp</title><content type="application/zip" src="{base}/api/v2/package/testapp/{v}"/><m:properties><d:Id>testapp</d:Id><d:Version>{v}</d:Version><d:Title>Test App</d:Title><d:IsPrerelease m:type="Edm.Boolean">false</d:IsPrerelease><d:Published m:type="Edm.DateTime">{p}</d:Published><d:PackageStatus>Approved</d:PackageStatus><d:PackageHash>{hash}</d:PackageHash><d:PackageHashAlgorithm>SHA512</d:PackageHashAlgorithm></m:properties></entry>"#,
                base = f.base,
                p = published.format("%Y-%m-%dT%H:%M:%S")
            )
        })
        .collect();
    (
        [(header::CONTENT_TYPE, "application/atom+xml")],
        format!(
            r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">{entries}</feed>"#
        ),
    )
}

async fn start_feed() -> Feed {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let feed = Feed {
        base: format!("http://{}", l.local_addr().unwrap()),
        ..Default::default()
    };
    let app = Router::new()
        .route("/api/v2/FindPackagesById()", get(find_by_id))
        .route(
            "/api/v2/package/{id}/{version}",
            get(
                |State(f): State<Feed>, Path((_, v)): Path<(String, String)>| async move {
                    nupkg(&f.base, &v)
                },
            ),
        )
        .route("/files/app-setup.exe", get(|| async { INSTALLER.to_vec() }))
        .with_state(feed.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    feed
}

fn page(name: &str) -> String {
    std::fs::read_to_string(format!("{PAGES}/{name}")).unwrap()
}

async fn start_catalog(cab: Vec<u8>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let cab = Arc::new(cab);
    let (b, c1, c2) = (base.clone(), cab.clone(), cab.clone());
    let app = Router::new()
        .route(
            "/Search.aspx",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                // This year has nothing; last year has the driver.
                let q = q.get("q").cloned().unwrap_or_default();
                if q.ends_with(&Utc::now().format("%Y").to_string()) {
                    page("empty.html")
                } else {
                    page("search.html")
                }
            }),
        )
        .route(
            "/ScopedViewInline.aspx",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                match q.get("updateid").map(String::as_str) {
                    Some(DRIVER) => (StatusCode::OK, page("details.html")),
                    Some(id) => (
                        StatusCode::OK,
                        page("details.html")
                            .replace("11111111-AAAA-4bbb-8ccc-000000000001", id)
                            .replace("12.19.2.68", "12.19.2.66"),
                    ),
                    None => (StatusCode::NOT_FOUND, String::new()),
                }
            }),
        )
        .route(
            "/DownloadDialog.aspx",
            post(|Form(_f): Form<HashMap<String, String>>| async move {
                let b64 = |x: &[u8]| base64::engine::general_purpose::STANDARD.encode(x);
                let sha1 = {
                    use sha1::Digest as _;
                    sha1::Sha1::digest(&*c1).to_vec()
                };
                page("download.html")
                    .replace("'URL'", &format!("'{b}/files/x.cab'"))
                    .replace("'SHA1'", &format!("'{}'", b64(&sha1)))
                    .replace(
                        "'SHA256'",
                        &format!("'{}'", b64(&sha2::Sha256::digest(&*c1))),
                    )
            }),
        )
        .route("/files/x.cab", get(move || async move { (*c2).clone() }));
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

// ---------- the admin API ----------

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let r = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    let r = match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r
            .header(header::CONTENT_LENGTH, "0")
            .body(Body::empty())
            .unwrap(),
    };
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    (
        s,
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
}

async fn admin(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (s, b) = call(app, method, uri, body).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn signing_ready(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (_, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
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
    let (s, _) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    for kid in kids {
        let (s, _) = admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
}

async fn version(app: &Router, source: &str, v: &str) -> Value {
    let (_, d) = admin(
        app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{source}"),
        None,
    )
    .await;
    d["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["version"] == v)
        .cloned()
        .unwrap_or(Value::Null)
}

fn sha(b: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(b))
}

/// The staging machine: its own database, content store and state, and how it reaches the server.
struct Remote {
    staging: mdm_staging::Staging,
    dir: std::path::PathBuf,
    /// The server's admin API, where an admin brings the bundles of a machine without HTTPS.
    app: Router,
    id: String,
    online: bool,
}

impl Remote {
    /// The server's current state reaches staging.
    async fn fetch_work(&self) {
        if self.online {
            mdm_staging::remote::sync(&self.staging, &self.dir)
                .await
                .unwrap();
            return;
        }
        let (s, tar) = call(
            &self.app,
            Method::POST,
            &format!("/api/v1/staging-machines/{}/work", self.id),
            Some(json!({})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&tar));
        let file = self.dir.join("carried-work.tar");
        std::fs::write(&file, &tar).unwrap();
        let r = mdm_staging::remote::import_work(&self.staging.pool, &self.dir, &file)
            .await
            .unwrap();
        assert!(
            r["import"]["ignored"].as_array().is_none_or(Vec::is_empty),
            "{r}"
        );
        // The same bundle a second time is a replay.
        let again = mdm_staging::remote::import_work(&self.staging.pool, &self.dir, &file).await;
        assert!(again.unwrap_err().to_string().contains("already imported"));
    }

    /// Staging's results reach the server; what came of them there.
    async fn deliver(&self) -> Value {
        if self.online {
            let r = mdm_staging::remote::sync(&self.staging, &self.dir)
                .await
                .unwrap();
            assert!(r["results_sent"].is_u64(), "{r}");
        } else {
            let file = mdm_staging::remote::export_results(
                &self.staging,
                &self.dir,
                &self.dir.join("carried-results.tar"),
                false,
            )
            .await
            .unwrap()
            .expect("something new");
            let r = Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/staging-machines/{}/results", self.id))
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
                .header(header::CONTENT_TYPE, "application/x-tar")
                .body(Body::from(std::fs::read(file).unwrap()))
                .unwrap();
            let resp = self.app.clone().oneshot(r).await.unwrap();
            let s = resp.status();
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        }
        let bundles = self.bundles().await;
        let last = bundles.iter().find(|b| b["kind"] == "results").unwrap();
        last["summary"].clone()
    }

    async fn bundles(&self) -> Vec<Value> {
        let uri = format!("/api/v1/staging-machines/{}/bundles", self.id);
        let (_, b) = admin(&self.app, Method::GET, &uri, None).await;
        b["items"].as_array().unwrap().clone()
    }

    /// The machine's bundle keys on the server: `kid` -> status.
    async fn keys(&self) -> HashMap<String, String> {
        let (_, v) = admin(&self.app, Method::GET, "/api/v1/staging-machines", None).await;
        v["items"][0]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                let f = |n: &str| k[n].as_str().unwrap().to_string();
                (f("kid"), f("status"))
            })
            .collect()
    }
}

/// An intermediate of `role`, signed by the offline root (here in the test).
async fn intermediate(app: &Router, role: &str, root: &[u8], root_key: &[u8]) {
    let (s, ca) = admin(
        app,
        Method::POST,
        "/api/v1/pki/intermediates",
        Some(json!({"role": role})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ca}");
    let csr = mdm_pki::pem_to_der(ca["csr_pem"].as_str().unwrap()).unwrap();
    let signed = mdm_pki::sign_intermediate(root, root_key, &csr, 5).unwrap();
    let id = ca["id"].as_str().unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        &format!("/api/v1/pki/intermediates/{id}/certificate"),
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&signed)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// The server's device API over TLS: its address and the root CA's hash to pin.
async fn serve_https(app: &Router, device: mdm_device::AppState) -> (String, String) {
    let (root, root_key) = mdm_pki::new_root("Test Root", 15).unwrap();
    let (s, _) = admin(
        app,
        Method::POST,
        "/api/v1/pki/roots",
        Some(json!({"certificate_pem": mdm_pki::der_to_pem(&root)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    intermediate(app, "server_tls", &root, &root_key).await;
    intermediate(app, "staging", &root, &root_key).await;
    let (chain, key) = mdm_device::tls::issue_from_ca(&device, &["localhost".into()])
        .await
        .unwrap();
    let cfg = mdm_device::tls::server_config(chain, key).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = mdm_device::router(device);
    tokio::spawn(mdm_device::tls::serve(listener, cfg, router));
    (
        format!("https://localhost:{port}"),
        mdm_pki::sha256_hex(&root),
    )
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn mirrored_with_carried_bundles(pool: PgPool) {
    apps_and_driver_updates_are_mirrored(pool, false).await;
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn mirrored_over_https(pool: PgPool) {
    apps_and_driver_updates_are_mirrored(pool, true).await;
}

/// The local driver catalog's address is in the environment: one round of tests at a time.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn apps_and_driver_updates_are_mirrored(pool: PgPool, online: bool) {
    let _one = ONE_AT_A_TIME.lock().await;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("mdm-staging-mirror-{}", Uuid::now_v7()));
    let fx = |n: &str| std::fs::read(format!("{SIGNED}/{n}")).unwrap();
    let cab = fx("good.cab");
    let roots = mdm_feeds::authenticode::Roots::from_der(vec![fx("root.cer")]);
    std::env::set_var("MDM_DRIVER_CATALOG_URL", start_catalog(cab.clone()).await);
    let feed = start_feed().await;
    let t0 = Utc::now();
    feed.versions
        .lock()
        .unwrap()
        .push(("1.0.0".into(), t0 - Duration::days(30)));

    // The server: its own database (this test's) and content store.
    let server_store = mdm_content::ContentStore::new(dir.join("server"));
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone())
        .with_content(server_store.clone());
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let (s, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({
        "name": "Chocolatey mirror", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{f}");
    let (s, src) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(json!({
        "feed_id": f["id"], "package_id": "testapp", "name": "Test App", "approval": "automatic",
        "quarantine_days": 2, "min_watch_hours": 24})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{src}");
    let sid = src["id"].as_str().unwrap().to_string();
    // A Windows PC reporting a network adapter: its hardware ID is what staging may learn.
    let device = Uuid::now_v7();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, status, hostname) VALUES ($1, $2, 'windows', 'active', 'ceo-laptop')")
        .bind(device)
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    let r: mdm_core::api::InventoryReport = serde_json::from_value(json!({"sections": {
        "hardware": {"manufacturer": "Example Boards", "arch": "x86_64"},
        "pnp_devices": {"devices": [{"instance_id": "PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086\\3&1&0&FE",
            "hardware_ids": ["PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086&REV_10", "PCI\\VEN_8086&DEV_15BB"],
            "driver": {"inf": "oem12.inf", "version": "12.19.2.60"}}]}
    }}))
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::inventory::apply_report(&mut conn, DEFAULT_TENANT_ID, device, &r)
        .await
        .unwrap();

    // The staging machine: a database of its own, migrated like any MyDM database.
    let main_db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .unwrap();
    // PostgreSQL cuts names at 63 characters: keep it shorter than that.
    let staging_db = format!("{}_remote", main_db.chars().take(50).collect::<String>());
    // A run that failed leaves it behind (sqlx drops only the test's own database).
    sqlx::query(&format!(
        "DROP DATABASE IF EXISTS \"{staging_db}\" WITH (FORCE)"
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(&format!("CREATE DATABASE \"{staging_db}\""))
        .execute(&pool)
        .await
        .unwrap();
    let spool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with((*pool.connect_options()).clone().database(&staging_db))
        .await
        .unwrap();

    // The setup file pairs it: over HTTPS by itself, or with a join request an admin brings in.
    let (s, added) = admin(
        &app,
        Method::POST,
        "/api/v1/staging-machines",
        Some(json!({"name": "dmz"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let mut setup = added["setup"].clone();
    let staging_id = setup["staging_id"].as_str().unwrap().to_string();
    if online {
        let device = mdm_device::AppState::new(mdm_db::roles::as_device(&pool))
            .with_kek(kek)
            .with_content(server_store.clone());
        let (url, pin) = serve_https(&app, device).await;
        setup["server_url"] = json!(url);
        setup["ca_sha256"] = json!(pin);
    }
    let state_dir = dir.join("state");
    let mut foreign = setup.clone();
    foreign["trust_roots"][0]["public_key"] = json!(mdm_core::envelope::b64(
        SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes()
    ));
    let refused =
        mdm_staging::remote::setup(&state_dir, serde_json::from_value(foreign).unwrap(), true)
            .await;
    assert!(refused.is_err(), "a key manifest of another root");
    let parsed = || serde_json::from_value(setup.clone()).unwrap();
    match mdm_staging::remote::setup(&state_dir, parsed(), !online)
        .await
        .unwrap()
    {
        mdm_staging::remote::Joined::Online => assert!(online),
        mdm_staging::remote::Joined::Request(body) => {
            assert!(!online);
            let uri = format!("/api/v1/staging-machines/{staging_id}/join");
            let (s, v) = admin(&app, Method::POST, &uri, Some(body)).await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
    }
    let st = mdm_staging::remote::State::load(&state_dir).unwrap();
    assert_eq!(st.summary()["certificate_until"].is_string(), online);
    let first_key = st.summary()["bundle_key"].as_str().unwrap().to_string();
    mdm_staging::remote::prepare_database(&spool, &st)
        .await
        .unwrap();
    let remote = Remote {
        staging: mdm_staging::Staging {
            pool: spool.clone(),
            tenant_id: DEFAULT_TENANT_ID,
            store: mdm_content::ContentStore::new(dir.join("staging")),
            feed_keys: vec![],
            egress: Default::default(),
            max_bytes: 10 << 20,
        },
        dir: state_dir.clone(),
        app: app.clone(),
        id: staging_id.clone(),
        online,
    };

    // ---- Round 1: the app and the fleet's hardware go out; a version and drivers come back.
    remote.fetch_work().await;
    let leaked: (i64,) = sqlx::query_as("SELECT count(*) FROM devices")
        .fetch_one(&spool)
        .await
        .unwrap();
    assert_eq!(leaked.0, 0, "no device reaches the staging machine");
    let sum = remote.staging.poll_due(t0).await.unwrap();
    assert_eq!(
        (sum.new_versions, sum.converted, sum.errors),
        (1, 1, 0),
        "{sum:?}"
    );
    let d = remote
        .staging
        .driver_round_with(Utc::now(), &roots)
        .await
        .unwrap();
    assert_eq!((d.lookups, d.found, d.errors), (1, 3, 0), "{d:?}");
    let r1 = remote.deliver().await;
    assert!(
        r1["import"]["dropped"].as_object().unwrap().is_empty(),
        "{r1}"
    );

    let v1 = version(&app, &sid, "1.0.0").await;
    assert_eq!(v1["status"], "quarantined", "{v1}");
    let installer = sha(INSTALLER);
    assert_eq!(v1["setting"]["mdm"]["sha256"], installer.as_str(), "{v1}");
    assert_eq!(
        std::fs::read(server_store.path(&installer).unwrap()).unwrap(),
        INSTALLER
    );
    assert_eq!(
        mdm_db::drivers::list(&pool, DEFAULT_TENANT_ID)
            .await
            .unwrap()
            .len(),
        3
    );

    // The server decides: 1.0.0 passes its quarantine and is approved; an admin approves the driver.
    let e = mdm_api::app_updates::run_engine(&state, t0 + Duration::hours(25))
        .await
        .unwrap();
    assert_eq!(e.approved, 1, "{e:?}");
    mdm_db::update_approvals::put(
        &mut conn,
        DEFAULT_TENANT_ID,
        &mdm_db::update_approvals::NewApproval {
            item_kind: "driver",
            item_id: DRIVER,
            group_id: None,
            action: "install",
            route: "agent",
            deadline: None,
            rule: None,
        },
        "admin",
    )
    .await
    .unwrap();
    // A policy with the app on a group that takes updates automatically.
    let (_, g) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Pilot"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (_, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Apps"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(&app, Method::POST, &format!("/api/v1/policies/{pid}/versions"), Some(json!({"settings": [
        {"type": "desktop.applications@1", "id": "testapp", "value": version(&app, &sid, "1.0.0").await["setting"]}]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, _) = admin(
        &app,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // ---- Round 2: staging learns the approvals, converts 1.1.0 and fetches the driver.
    let t1 = t0 + Duration::hours(7);
    feed.versions
        .lock()
        .unwrap()
        .push(("1.1.0".into(), t1 - Duration::hours(1)));
    remote.fetch_work().await;
    let st: (String,) =
        sqlx::query_as("SELECT status FROM app_upstream_versions WHERE version = '1.0.0'")
            .fetch_one(&spool)
            .await
            .unwrap();
    assert_eq!(st.0, "approved", "the server's decision reached staging");
    let sum = remote.staging.poll_due(t1).await.unwrap();
    assert_eq!(
        (sum.new_versions, sum.converted, sum.errors),
        (1, 1, 0),
        "{sum:?}"
    );
    let d = remote
        .staging
        .driver_round_with(Utc::now(), &roots)
        .await
        .unwrap();
    assert_eq!((d.fetched, d.errors), (1, 0), "{d:?}");
    let first_files = r1["files"].as_u64().unwrap();
    mdm_staging::remote::rotate_key(&spool, &state_dir)
        .await
        .unwrap();
    let r2 = remote.deliver().await;
    // Only what is new travels: the driver (1.1.0 has the same installer as 1.0.0).
    assert!(first_files >= 1 && r2["files"] == 1, "{r1} {r2}");

    // The driver file, byte for byte, kept for devices on the server.
    let drv = mdm_db::drivers::get(&pool, DEFAULT_TENANT_ID, DRIVER)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(drv.file_sha256.as_deref(), Some(sha(&cab).as_str()));
    assert_eq!(drv.signer.as_deref(), Some("MyDM Hardware Publisher"));
    assert_eq!(
        std::fs::read(server_store.path(&sha(&cab)).unwrap()).unwrap(),
        cab
    );
    // The new version is approved after its quarantine and rolled out to the group.
    assert_eq!(version(&app, &sid, "1.1.0").await["status"], "quarantined");
    let e = mdm_api::app_updates::run_engine(&state, t1 + Duration::days(3))
        .await
        .unwrap();
    assert_eq!((e.approved, e.rolled_out), (1, 1), "{e:?}");
    let (_, a) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/policies"),
        None,
    )
    .await;
    let ver = a["assignments"][0]["version"].as_i64().unwrap();
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/{ver}"),
        None,
    )
    .await;
    let p: PolicyVersion = serde_json::from_value(pv["policy"].clone()).unwrap();
    let setting = &p
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.applications@1")
        .unwrap()
        .value;
    assert_eq!(setting["version"], "1.1.0");
    assert_eq!(setting["mdm"]["sha256"], installer.as_str());
    assert!(server_store.path(&installer).unwrap().exists());

    // ---- Round 3: the approval is taken back, and staging signs with its new key.
    let status = remote.keys().await;
    assert_eq!(status[&first_key], "active");
    assert_eq!(status.values().filter(|s| *s == "next").count(), 1);
    sqlx::query("UPDATE update_approvals SET revoked_at = now(), revoked_by = 'admin' WHERE item_kind = 'driver'")
        .execute(&pool)
        .await
        .unwrap();
    remote.fetch_work().await;
    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM update_approvals WHERE revoked_at IS NULL")
            .fetch_one(&spool)
            .await
            .unwrap();
    assert_eq!(live, 0, "the driver isn't wanted any more");
    let mut sconn = spool.acquire().await.unwrap();
    mdm_db::audit::append(
        &mut sconn,
        DEFAULT_TENANT_ID,
        "system:staging",
        "test.round_three",
        "x",
        json!({}),
    )
    .await
    .unwrap();
    drop(sconn);
    let r3 = remote.deliver().await;
    assert_eq!(r3["files"], 0, "{r3}");
    let status = remote.keys().await;
    assert_eq!(status[&first_key], "retiring");
    assert_eq!(status.values().filter(|s| *s == "active").count(), 1);
    // Every audit entry of staging arrived once, and nothing is left to send.
    let twice: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT 1 FROM audit_log WHERE detail ? 'staging_actor'
          GROUP BY action, target, detail->>'at' HAVING count(*) > 1) x",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let third: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'test.round_three'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((twice, third), (0, 1));
    if online {
        let r = mdm_staging::remote::sync(&remote.staging, &state_dir)
            .await
            .unwrap();
        assert_eq!(r["results_sent"], Value::Null, "{r}");
        // Revoked on the server: neither its certificate nor its credential works any more.
        let uri = format!("/api/v1/staging-machines/{staging_id}");
        let (s, _) = admin(&app, Method::DELETE, &uri, None).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        assert!(mdm_staging::remote::sync(&remote.staging, &state_dir)
            .await
            .is_err());
    } else {
        remote.fetch_work().await;
        let out = state_dir.join("nothing.tar");
        let none = mdm_staging::remote::export_results(&remote.staging, &state_dir, &out, false);
        assert_eq!(none.await.unwrap(), None);
    }
    drop(remote);

    spool.close().await;
    sqlx::query(&format!("DROP DATABASE \"{staging_db}\" WITH (FORCE)"))
        .execute(&pool)
        .await
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
