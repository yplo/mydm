// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! End-to-end: a Chocolatey-style NuGet v2 feed (served locally) → staging polls and converts →
//! quarantine → automatic approval → rollout to an automatic group, manual rollout to a manual
//! group → withdrawal during quarantine → halt when an approved version is pulled →
//! a script that needs review (PLAN.md, "Upstream updates: quarantine, then automatic or manual
//! approval"). Needs `DATABASE_URL`; each test gets a fresh database.

mod common;
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::{
    envelope::{Envelope, KeyManifest},
    keys::PayloadType,
    policy::PolicyVersion,
    DEFAULT_TENANT_ID,
};
use mdm_signer::Kek;
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::PgPool;
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const INSTALLER: &[u8] = b"MZ\x90\x00 test installer";
const ICON: &[u8] = b"\x89PNG\r\n\x1a\n test icon";

// ---------- the mock feed ----------

#[derive(Clone)]
struct MockVersion {
    published: DateTime<Utc>,
    listed: bool,
    script: String,
}

#[derive(Clone, Default)]
struct Feed {
    base: String,
    /// The API key each listing request carried.
    keys_seen: Arc<Mutex<Vec<Option<String>>>>,
    versions: Arc<Mutex<Vec<(String, MockVersion)>>>,
    /// Search terms received.
    searches: Arc<Mutex<Vec<String>>>,
    /// Installers of single versions, at `/files/v/<version>/app-setup.exe`.
    installers: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    /// What `/pictures/icon` answers.
    icon: Arc<Mutex<Vec<u8>>>,
    /// The versions of the one package of the winget REST source at `/winget/`.
    winget: Arc<Mutex<Vec<Value>>>,
}

fn script_for(base: &str) -> String {
    let sum = hex::encode(sha2::Sha256::digest(INSTALLER));
    format!(
        "$ErrorActionPreference = 'Stop'\n$packageArgs = @{{\n  packageName = $env:ChocolateyPackageName\n  fileType = 'exe'\n  url64bit = '{base}/files/app-setup.exe'\n  checksum64 = '{sum}'\n  checksumType64 = 'sha256'\n  silentArgs = '/S'\n  softwareName = 'Test App'\n}}\nInstall-ChocolateyPackage @packageArgs\n"
    )
}

fn nupkg(version: &str, script: &str) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        // A fixed timestamp, so the same version always has the same bytes (and PackageHash).
        let o =
            zip::write::SimpleFileOptions::default().last_modified_time(zip::DateTime::default());
        z.start_file("testapp.nuspec", o).unwrap();
        write!(z, r#"<?xml version="1.0"?><package><metadata><id>testapp</id><version>{version}</version><title>Test App</title><authors>Vendor</authors><summary>A test app</summary><icon>images\icon.png</icon></metadata></package>"#).unwrap();
        z.start_file("images/icon.png", o).unwrap();
        z.write_all(ICON).unwrap();
        z.start_file("tools/chocolateyInstall.ps1", o).unwrap();
        z.write_all(script.as_bytes()).unwrap();
        z.finish().unwrap();
    }
    buf.into_inner()
}

/// A zip with one program per name, all in `tool-1.0/bin`.
fn tool_zip(names: &str) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    let mut z = zip::ZipWriter::new(&mut buf);
    let o = zip::write::SimpleFileOptions::default().last_modified_time(zip::DateTime::default());
    for n in names.trim_end_matches(".zip").split('+') {
        z.start_file(format!("tool-1.0/bin/{n}.exe"), o).unwrap();
        z.write_all(INSTALLER).unwrap();
    }
    z.finish().unwrap();
    buf.into_inner()
}

fn zip_script(base: &str, names: &str) -> String {
    let sum = hex::encode(sha2::Sha256::digest(tool_zip(names)));
    format!(
        "$toolsDir = \"$(Split-Path -parent $MyInvocation.MyCommand.Definition)\"\n$packageArgs = @{{\n  packageName = $env:ChocolateyPackageName\n  unzipLocation = $toolsDir\n  url64bit = '{base}/files/tool/{names}.zip'\n  checksum64 = '{sum}'\n  checksumType64 = 'sha256'\n}}\nInstall-ChocolateyZipPackage @packageArgs\n"
    )
}

async fn find_by_id(
    State(f): State<Feed>,
    headers: axum::http::HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    f.keys_seen.lock().unwrap().push(
        headers
            .get("x-nuget-apikey")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    );
    assert_eq!(q.get("id").map(String::as_str), Some("'testapp'"));
    let entries: String = f
        .versions
        .lock()
        .unwrap()
        .iter()
        .map(|(v, m)| {
            let published = if m.listed { m.published.format("%Y-%m-%dT%H:%M:%S").to_string() } else { "1900-01-01T00:00:00".into() };
            let hash = {
                use base64::Engine;
                use sha2::Digest;
                base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(nupkg(v, &m.script)))
            };
            format!(
                r#"<entry><title type="text">testapp</title><content type="application/zip" src="{base}/api/v2/package/testapp/{v}"/><m:properties><d:Id>testapp</d:Id><d:Version>{v}</d:Version><d:Title>Test App</d:Title><d:IsPrerelease m:type="Edm.Boolean">false</d:IsPrerelease><d:Published m:type="Edm.DateTime">{published}</d:Published><d:PackageStatus>Approved</d:PackageStatus><d:PackageHash>{hash}</d:PackageHash><d:PackageHashAlgorithm>SHA512</d:PackageHashAlgorithm></m:properties></entry>"#,
                base = f.base
            )
        })
        .collect();
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">{entries}</feed>"#
    );
    ([(header::CONTENT_TYPE, "application/atom+xml")], xml)
}

/// NuGet v2 search: two packages for any term (an installer and a portable build).
async fn search(
    State(f): State<Feed>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    f.searches
        .lock()
        .unwrap()
        .push(q.get("searchTerm").cloned().unwrap_or_default());
    let entry = |id: &str, title: &str| {
        format!(
            r#"<entry><title type="text">{id}</title><author><name>Test Vendor</name></author><content type="application/zip" src="{base}/api/v2/package/{id}/1.2.0"/><m:properties><d:Id>{id}</d:Id><d:Version>1.2.0</d:Version><d:Title>{title}</d:Title><d:IsPrerelease m:type="Edm.Boolean">false</d:IsPrerelease><d:Published m:type="Edm.DateTime">2026-11-01T00:00:00</d:Published></m:properties></entry>"#,
            base = f.base
        )
    };
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">{}{}</feed>"#,
        entry("testapp.portable", "Test App (Portable)"),
        entry("testapp", "Test App")
    );
    ([(header::CONTENT_TYPE, "application/atom+xml")], xml)
}

async fn package(
    State(f): State<Feed>,
    Path((_id, v)): Path<(String, String)>,
) -> impl IntoResponse {
    let script = f
        .versions
        .lock()
        .unwrap()
        .iter()
        .find(|(x, _)| *x == v)
        .map(|(_, m)| m.script.clone());
    match script {
        Some(s) => (StatusCode::OK, nupkg(&v, &s)).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn installer_of(State(f): State<Feed>, Path(v): Path<String>) -> impl IntoResponse {
    match f.installers.lock().unwrap().get(&v) {
        Some(b) => (StatusCode::OK, b.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn start_feed() -> Feed {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let feed = Feed {
        base,
        ..Default::default()
    };
    let app = Router::new()
        .route("/api/v2/FindPackagesById()", get(find_by_id))
        .route("/api/v2/Search()", get(search))
        .route("/api/v2/package/{id}/{version}", get(package))
        .route(
            "/pictures/icon",
            get(|State(f): State<Feed>| async move { f.icon.lock().unwrap().clone() }),
        )
        .route("/files/app-setup.exe", get(|| async { INSTALLER.to_vec() }))
        .route(
            "/winget/packageManifests/{id}",
            get(|State(f): State<Feed>, Path(id): Path<String>| async move {
                let versions = f.winget.lock().unwrap().clone();
                axum::Json(json!({"Data": {"PackageIdentifier": id, "Versions": versions}}))
            }),
        )
        .route("/files/v/{version}/app-setup.exe", get(installer_of))
        .route(
            "/files/tool/{names}",
            get(|Path(names): Path<String>| async move { tool_zip(&names) }),
        )
        .with_state(feed.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    feed
}

impl Feed {
    fn add(&self, v: &str, published: DateTime<Utc>) {
        let script = script_for(&self.base);
        self.versions.lock().unwrap().push((
            v.into(),
            MockVersion {
                published,
                listed: true,
                script,
            },
        ));
    }
    /// A version with an installer of its own.
    fn add_installer(&self, v: &str, published: DateTime<Utc>, installer: Vec<u8>) {
        self.add(v, published);
        let script = script_for(&self.base)
            .replace("/files/", &format!("/files/v/{v}/"))
            .replace(
                &hex::encode(sha2::Sha256::digest(INSTALLER)),
                &hex::encode(sha2::Sha256::digest(&installer)),
            );
        self.set_script(v, &script);
        self.installers.lock().unwrap().insert(v.into(), installer);
    }
    fn set_script(&self, v: &str, script: &str) {
        for (x, m) in self.versions.lock().unwrap().iter_mut() {
            if x == v {
                m.script = script.into();
            }
        }
    }
    fn unlist(&self, v: &str) {
        for (x, m) in self.versions.lock().unwrap().iter_mut() {
            if x == v {
                m.listed = false;
            }
        }
    }
}

// ---------- the admin API ----------

async fn admin(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => {
            req = req.header(header::CONTENT_LENGTH, "0");
            req.body(Body::empty()).unwrap()
        }
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let s = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn signing_ready(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": pk})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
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
    for kid in kids {
        let (s, v) = admin(
            app,
            Method::POST,
            &format!("/api/v1/keys/{kid}/activate"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

/// The app setting in the policy version a group is assigned.
async fn group_app(app: &Router, group: &str, policy: &str) -> (i64, Value) {
    let (s, v) = admin(
        app,
        Method::GET,
        &format!("/api/v1/device-groups/{group}/policies"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let a = v["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["policy_id"] == policy)
        .unwrap()
        .clone();
    let ver = a["version"].as_i64().unwrap();
    let (_, pv) = admin(
        app,
        Method::GET,
        &format!("/api/v1/policies/{policy}/versions/{ver}"),
        None,
    )
    .await;
    let p: PolicyVersion = serde_json::from_value(pv["policy"].clone()).unwrap();
    let s = p
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.applications@1")
        .unwrap();
    (ver, s.value.clone())
}

async fn version_status(app: &Router, source: &str, v: &str) -> Value {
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

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn feed_quarantine_approval_and_rollout(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    // Feed-credential keys: mdm-api seals to feed-1's public half; staging already holds a newer
    // feed-2 in front and re-seals on its first poll (rotation).
    let (k1, k2) = ([1u8; 32], [2u8; 32]);
    let pub1 = mdm_core::envelope::b64(&mdm_core::vault::public_key_of(&k1));
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek.clone())
        .with_content(mdm_content::ContentStore::new(&content))
        .with_feed_seal_key(&format!("feed-1:{pub1}"))
        .unwrap();
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        // As the restricted role mdm-staging --db-grants sets up.
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![("feed-2".into(), k2), ("feed-1".into(), k1)],
        egress: Default::default(),
        max_bytes: 10 << 20,
    };
    // The restricted role can't read keys or change devices, policies or the schema.
    for sql in [
        "SELECT count(*) FROM signing_keys",
        "UPDATE devices SET hostname = hostname",
        "DELETE FROM audit_log",
        "CREATE TABLE staging_was_here (x int)",
    ] {
        let e = sqlx::query(sql).execute(&staging.pool).await.unwrap_err();
        assert!(e.to_string().contains("permission denied"), "{sql}: {e}");
    }
    let feed = start_feed().await;
    let t0 = Utc::now();
    feed.add("0.9.0", t0 - Duration::days(60));
    feed.add("1.0.0", t0 - Duration::days(30));

    // Feed with a credential (sealed, never returned) and a tracked app, automatic approval.
    let (s, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({
        "name": "Chocolatey mirror", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base),
        "credential": "feed-api-key-1"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{f}");
    assert_eq!(f["has_credential"], true);
    assert!(f.get("credential_enc").is_none());
    let (s, bad) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "x", "kind": "nuget_v2", "url": "http://example.com/"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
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
    let app_id = src["app_id"].as_str().unwrap().to_string();

    // Baseline round: only the newest version, already past its quarantine.
    let sum = staging.poll_due(t0).await.unwrap();
    assert_eq!(
        (sum.sources, sum.new_versions, sum.converted, sum.errors),
        (1, 1, 1, 0)
    );
    let v1 = version_status(&app, &sid, "1.0.0").await;
    assert_eq!(v1["status"], "quarantined");
    assert_eq!(v1["baseline"], true);
    assert_eq!(v1["review"], json!([]), "{v1}");
    assert!(version_status(&app, &sid, "0.9.0").await.is_null());
    // The credential reached the feed, and was re-sealed to the newest feed key.
    assert_eq!(
        feed.keys_seen
            .lock()
            .unwrap()
            .last()
            .cloned()
            .flatten()
            .as_deref(),
        Some("feed-api-key-1")
    );
    let stored: String = sqlx::query_scalar("SELECT credential_enc FROM app_feeds")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(stored.contains("\"kid\":\"feed-2\""), "{stored}");
    assert!(!stored.contains("feed-api-key-1"));
    // A new credential keeps the old one as a fallback until the feed has accepted the new one;
    // then the old one is forgotten (and audited).
    let fid = f["id"].as_str().unwrap();
    let (s, _) = admin(
        &app,
        Method::PATCH,
        &format!("/api/v1/app-feeds/{fid}"),
        Some(json!({"credential": "feed-api-key-2"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let prev = || async {
        sqlx::query_scalar::<_, Option<String>>("SELECT credential_prev_enc FROM app_feeds")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert!(prev().await.is_some());
    let src_row = mdm_db::app_updates::source(&pool, DEFAULT_TENANT_ID, sid.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    staging.poll_source(&src_row, t0).await.unwrap();
    assert_eq!(
        feed.keys_seen
            .lock()
            .unwrap()
            .last()
            .cloned()
            .flatten()
            .as_deref(),
        Some("feed-api-key-2")
    );
    assert!(prev().await.is_none(), "previous credential retired");
    // Even the baseline is watched for a day before it is ready.
    let e = mdm_api::app_updates::run_engine(&state, t0).await.unwrap();
    assert_eq!((e.ready, e.approved, e.rolled_out), (0, 0, 0));
    let e = mdm_api::app_updates::run_engine(&state, t0 + Duration::hours(25))
        .await
        .unwrap();
    assert_eq!((e.ready, e.approved, e.rolled_out), (1, 1, 0));
    let v1 = version_status(&app, &sid, "1.0.0").await;
    assert_eq!(v1["status"], "approved");
    assert_eq!(v1["approved_by"], "system:app-updates");
    let setting1 = v1["setting"].clone();
    assert_eq!(setting1["format"], "exe");
    assert_eq!(setting1["display_name"], "Test App");
    // The package's title only: Windows may list "Test App x64".
    assert_eq!(setting1["display_name_match"], "prefix");
    assert_eq!(setting1["install_args"], json!(["/S"]));
    assert_eq!(setting1["version"], "1.0.0");
    assert_eq!(setting1["mdm"]["app_id"], app_id.as_str());

    // A policy with the app, on two groups: Pilot rolls out automatically, Office by hand.
    let (_, pilot) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Pilot"})),
    )
    .await;
    let (_, office) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Office"})),
    )
    .await;
    let (pilot, office) = (
        pilot["id"].as_str().unwrap().to_string(),
        office["id"].as_str().unwrap().to_string(),
    );
    let (s, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Apps"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let pid = p["id"].as_str().unwrap().to_string();
    let mut value = setting1.clone();
    value["name"] = json!("Test App (company)");
    value["install_args"] = json!(["/S", "/NoDesktopIcon"]); // the admin's own switch
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": [
            {"type": "desktop.applications@1", "id": "testapp", "value": value},
            {"type": "desktop.screen_lock@1", "value": {"idle_lock_secs": 300}}
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for g in [&pilot, &office] {
        let (s, v) = admin(
            &app,
            Method::PUT,
            &format!("/api/v1/device-groups/{g}/policies"),
            Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let (s, r) = admin(
        &app,
        Method::PUT,
        &format!("/api/v1/app-updates/sources/{sid}/rules/{office}"),
        Some(json!({"rollout": "manual"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");

    // 1.1.0 appears: quarantined for 2 days from its publish time.
    let t1 = t0 + Duration::hours(7);
    feed.add("1.1.0", t1 - Duration::hours(1));
    let sum = staging.poll_due(t1).await.unwrap();
    assert_eq!((sum.new_versions, sum.converted), (1, 1));
    let e = mdm_api::app_updates::run_engine(&state, t1 + Duration::days(1))
        .await
        .unwrap();
    assert_eq!((e.ready, e.approved, e.rolled_out), (0, 0, 0));
    assert_eq!(
        version_status(&app, &sid, "1.1.0").await["status"],
        "quarantined"
    );

    // After the quarantine: approved and rolled out to Pilot only.
    let t2 = t1 + Duration::days(2);
    let e = mdm_api::app_updates::run_engine(&state, t2).await.unwrap();
    assert_eq!((e.ready, e.approved, e.rolled_out), (1, 1, 1), "{e:?}");
    let (pv, pilot_app) = group_app(&app, &pilot, &pid).await;
    assert_eq!(pv, 2);
    assert_eq!(pilot_app["version"], "1.1.0");
    // The name belongs to the catalog app (docs/design/app-lifecycle-and-internal-app-store.md,
    // "App details"): a name typed into the setting gives way to the app's at publish.
    assert_eq!(pilot_app["name"], "Test App");
    assert_eq!(pilot_app["install_args"], json!(["/S", "/NoDesktopIcon"]));
    assert_ne!(pilot_app["mdm"]["sha256"], Value::Null);
    let (ov, office_app) = group_app(&app, &office, &pid).await;
    assert_eq!((ov, office_app["version"].as_str()), (1, Some("1.0.0")));
    let (_, d) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{sid}"),
        None,
    )
    .await;
    let og = d["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["group_id"] == office.as_str())
        .unwrap();
    assert_eq!(og["update_available"], true, "{og}");
    assert_eq!(og["current_version"], "1.0.0");
    assert_eq!(og["target_version"], "1.1.0");
    // Nothing more moves on its own.
    let e = mdm_api::app_updates::run_engine(&state, t2).await.unwrap();
    let (_, d) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{sid}"),
        None,
    )
    .await;
    assert_eq!(e.rolled_out, 0, "{}", d["rollouts"]);

    // Office by hand: same signed policy version as Pilot.
    let (s, m) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/rollout"),
        Some(json!({"group_ids": [office]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["moved"][0]["policy_version"], 2);
    assert_eq!(group_app(&app, &office, &pid).await.0, 2);

    // 1.2.0 is pulled while in quarantine: withdrawn, never approved.
    let t3 = t2 + Duration::hours(7);
    feed.add("1.2.0", t3);
    staging.poll_due(t3).await.unwrap();
    let t4 = t3 + Duration::hours(7);
    feed.unlist("1.2.0");
    staging.poll_due(t4).await.unwrap();
    let e = mdm_api::app_updates::run_engine(&state, t4 + Duration::days(5))
        .await
        .unwrap();
    assert_eq!((e.withdrawn, e.approved), (1, 0), "{e:?}");
    assert_eq!(
        version_status(&app, &sid, "1.2.0").await["status"],
        "withdrawn"
    );

    // 1.3.0's script does something the converter doesn't: needs review, manual approval only.
    let t5 = t4 + Duration::hours(7);
    feed.add("1.3.0", t5 - Duration::days(10));
    feed.set_script("1.3.0", "Start-Process 'https://x/setup.exe' -Wait");
    staging.poll_due(t5).await.unwrap();
    let e = mdm_api::app_updates::run_engine(&state, t5 + Duration::days(3))
        .await
        .unwrap();
    assert_eq!(e.needs_review, 1, "{e:?}");
    let v13 = version_status(&app, &sid, "1.3.0").await;
    assert_eq!(v13["status"], "needs_review");
    let notes = v13["review"].to_string();
    assert!(notes.contains("no Install-ChocolateyPackage"), "{notes}");
    assert!(
        notes.contains("install script changed since approved version 1.1.0"),
        "{notes}"
    );
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/versions/1.3.0/approve"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/versions/1.3.0/reject"),
        Some(json!({"reason": "own installer"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // The approved 1.1.0 is pulled upstream: rollout halts; groups stay where they are.
    let t6 = t5 + Duration::hours(7);
    feed.unlist("1.1.0");
    staging.poll_due(t6).await.unwrap();
    let e = mdm_api::app_updates::run_engine(&state, t6).await.unwrap();
    assert_eq!(e.halted, 1, "{e:?}");
    let (_, d) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{sid}"),
        None,
    )
    .await;
    assert!(d["source"]["halted_reason"]
        .as_str()
        .unwrap()
        .contains("1.1.0"));
    // Roll back by hand to 1.0.0: switches the admin set are kept.
    let (s, m) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/rollout"),
        Some(json!({"group_ids": [pilot, office], "version": "1.0.0"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{m}");
    let (pv, back) = group_app(&app, &pilot, &pid).await;
    assert_eq!((pv, back["version"].as_str()), (3, Some("1.0.0")));
    assert_eq!(back["install_args"], json!(["/S", "/NoDesktopIcon"]));
    assert_eq!(back["mdm"]["sha256"], setting1["mdm"]["sha256"]);

    // An App manager can approve versions, but not change feeds or approval rules, nor move
    // groups (that needs policy.publish and group.assign).
    let (s, t) = admin(
        &app,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "apps", "role": "app_manager", "ttl_days": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let am = t["token"].as_str().unwrap().to_string();
    let as_am = |method: Method, uri: String, body: Option<Value>| {
        let app = app.clone();
        let am = am.clone();
        async move {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {am}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.unwrap_or(json!({})).to_string()))
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        }
    };
    let fid = f["id"].as_str().unwrap();
    assert_eq!(
        as_am(
            Method::PATCH,
            format!("/api/v1/app-feeds/{fid}"),
            Some(json!({"url": "https://evil.example/api/v2/"}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        as_am(
            Method::PATCH,
            format!("/api/v1/app-updates/sources/{sid}"),
            Some(json!({"approval": "automatic", "quarantine_days": 0}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        as_am(
            Method::POST,
            format!("/api/v1/app-updates/sources/{sid}/rollout"),
            Some(json!({"group_ids": [pilot]}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        as_am(
            Method::PUT,
            format!("/api/v1/app-updates/sources/{sid}/rules/{office}"),
            Some(json!({"rollout": "automatic"}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        as_am(
            Method::GET,
            format!("/api/v1/app-updates/sources/{sid}"),
            None
        )
        .await,
        StatusCode::OK
    );

    // An Admin token scoped to Office can't set a rule (a pin moves the group too) or roll out
    // for Pilot, nor approve versions for everyone.
    let (s, t) = admin(
        &app,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "office admin", "role": "admin", "ttl_days": 1, "device_group_ids": [office]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let scoped = t["token"].as_str().unwrap().to_string();
    let as_scoped = |method: Method, uri: String, body: Value| {
        let app = app.clone();
        let tok = scoped.clone();
        async move {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        }
    };
    assert_eq!(
        as_scoped(
            Method::PUT,
            format!("/api/v1/app-updates/sources/{sid}/rules/{pilot}"),
            json!({"rollout": "automatic", "pinned_version": "1.0.0"})
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        as_scoped(
            Method::POST,
            format!("/api/v1/app-updates/sources/{sid}/rollout"),
            json!({"group_ids": [pilot]})
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        as_scoped(
            Method::POST,
            format!("/api/v1/app-updates/sources/{sid}/versions/1.3.0/approve"),
            json!({"reason": "x"})
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        as_scoped(
            Method::PUT,
            format!("/api/v1/app-updates/sources/{sid}/rules/{office}"),
            json!({"rollout": "manual"})
        )
        .await,
        StatusCode::OK
    );

    // Lookalike hosts aren't lab feeds; credentials in URLs are refused.
    for url in [
        "http://localhost.evil.example/api/v2/",
        "http://127.0.0.1.nip.io/api/v2/",
        "https://u:p@feed.example/api/v2/",
    ] {
        let (s, v) = admin(
            &app,
            Method::PATCH,
            &format!("/api/v1/app-feeds/{fid}"),
            Some(json!({"url": url})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{url}: {v}");
    }

    // The feed moves to another address: its credential is dropped, its apps halt and the
    // versions still waiting are withdrawn.
    let t7 = t6 + Duration::hours(7);
    feed.add("1.4.0", t7 - Duration::days(9));
    staging.poll_due(t7).await.unwrap();
    assert_eq!(
        version_status(&app, &sid, "1.4.0").await["status"],
        "quarantined"
    );
    // Nor approve a version early (or one that needs review): that skips the quarantine.
    assert_eq!(
        as_am(
            Method::POST,
            format!("/api/v1/app-updates/sources/{sid}/versions/1.4.0/approve"),
            Some(json!({"reason": "trust me"}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    let (s, _) = admin(
        &app,
        Method::PATCH,
        &format!("/api/v1/app-updates/sources/{sid}"),
        Some(json!({"resume": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let other = feed.base.replace("127.0.0.1", "localhost");
    let (s, moved) = admin(
        &app,
        Method::PATCH,
        &format!("/api/v1/app-feeds/{fid}"),
        Some(json!({"url": format!("{other}/api/v2/")})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{moved}");
    assert_eq!(moved["has_credential"], false);
    let v14 = version_status(&app, &sid, "1.4.0").await;
    assert_eq!(v14["status"], "withdrawn", "{v14}");
    let (_, d) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{sid}"),
        None,
    )
    .await;
    assert!(d["source"]["halted_reason"]
        .as_str()
        .unwrap()
        .contains("address changed"));
    assert_eq!(d["source"]["baseline_done"], false);
    // The next poll goes out without the old credential.
    let before = feed.keys_seen.lock().unwrap().len();
    staging.poll_due(t7 + Duration::hours(7)).await.unwrap();
    let seen = feed.keys_seen.lock().unwrap().clone();
    assert!(seen.len() > before);
    assert!(seen[before..].iter().all(Option::is_none), "{seen:?}");

    // The audit log has the automatic decisions with their rule.
    let (_, audit) = admin(&app, Method::GET, "/api/v1/audit?limit=200", None).await;
    let actions: Vec<String> = audit
        .as_array()
        .or(audit["items"].as_array())
        .unwrap()
        .iter()
        .filter_map(|a| {
            Some(format!(
                "{} {}",
                a["actor"].as_str()?,
                a["action"].as_str()?
            ))
        })
        .collect();
    for want in [
        "system:app-updates app_update.approve",
        "system:app-updates app_update.rollout",
        "system:app-updates app_update.withdrawn",
        "system:app-updates app_update.halted",
        "system:staging content.upload",
        "system:staging app_update.seen",
        "system:staging app_update.converted",
        "system:staging app_update.listing_changed",
        "system:staging app_feed.credential_resealed",
    ] {
        assert!(
            actions.iter().any(|a| a == want),
            "missing {want}: {actions:?}"
        );
    }
    let _ = std::fs::remove_dir_all(content);
}

/// The console's version list (filters, paging) and automatic approval based on past approvals
/// (PLAN.md, "App and update management in the console").
/// Tracked apps follow the setting `updates.approval` unless they have a rule of their own; apps
/// tracked before they could are switched over by an admin.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn apps_follow_the_approval_setting(pool: PgPool) {
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let app = mdm_api::router(state.clone());
    let (_, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "choco", "kind": "nuget_v2",
                    "url": "https://community.chocolatey.org/api/v2/"})),
    )
    .await;
    let track = |package: &'static str, approval: Option<&'static str>| {
        let (app, feed) = (app.clone(), f["id"].clone());
        async move {
            let mut b = json!({"feed_id": feed, "package_id": package});
            if let Some(a) = approval {
                b["approval"] = json!(a);
            }
            let (s, v) = admin(&app, Method::POST, "/api/v1/app-updates/sources", Some(b)).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v["id"].as_str().unwrap().to_string()
        }
    };
    let rule = |id: String| {
        let app = app.clone();
        async move {
            let path = format!("/api/v1/app-updates/sources/{id}");
            let (_, d) = admin(&app, Method::GET, &path, None).await;
            (
                d["source"]["approval"].as_str().unwrap().to_string(),
                d["source"]["approval_follows"].as_bool().unwrap(),
                d["approval_default"].as_str().unwrap().to_string(),
            )
        }
    };
    let is = |a: &str, follows: bool, default: &str| (a.to_string(), follows, default.to_string());
    let set = |v: Value| {
        let app = app.clone();
        async move {
            let b = json!({"values": {"updates.approval": v}});
            let (s, v) = admin(&app, Method::PATCH, "/api/v1/settings", Some(b)).await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
    };
    let plain = track("plain", None).await;
    let named = track("named", Some("default")).await;
    let own = track("own", Some("manual")).await;
    assert_eq!(rule(plain.clone()).await, is("manual", true, "manual"));
    assert_eq!(rule(named.clone()).await, is("manual", true, "manual"));

    // The setting reaches the apps that follow it, and only those.
    set(json!("automatic")).await;
    assert_eq!(
        rule(plain.clone()).await,
        is("automatic", true, "automatic")
    );
    assert_eq!(
        rule(named.clone()).await,
        is("automatic", true, "automatic")
    );
    assert_eq!(rule(own.clone()).await, is("manual", false, "automatic"));

    // A rule of its own on the app's page, and back.
    let patch = |id: &str, a: &str| {
        let (app, path) = (app.clone(), format!("/api/v1/app-updates/sources/{id}"));
        let b = json!({ "approval": a });
        async move {
            let (s, v) = admin(&app, Method::PATCH, &path, Some(b)).await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
    };
    patch(&named, "after_history").await;
    set(json!("manual")).await;
    assert_eq!(
        rule(named.clone()).await,
        is("after_history", false, "manual")
    );
    patch(&named, "default").await;
    assert_eq!(rule(named.clone()).await, is("manual", true, "manual"));
    // An edit that doesn't name the rule leaves it alone.
    let (s, _) = admin(
        &app,
        Method::PATCH,
        &format!("/api/v1/app-updates/sources/{named}"),
        Some(json!({"quarantine_days": 3})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(rule(named.clone()).await.1);

    // One step for apps with a rule from before; a package tracked as a driver is left out.
    set(json!("automatic")).await;
    let driver = track("driver", Some("manual")).await;
    sqlx::query("UPDATE app_sources SET prefs = '{\"driver\": true}' WHERE id = $1")
        .bind(uuid::Uuid::parse_str(&driver).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/follow-approval",
        Some(json!({"source_ids": [plain, own, driver]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["approval"], "automatic");
    assert_eq!(v["changed"], json!([own]), "{v}");
    assert_eq!(rule(own.clone()).await, is("automatic", true, "automatic"));
    assert_eq!(rule(driver).await, is("manual", false, "automatic"));

    // Back to the default, and an app that missed a change gets it with the next pass.
    set(Value::Null).await;
    assert_eq!(rule(own.clone()).await, is("manual", true, "manual"));
    sqlx::query("UPDATE app_sources SET approval = 'automatic' WHERE id = $1")
        .bind(uuid::Uuid::parse_str(&own).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    mdm_api::app_updates::run_engine(&state, Utc::now())
        .await
        .unwrap();
    assert_eq!(rule(own).await, is("manual", true, "manual"));
}

/// `by=app`: one app's packages from several feeds stand together, pages count apps, and a package
/// another repository of the same release has newer is marked.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn versions_by_app(pool: PgPool) {
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let app = mdm_api::router(state);
    let fedora = "https://dl.fedoraproject.org/pub/fedora/linux";
    let deb = |suite: &str| json!({"suite": suite, "architecture": "amd64"});
    let feeds = [
        (
            "Fedora 44",
            "rpm",
            format!("{fedora}/releases/44/Everything/x86_64/os/"),
            json!({"architecture": "x86_64"}),
        ),
        (
            "Fedora 44 updates",
            "rpm",
            format!("{fedora}/updates/44/Everything/x86_64/"),
            json!({"architecture": "x86_64"}),
        ),
        (
            "Debian 12",
            "apt",
            "https://deb.debian.org/debian".into(),
            deb("bookworm"),
        ),
        (
            "Debian 12 backports",
            "apt",
            "https://deb.debian.org/debian".into(),
            deb("bookworm-backports"),
        ),
        (
            "Chocolatey",
            "nuget_v2",
            "https://community.chocolatey.org/api/v2/".into(),
            json!({}),
        ),
    ];
    let mut ids = HashMap::new();
    for (name, kind, url, options) in feeds {
        let id = uuid::Uuid::now_v7();
        sqlx::query("INSERT INTO app_feeds (id, tenant_id, name, kind, url, options, created_by) VALUES ($1, $2, $3, $4, $5, $6, 't')")
            .bind(id).bind(DEFAULT_TENANT_ID).bind(name).bind(kind).bind(url).bind(options)
            .execute(&pool).await.unwrap();
        ids.insert(name, id);
    }
    // (feed, package, version, status, days ago)
    let versions = [
        ("Fedora 44", "putty", "0.83-4.fc44", "ready", 9),
        ("Fedora 44 updates", "putty", "0.84-1.fc44", "ready", 1),
        ("Debian 12", "putty", "0.78-2+deb12u2", "needs_review", 5),
        ("Debian 12 backports", "putty", "0.83-1~bpo12+1", "ready", 4),
        ("Fedora 44", "vlc", "3.0.21-1.fc44", "ready", 2),
        // The newer one isn't out of quarantine, so nothing replaces the older one yet.
        (
            "Fedora 44 updates",
            "vlc",
            "3.0.22-1.fc44",
            "quarantined",
            2,
        ),
        ("Chocolatey", "winmerge", "2.16.40", "ready", 3),
        ("Chocolatey", "winmerge", "2.16.44", "ready", 3),
    ];
    let mut sources: HashMap<(&str, &str), uuid::Uuid> = HashMap::new();
    for (feed, package, version, status, days) in versions {
        let source = match sources.get(&(feed, package)) {
            Some(s) => *s,
            None => {
                let (a, s) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
                let platform = if feed == "Chocolatey" {
                    "windows"
                } else {
                    "linux"
                };
                sqlx::query("INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by) VALUES ($1, $2, $3, $4, $5, 't')")
                    .bind(a).bind(DEFAULT_TENANT_ID).bind(platform).bind(format!("{package}@{feed}")).bind(package)
                    .execute(&pool).await.unwrap();
                sqlx::query("INSERT INTO app_sources (id, tenant_id, feed_id, package_id, app_id, created_by) VALUES ($1, $2, $3, $4, $5, 't')")
                    .bind(s).bind(DEFAULT_TENANT_ID).bind(ids[feed]).bind(package).bind(a)
                    .execute(&pool).await.unwrap();
                sources.insert((feed, package), s);
                s
            }
        };
        sqlx::query("INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, setting, published_at) VALUES ($1, $2, $3, $4, '{\"format\": \"x\"}', now() - make_interval(days => $5))")
            .bind(DEFAULT_TENANT_ID).bind(source).bind(version).bind(status).bind(days)
            .execute(&pool).await.unwrap();
    }
    let device = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, hostname, status) VALUES ($1, $2, 'linux', 'f', 'active')")
        .bind(device).bind(DEFAULT_TENANT_ID).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO device_inventory (device_id, section, data, sha256, observed_at) VALUES ($1, 'os', $2, 'x', now())")
        .bind(device).bind(json!({"distribution": "fedora", "os_version": "44"})).execute(&pool).await.unwrap();

    let list = |qs: &str| {
        let (app, url) = (app.clone(), format!("/api/v1/app-updates/versions?{qs}"));
        async move { admin(&app, Method::GET, &url, None).await }
    };
    let rows = |v: &Value| -> Vec<(String, String)> {
        let items = v["items"].as_array().unwrap();
        items
            .iter()
            .map(|i| {
                (
                    i["group"]["name"].as_str().unwrap().to_string(),
                    i["version"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    let (s, all) = list("by=app&status=ready,needs_review").await;
    assert_eq!(s, StatusCode::OK, "{all}");
    assert_eq!((&all["apps"], &all["total"]), (&json!(3), &json!(7)));
    let of = |v: &str| {
        let items = all["items"].as_array().unwrap();
        items.iter().find(|i| i["version"] == v).unwrap()["group"].clone()
    };
    // The newest release first; an app's versions together, whatever their own dates.
    let names: Vec<String> = rows(&all).into_iter().map(|r| r.0.to_lowercase()).collect();
    assert_eq!(names[..4], ["putty", "putty", "putty", "putty"]);
    // The catalog's name for the app, not the package's.
    assert_eq!(names[4], "vlc media player", "{names:?}");
    assert_eq!(names[5..], ["winmerge", "winmerge"]);
    assert_eq!(of("0.83-4.fc44")["newer"]["feed_name"], "Fedora 44 updates");
    assert_eq!(of("0.83-4.fc44")["newer"]["version"], "0.84-1.fc44");
    assert_eq!(of("0.84-1.fc44")["newer"], Value::Null);
    // Devices take backports only when asked to; a quarantined version replaces nothing.
    assert_eq!(of("0.78-2+deb12u2")["newer"], Value::Null);
    assert_eq!(of("3.0.21-1.fc44")["newer"], Value::Null);
    assert_eq!(of("2.16.40")["newer"]["version"], "2.16.44");
    assert_eq!(of("0.84-1.fc44")["release_in_use"], true);
    assert_eq!(of("0.78-2+deb12u2")["release_in_use"], false);
    assert_eq!(of("2.16.44")["release_in_use"], Value::Null);

    // Pages count apps and never split one.
    let (_, first) = list("by=app&status=ready,needs_review&limit=1").await;
    assert_eq!((rows(&first).len(), &first["apps"]), (4, &json!(3)));
    let (_, last) = list("by=app&status=ready,needs_review&limit=2&offset=2").await;
    assert_eq!(rows(&last).len(), 2);
    let (_, none) = list("by=app&status=ready,needs_review&offset=3").await;
    assert_eq!(
        (rows(&none).len(), &none["apps"], &none["total"]),
        (0, &json!(3), &json!(7))
    );
    // A filter narrows an app's row to what matches; what replaces a version still counts.
    let (_, one) = list(&format!("by=app&feed_id={}&q=putty", ids["Fedora 44"])).await;
    assert_eq!((&one["apps"], &one["total"]), (&json!(1), &json!(1)));
    assert_eq!(one["items"][0]["group"]["newer"]["version"], "0.84-1.fc44");
    // Only releases a device reports: Debian 12 goes, feeds for no single release stay.
    let (_, used) = list("by=app&status=ready,needs_review&release_in_use=true").await;
    assert_eq!(
        (&used["total"], &used["left_out"], &used["apps"]),
        (&json!(5), &json!(2), &json!(3))
    );
    assert_eq!(all["left_out"], Value::Null);
    let (_, flat) = list("status=ready,needs_review&release_in_use=true").await;
    assert_eq!((&flat["total"], &flat["left_out"]), (&json!(5), &json!(2)));
    // Without it the list stays as it was.
    let (_, flat) = list("status=ready,needs_review&limit=2").await;
    assert_eq!(
        (&flat["total"], &flat["apps"], &flat["items"][0]["group"]),
        (&json!(7), &Value::Null, &Value::Null)
    );
    assert_eq!(list("by=feed").await.0, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn version_list_and_approval_from_history(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek)
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        // One connection: a poll that needs a second while it holds one never gets it.
        pool: sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect_with((*pool.connect_options()).clone())
            .await
            .unwrap(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let feed = start_feed().await;
    let t0 = Utc::now();
    feed.add("1.0.0", t0 - Duration::days(30));
    let (_, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "lab", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)})),
    )
    .await;
    let (s, src) = admin(&app, Method::POST, "/api/v1/app-updates/sources", Some(json!({
        "feed_id": f["id"], "package_id": "testapp", "name": "Test App", "approval": "after_history",
        "history_min_approvals": 2, "quarantine_days": 0, "min_watch_hours": 0}))).await;
    assert_eq!(s, StatusCode::CREATED, "{src}");
    assert_eq!(src["history_min_approvals"], 2);
    let sid = src["id"].as_str().unwrap().to_string();
    let engine = |t| {
        let st = state.clone();
        async move { mdm_api::app_updates::run_engine(&st, t).await.unwrap() }
    };

    // No history yet: ready, but waits for a person.
    let mut t = t0;
    staging.poll_due(t).await.unwrap();
    assert_eq!(engine(t).await.approved, 0);
    assert_eq!(version_status(&app, &sid, "1.0.0").await["status"], "ready");
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/versions/decide",
        Some(json!({
        "decision": "approve", "items": [{"source_id": sid, "version": "1.0.0"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // One person approval of two: 1.1.0 still waits; approved by hand.
    t += Duration::hours(7);
    feed.add("1.1.0", t - Duration::hours(1));
    staging.poll_due(t).await.unwrap();
    assert_eq!(engine(t).await.approved, 0);
    admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/versions/1.1.0/approve"),
        None,
    )
    .await;
    // Two: 1.2.0 is approved by the rule, which says why.
    t += Duration::hours(7);
    feed.add("1.2.0", t - Duration::hours(1));
    staging.poll_due(t).await.unwrap();
    assert_eq!(engine(t).await.approved, 1);
    let v12 = version_status(&app, &sid, "1.2.0").await;
    assert_eq!(v12["status"], "approved");
    assert!(
        v12["approval_rule"]
            .as_str()
            .unwrap()
            .contains("2 earlier versions approved by a person"),
        "{v12}"
    );
    // A version pulled upstream breaks the streak: 1.4.0 waits again.
    t += Duration::hours(7);
    feed.add("1.3.0", t - Duration::hours(1));
    staging.poll_due(t).await.unwrap();
    feed.unlist("1.3.0");
    t += Duration::hours(7);
    staging.poll_due(t).await.unwrap();
    let e = engine(t).await;
    assert_eq!((e.withdrawn, e.approved), (1, 0), "{e:?}");
    t += Duration::hours(7);
    feed.add("1.4.0", t - Duration::hours(1));
    staging.poll_due(t).await.unwrap();
    assert_eq!(engine(t).await.approved, 0);
    assert_eq!(version_status(&app, &sid, "1.4.0").await["status"], "ready");
    // The list and its filters.
    let (_, g) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Pilot"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap();
    admin(
        &app,
        Method::PUT,
        &format!("/api/v1/app-updates/sources/{sid}/rules/{gid}"),
        Some(json!({"pinned_version": "1.1.0"})),
    )
    .await;
    let list = |qs: &str| {
        let app = app.clone();
        let qs = qs.to_string();
        async move {
            let (s, v) = admin(
                &app,
                Method::GET,
                &format!("/api/v1/app-updates/versions?{qs}"),
                None,
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{qs}: {v}");
            let versions: Vec<String> = v["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["version"].as_str().unwrap().to_string())
                .collect();
            (v["total"].as_i64().unwrap(), versions, v)
        }
    };
    assert_eq!(list("status=unapproved").await.1, vec!["1.4.0"]);
    assert_eq!(list("status=approved").await.0, 3);
    assert_eq!(list("status=withdrawn").await.1, vec!["1.3.0"]);
    let (s, v) = admin(&app, Method::POST, "/api/v1/app-updates/versions/decide", Some(json!({
        "decision": "reject", "reason": "not needed", "items": [{"source_id": sid, "version": "1.4.0"}]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(list("status=rejected").await.1, vec!["1.4.0"]);
    assert_eq!(list("status=unapproved").await.0, 0);
    // All or nothing: one refusal (approving a rejected version) leaves the others alone.
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/versions/decide",
        Some(json!({
        "decision": "approve", "reason": "x", "items": [{"source_id": sid, "version": "1.4.0"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(list("arch=x64").await.0, 5);
    assert_eq!(list("arch=arm64").await.0, 0);
    let (n, v, body) = list("pinned=true").await;
    assert_eq!((n, v), (1, vec!["1.1.0".to_string()]));
    assert_eq!(body["items"][0]["pinned_by"], json!(["Pilot"]));
    assert_eq!(list("pinned=false").await.0, 4);
    assert_eq!(list("q=1.2").await.1, vec!["1.2.0"]);
    let (n, v, _) = list("sort=name&limit=2&offset=2").await;
    assert_eq!((n, v.len()), (5, 2));
    let (s, _) = admin(
        &app,
        Method::GET,
        "/api/v1/app-updates/versions?status=bogus",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Delivery approvals: optional for everyone through the agent, required for Pilot with a deadline.
    let item = format!("{sid}/1.2.0");
    let (s, all) = admin(
        &app,
        Method::POST,
        "/api/v1/update-approvals",
        Some(json!({
        "item_kind": "app_version", "item_id": item, "action": "optional", "route": "agent"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{all}");
    let (s, pilot) = admin(
        &app,
        Method::POST,
        "/api/v1/update-approvals",
        Some(json!({
        "item_kind": "app_version", "item_id": item, "group_id": gid, "action": "install",
        "deadline": "2026-12-15T00:00:00Z", "reason": "pilot first"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{pilot}");
    let (s, os) = admin(&app, Method::POST, "/api/v1/update-approvals", Some(json!({
        "item_kind": "os_update", "item_id": "8D1A3E92-6A55-4E1B-9B8C-2E6E1A5C3F01", "action": "install", "route": "wsus"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{os}");
    assert_eq!(os["item_id"], "8d1a3e92-6a55-4e1b-9b8c-2e6e1a5c3f01");
    for bad in [
        json!({"item_kind": "os_update", "item_id": "KB5001234", "action": "install"}),
        json!({"item_kind": "app_version", "item_id": item, "action": "optional", "deadline": "2026-12-15T00:00:00Z"}),
        json!({"item_kind": "app_version", "item_id": item, "action": "install", "route": "usb"}),
    ] {
        let (s, v) = admin(&app, Method::POST, "/api/v1/update-approvals", Some(bad)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/update-approvals",
        Some(json!({
        "item_kind": "app_version", "item_id": format!("{sid}/1.4.0"), "action": "install"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // What a Pilot device gets: its group's row wins; another group sees the all-groups row.
    let mut conn = pool.acquire().await.unwrap();
    let pid: uuid::Uuid = gid.parse().unwrap();
    let eff = mdm_db::update_approvals::active_for_groups(&mut conn, DEFAULT_TENANT_ID, &[pid])
        .await
        .unwrap();
    let app_row = eff.iter().find(|a| a.item_kind == "app_version").unwrap();
    assert_eq!(
        (app_row.action.as_str(), app_row.group_id),
        ("install", Some(pid))
    );
    let eff = mdm_db::update_approvals::active_for_groups(
        &mut conn,
        DEFAULT_TENANT_ID,
        &[uuid::Uuid::now_v7()],
    )
    .await
    .unwrap();
    assert_eq!(
        eff.iter()
            .find(|a| a.item_kind == "app_version")
            .unwrap()
            .action,
        "optional"
    );
    // A change replaces the active row; the old one stays as history.
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/update-approvals",
        Some(json!({
        "item_kind": "app_version", "item_id": item, "action": "install", "route": "auto"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, active) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/update-approvals?item_id={item}"),
        None,
    )
    .await;
    assert_eq!(active.as_array().unwrap().len(), 2);
    let (_, hist) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/update-approvals?item_id={item}&include_revoked=true"),
        None,
    )
    .await;
    assert_eq!(hist.as_array().unwrap().len(), 3);
    let (s, _) = admin(
        &app,
        Method::DELETE,
        &format!("/api/v1/update-approvals/{}", pilot["id"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(sqlx::query("DELETE FROM update_approvals")
        .execute(&pool)
        .await
        .is_err());
    let _ = std::fs::remove_dir_all(content);
}

/// Proxy and app-source defaults come from the global settings; the proxy password reaches
/// staging as its own sealed copy (PLAN.md, "Internet access through a proxy").
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn proxy_and_defaults_from_settings(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let k1 = [5u8; 32];
    let pub1 = mdm_core::envelope::b64(&mdm_core::vault::public_key_of(&k1));
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek)
        .with_content(mdm_content::ContentStore::new(&content))
        .with_feed_seal_key(&format!("feed-1:{pub1}"))
        .unwrap();
    let app = mdm_api::router(state.clone());
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![("feed-1".into(), k1)],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    assert!(staging.current_egress().await.unwrap().proxy.is_none());
    let (s, v) = admin(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {
        "network.proxy_url": "http://proxy.corp.example:3128",
        "network.no_proxy": ".corp.example",
        "network.proxy_username": "staging",
        "network.proxy_password": "proxy-pass",
        "updates.quarantine_days": 3,
        "updates.approval": "after_history"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let e = staging.current_egress().await.unwrap();
    let p = e.proxy.unwrap();
    assert_eq!(p.url, "http://proxy.corp.example:3128");
    assert_eq!(p.no_proxy.as_deref(), Some(".corp.example"));
    assert_eq!(
        p.auth,
        Some(("staging".to_string(), "proxy-pass".to_string()))
    );
    // The staging copy is sealed, not plain; resetting the password drops it.
    let sealed: String = sqlx::query_scalar("SELECT sealed FROM staging_secrets")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!sealed.contains("proxy-pass"));
    let (s, _) = admin(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"network.proxy_password": null}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM staging_secrets")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    // New app sources take the defaults.
    let (_, f) = admin(&app, Method::POST, "/api/v1/app-feeds", Some(json!({"name": "c", "kind": "nuget_v2", "url": "https://community.chocolatey.org/api/v2/"}))).await;
    let (s, src) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(json!({"feed_id": f["id"], "package_id": "7zip.install"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{src}");
    assert_eq!(
        (
            src["quarantine_days"].as_i64(),
            src["approval"].as_str(),
            src["min_watch_hours"].as_i64()
        ),
        (Some(3), Some("after_history"), Some(24))
    );
    let _ = std::fs::remove_dir_all(content);
}

/// Approval rules for Windows updates: by classification after a delay, superseding an approved
/// update, per group; never over a person's decision.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn windows_update_approval_rules(pool: PgPool) {
    use mdm_db::approval_rules::UpdateFacts;
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let app = mdm_api::router(state.clone());
    let (_, g) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Pilot"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    for r in [
        json!({"name": "Security after 3 days", "priority": 10, "classifications": ["Security Updates", "Critical Updates"], "delay_days": 3, "deadline_days": 7}),
        json!({"name": "Replacements of approved updates", "priority": 5, "superseding_only": true}),
        json!({"name": "Pilot gets everything optional", "group_id": gid, "action": "optional"}),
    ] {
        let (s, v) = admin(&app, Method::POST, "/api/v1/approval-rules", Some(r)).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
    }
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/approval-rules",
        Some(json!({"name": "bad", "action": "optional", "deadline_days": 3})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let now = Utc::now();
    let id = |n: u8| format!("00000000-0000-0000-0000-0000000000{n:02x}");
    let updates = vec![
        UpdateFacts {
            update_id: id(1),
            title: "Cumulative".into(),
            classification: vec!["Security Updates".into()],
            published_at: Some(now - Duration::days(5)),
            ..Default::default()
        },
        UpdateFacts {
            update_id: id(2),
            title: "Fresh security".into(),
            classification: vec!["Security Updates".into()],
            published_at: Some(now - Duration::days(1)),
            ..Default::default()
        },
        UpdateFacts {
            update_id: id(3),
            title: "Driver".into(),
            classification: vec!["Drivers".into()],
            published_at: Some(now - Duration::days(40)),
            ..Default::default()
        },
        UpdateFacts {
            update_id: id(4),
            title: "Replaces 1".into(),
            classification: vec!["Updates".into()],
            supersedes: vec![id(1)],
            published_at: Some(now),
            ..Default::default()
        },
    ];
    let n = mdm_api::update_approvals::apply_rules(&state, &updates, now)
        .await
        .unwrap();
    // Every group: 1 (security, 5 days old) and 4 (replaces 1); not 2 (too new) or 3 (driver).
    // Pilot: all four, optional.
    assert_eq!(n, 6);
    let (_, all) = admin(
        &app,
        Method::GET,
        "/api/v1/update-approvals?item_kind=os_update",
        None,
    )
    .await;
    let rows = all.as_array().unwrap();
    let every: Vec<&str> = rows
        .iter()
        .filter(|r| r["group_id"].is_null())
        .map(|r| r["item_id"].as_str().unwrap())
        .collect();
    assert!(
        every.contains(&id(1).as_str()) && every.contains(&id(4).as_str()) && every.len() == 2,
        "{every:?}"
    );
    let one = rows
        .iter()
        .find(|r| r["item_id"] == id(1) && r["group_id"].is_null())
        .unwrap();
    assert_eq!(one["approved_by"], "system:app-updates");
    assert!(one["rule"]
        .as_str()
        .unwrap()
        .contains("Security after 3 days"));
    assert!(one["deadline"].is_string());
    assert_eq!(
        rows.iter()
            .filter(|r| r["group_id"] == gid.as_str() && r["action"] == "optional")
            .count(),
        4
    );
    // Nothing twice; a person's revocation stands.
    assert_eq!(
        mdm_api::update_approvals::apply_rules(&state, &updates, now)
            .await
            .unwrap(),
        0
    );
    let (s, _) = admin(
        &app,
        Method::DELETE,
        &format!("/api/v1/update-approvals/{}", one["id"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        mdm_api::update_approvals::apply_rules(&state, &updates, now)
            .await
            .unwrap(),
        0
    );
    // Later, 2 is old enough.
    assert_eq!(
        mdm_api::update_approvals::apply_rules(&state, &updates, now + Duration::days(3))
            .await
            .unwrap(),
        1
    );
    // App managers can't make standing rules.
    let (_, t) = admin(
        &app,
        Method::POST,
        "/api/v1/api-tokens",
        Some(json!({"name": "apps", "role": "app_manager", "ttl_days": 1})),
    )
    .await;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/approval-rules")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", t["token"].as_str().unwrap()),
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"name": "all"}).to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

/// Apps found on devices, linked to a feed package (PLAN.md, "Installed apps linked to feed
/// packages"): staging searches the feeds for the installed name, an admin links the best match,
/// which tracks the package, and the link counts devices behind the newest approved version.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn installed_app_linked_to_a_feed_package(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let feed = start_feed().await;
    let t0 = Utc::now();
    feed.add("1.0.0", t0 - Duration::days(30));
    feed.add("1.2.0", t0 - Duration::days(20));
    let (_, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "lab", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)})),
    )
    .await;

    // Three PCs report the app (two on 1.0, one on 1.2); one is retired.
    for (host, ver, status) in [
        ("pc1", "1.0.0", "active"),
        ("pc2", "1.0.0", "active"),
        ("pc3", "1.2.0", "active"),
        ("old", "0.9", "retired"),
    ] {
        let id = uuid::Uuid::now_v7();
        sqlx::query("INSERT INTO devices (id, tenant_id, platform, status, hostname) VALUES ($1, $2, 'windows', $3, $4)")
            .bind(id).bind(DEFAULT_TENANT_ID).bind(status).bind(host).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO device_apps (device_id, app_key, name, version, publisher, source, first_seen, last_seen) VALUES ($1, '{TESTAPP-GUID}', 'Test App 1.0 (x64)', $2, 'Test Vendor', 'msi', now(), now())")
            .bind(id).bind(ver).execute(&pool).await.unwrap();
    }

    // Search: queued, answered by staging, the installer build ranked above the portable one.
    let (s, l) = admin(
        &app,
        Method::POST,
        "/api/v1/installed-apps/lookups",
        Some(json!({"platform": "windows", "app_key": "{TESTAPP-GUID}"})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{l}");
    assert_eq!(
        (l["status"].as_str(), l["query"].as_str()),
        (Some("pending"), Some("Test App"))
    );
    assert_eq!(staging.run_lookups().await.unwrap(), 1);
    // The publisher ("Test Vendor") starts like the name, so the name without it is searched too.
    assert_eq!(
        feed.searches.lock().unwrap().as_slice(),
        ["'Test App'", "'App'"]
    );
    let (_, l) = admin(
        &app,
        Method::GET,
        &format!(
            "/api/v1/installed-apps/lookups/{}",
            l["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(l["status"], "done", "{l}");
    let pkgs = l["results"]["packages"].as_array().unwrap();
    assert_eq!(pkgs[0]["id"], "testapp", "{l}");
    assert!(pkgs[0]["score"].as_u64() > pkgs[1]["score"].as_u64());
    assert_eq!(pkgs[0]["feed_name"], "lab");

    // Unknown app, nothing to search, and the waiting-search limit.
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/installed-apps/lookups",
        Some(json!({"platform": "windows", "app_key": "nope"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/installed-apps/lookups",
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    for _ in 0..20 {
        admin(
            &app,
            Method::POST,
            "/api/v1/installed-apps/lookups",
            Some(json!({"query": "x"})),
        )
        .await;
    }
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/installed-apps/lookups",
        Some(json!({"query": "x"})),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);

    // Link: tracks the package with the default quarantine, named after the installed app.
    let (s, v) = admin(&app, Method::POST, "/api/v1/installed-apps/links", Some(json!({
        "platform": "windows", "app_key": "{TESTAPP-GUID}", "feed_id": f["id"], "package_id": "testapp",
        "track": {"approval": "automatic", "quarantine_days": 0, "min_watch_hours": 0}}))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["tracked_now"], true);
    assert_eq!(v["source"]["name"], "Test App");
    let sid = v["source"]["id"].as_str().unwrap().to_string();
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/installed-apps/links",
        Some(json!({"platform": "windows", "app_key": "{TESTAPP-GUID}", "source_id": sid})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Before any approval: no newest version, nothing behind.
    let (_, links) = admin(&app, Method::GET, "/api/v1/installed-apps/links", None).await;
    assert_eq!(
        (links[0]["devices"].as_i64(), links[0]["behind"].clone()),
        (Some(3), Value::Null),
        "{links}"
    );
    // The catalog app's category comes along, for the console's category filter.
    assert_eq!(links[0]["category"], Value::Null);
    sqlx::query("UPDATE apps SET category = 'Office' WHERE id = (SELECT app_id FROM app_sources WHERE id = $1::uuid)")
        .bind(&sid)
        .execute(&pool)
        .await
        .unwrap();
    let (_, links) = admin(&app, Method::GET, "/api/v1/installed-apps/links", None).await;
    assert_eq!(links[0]["category"], "Office", "{links}");
    // Add to policy before any approval: refused, or queued with `when_approved` (the Feeds tab's
    // Add to policy) and added by the engine once a version is approved.
    let (_, early) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Early"})),
    )
    .await;
    let early_id = early["id"].as_str().unwrap().to_string();
    let (_, src0) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{sid}"),
        None,
    )
    .await;
    let app0 = src0["source"]["app_id"].as_str().unwrap().to_string();
    // Each installed version names its devices; the retired one is left out.
    let on: Vec<(&str, i64, Vec<&str>)> = src0["installed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            let names = i["on"].as_array().unwrap().iter();
            (
                i["version"].as_str().unwrap(),
                i["devices"].as_i64().unwrap(),
                names.map(|d| d["hostname"].as_str().unwrap()).collect(),
            )
        })
        .collect();
    assert_eq!(
        on,
        [("1.2.0", 1, vec!["pc3"]), ("1.0.0", 2, vec!["pc1", "pc2"])],
        "{src0}"
    );
    assert!(src0["installed"][0]["on"][0]["device_id"].is_string());
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/apps/{app0}/add-to-policy"),
        Some(json!({"policy_id": early_id, "mode": "store"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/apps/{app0}/add-to-policy"),
        Some(json!({"policy_id": early_id, "mode": "store", "when_approved": true})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["waiting"], true);
    // The table also takes the mode for virtual machines (contract §49.4).
    for mode in ["vm", "store"] {
        sqlx::query("UPDATE app_policy_adds SET mode = $1")
            .bind(mode)
            .execute(&pool)
            .await
            .unwrap();
    }
    let (_, list) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    let row = |list: &Value| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == app0.as_str())
            .unwrap()
            .clone()
    };
    assert_eq!(
        row(&list)["waiting_policies"][0]["policy_name"],
        "Early",
        "{list}"
    );
    // Leaving copies alone that MyDM didn't install is remembered while the app waits, and goes with
    // the modes that change such copies (docs/design/leave-manual-copies.md).
    let (_, by_hand) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "By hand"})),
    )
    .await;
    let hand_id = by_hand["id"].as_str().unwrap().to_string();
    for (mode, want) in [
        ("store", StatusCode::BAD_REQUEST),
        ("upgrade", StatusCode::ACCEPTED),
    ] {
        let (s, v) = admin(
            &app,
            Method::POST,
            &format!("/api/v1/apps/{app0}/add-to-policy"),
            Some(
                json!({"policy_id": hand_id, "mode": mode, "when_approved": true,
                        "leave_manual_copies": true}),
            ),
        )
        .await;
        assert_eq!(s, want, "{v}");
    }
    // Staging records 1.2.0 as the baseline; the next version is approved automatically.
    staging.poll_due(t0).await.unwrap();
    feed.add("1.3.0", t0 - Duration::hours(2));
    staging.poll_due(t0 + Duration::hours(7)).await.unwrap();
    mdm_api::app_updates::run_engine(&state, t0 + Duration::hours(7))
        .await
        .unwrap();
    let (_, list) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    assert_eq!(row(&list)["waiting_policies"], json!([]), "{list}");
    let (s, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{early_id}/versions/1"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{pv}");
    assert_eq!(
        pv["policy"]["settings"][0]["type"], "desktop.store_app@1",
        "{pv}"
    );
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{hand_id}/versions/1"),
        None,
    )
    .await;
    let v = &pv["policy"]["settings"][0]["value"];
    assert_eq!(v["leave_manual_copies"], true, "{pv}");
    assert!(v.get("remove_user_copies").is_none(), "{pv}");
    let (_, links) = admin(&app, Method::GET, "/api/v1/installed-apps/links", None).await;
    assert_eq!(links[0]["newest_approved"], "1.3.0", "{links}");
    // Upgrade only where installed: added to a policy as desktop.app_upgrade@1, found on
    // devices by the installed name, with the newest approved package.
    let (s, pol) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Keep apps current"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{pol}");
    let pid = pol["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/add-to-policy"),
        Some(json!({"policy_id": pid, "mode": "upgrade"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        (v["version"].as_i64(), v["package_version"].as_str()),
        (Some(1), Some("1.3.0"))
    );
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/1"),
        None,
    )
    .await;
    let p: PolicyVersion = serde_json::from_value(pv["policy"].clone()).unwrap();
    let up = p
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.app_upgrade@1")
        .unwrap();
    assert_eq!(
        up.value["detect"]["display_names"],
        json!(["Test App"]),
        "{}",
        up.value
    );
    assert_eq!(up.value["version"], "1.3.0");
    assert_eq!(up.value["remove_user_copies"], true, "{}", up.value);
    assert!(up.value.get("leave_manual_copies").is_none());
    assert!(up.value.get("action").is_none());
    assert!(up.value["mdm"]["sha256"].is_string());
    // Twice is refused; another mode in another policy is fine.
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/add-to-policy"),
        Some(json!({"policy_id": pid, "mode": "install"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, pol2) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Store"})),
    )
    .await;
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/add-to-policy"),
        Some(json!({"policy_id": pol2["id"], "mode": "store"})),
    )
    .await;
    assert_eq!(
        (s, v["type"].as_str()),
        (StatusCode::CREATED, Some("desktop.store_app@1")),
        "{v}"
    );
    // The package's icon and summary are now the catalog app's (PLAN.md, details).
    let (_, src) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{sid}"),
        None,
    )
    .await;
    assert_eq!(src["source"]["description"], "A test app", "{src}");
    let app_id = src["source"]["app_id"].as_str().unwrap().to_string();
    // The catalog names the policies that use the app (docs/design/app-lifecycle-and-internal-
    // app-store.md, "Console flow"), and Add to policy works from the catalog app too.
    let names = |v: &Value| -> Vec<String> {
        let mut n: Vec<String> = v["policies"]
            .as_array()
            .unwrap_or_else(|| panic!("{v}"))
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_string())
            .collect();
        n.sort();
        n
    };
    let (s, a) = admin(&app, Method::GET, &format!("/api/v1/apps/{app_id}"), None).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(
        names(&a),
        ["By hand", "Early", "Keep apps current", "Store"]
    );
    assert_eq!(a["sources"][0]["id"], sid.as_str(), "{a}");
    let (_, list) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    let row = list
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == app_id.as_str())
        .unwrap()
        .clone();
    assert_eq!(
        names(&row),
        ["By hand", "Early", "Keep apps current", "Store"]
    );
    let (_, pol3) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Everyone"})),
    )
    .await;
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/apps/{app_id}/add-to-policy"),
        Some(json!({"policy_id": pol3["id"], "mode": "install"})),
    )
    .await;
    assert_eq!(
        (s, v["type"].as_str()),
        (StatusCode::CREATED, Some("desktop.applications@1")),
        "{v}"
    );
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/apps/{app_id}/add-to-policy"),
        Some(json!({"policy_id": pol3["id"], "mode": "install"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/apps/{}/add-to-policy", uuid::Uuid::now_v7()),
        Some(json!({"policy_id": pol3["id"]})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, a) = admin(&app, Method::GET, &format!("/api/v1/apps/{app_id}"), None).await;
    assert_eq!(
        names(&a),
        ["By hand", "Early", "Everyone", "Keep apps current", "Store"]
    );
    // Installed on every device, an app for everyone also replaces people's own copies (§70).
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!(
            "/api/v1/policies/{}/versions/1",
            pol3["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(
        pv["policy"]["settings"][0]["value"]["remove_user_copies"], true,
        "{pv}"
    );
    // Guest tools for virtual machines only (contract §49.4): MyDM knows the hypervisor from the
    // package, and refuses to guess for any other app.
    let package: String =
        sqlx::query_scalar("SELECT package_id FROM app_sources WHERE app_id = $1::uuid")
            .bind(&app_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let (_, vms) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Virtual machines"})),
    )
    .await;
    for (id, want) in [
        (package.as_str(), StatusCode::BAD_REQUEST),
        ("vmware-tools", StatusCode::CREATED),
        (package.as_str(), StatusCode::CONFLICT),
    ] {
        sqlx::query("UPDATE app_sources SET package_id = $1 WHERE app_id = $2::uuid")
            .bind(id)
            .bind(&app_id)
            .execute(&pool)
            .await
            .unwrap();
        let mode = if want == StatusCode::CONFLICT {
            "install"
        } else {
            "vm"
        };
        let (s, v) = admin(
            &app,
            Method::POST,
            &format!("/api/v1/apps/{app_id}/add-to-policy"),
            Some(json!({"policy_id": vms["id"], "mode": mode})),
        )
        .await;
        assert_eq!(s, want, "{v}");
        if want == StatusCode::CREATED {
            assert_eq!(v["type"], "windows.vm_guest_app@1", "{v}");
        }
    }
    let req = Request::builder()
        .uri(format!("/api/v1/apps/{app_id}/icon"))
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "image/png");
    assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        ICON
    );
    // An icon with an address of its own is fetched again after `app_icons.refresh_days` (30):
    // another picture replaces it, and one that can't be used doesn't.
    let icon_now = |answer: &[u8], days: i64| {
        *feed.icon.lock().unwrap() = answer.to_vec();
        let (pool, staging, url) = (&pool, &staging, format!("{}/pictures/icon", feed.base));
        let app = app_id.parse::<uuid::Uuid>().unwrap();
        async move {
            let now = t0 + Duration::hours(13);
            sqlx::query("UPDATE apps SET icon_url = $2, icon_checked_at = $3 WHERE id = $1")
                .bind(app)
                .bind(url)
                .bind(now - Duration::days(days))
                .execute(pool)
                .await
                .unwrap();
            sqlx::query("UPDATE app_sources SET last_poll_at = NULL")
                .execute(pool)
                .await
                .unwrap();
            staging.poll_due(now).await.unwrap();
            let (icon, checked): (String, DateTime<Utc>) =
                sqlx::query_as("SELECT icon_sha256, icon_checked_at FROM apps WHERE id = $1")
                    .bind(app)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            (icon, (now - checked).num_days())
        }
    };
    let sha = |b: &[u8]| hex::encode(sha2::Sha256::digest(b));
    let redrawn = b"\x89PNG\r\n\x1a\n redrawn";
    assert_eq!(icon_now(redrawn, 29).await, (sha(ICON), 29));
    assert_eq!(icon_now(redrawn, 31).await, (sha(redrawn), 0));
    // Tried again a day later.
    assert_eq!(icon_now(b"<html>", 31).await, (sha(redrawn), 29));
    let refreshed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'app.icon_refreshed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(refreshed, 1);
    sqlx::query("UPDATE app_sources SET last_poll_at = NULL")
        .execute(&pool)
        .await
        .unwrap();
    // An admin's own text stays once syncing is off.
    let (s, _) = admin(
        &app,
        Method::PATCH,
        &format!("/api/v1/app-updates/sources/{sid}"),
        Some(json!({"sync_details": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    sqlx::query("UPDATE apps SET description = 'Our build' WHERE id = $1")
        .bind(app_id.parse::<uuid::Uuid>().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    feed.add("1.4.0", t0 + Duration::hours(6));
    staging.poll_due(t0 + Duration::hours(14)).await.unwrap();
    let (_, src) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{sid}"),
        None,
    )
    .await;
    assert_eq!(
        (
            src["source"]["description"].as_str(),
            src["source"]["sync_details"].as_bool()
        ),
        (Some("Our build"), Some(false)),
        "{src}"
    );
    assert_eq!(links[0]["behind"], 3);
    assert_eq!(links[0]["tracked_name"], "Test App");

    // A second entry (e.g. the x86 build) links to the same tracked app; unlinking keeps it.
    let id = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO devices (id, tenant_id, platform, hostname) VALUES ($1, $2, 'windows', 'pc4')",
    )
    .bind(id)
    .bind(DEFAULT_TENANT_ID)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO device_apps (device_id, app_key, name, version, first_seen, last_seen) VALUES ($1, 'testapp-x86', 'Test App (x86)', '1.3.0', now(), now())").bind(id).execute(&pool).await.unwrap();
    let (s, v) = admin(&app, Method::POST, "/api/v1/installed-apps/links", Some(json!({"platform": "windows", "app_key": "testapp-x86", "feed_id": f["id"], "package_id": "TestApp"}))).await;
    assert_eq!(
        (s, v["tracked_now"].as_bool()),
        (StatusCode::CREATED, Some(false)),
        "{v}"
    );
    let (s, _) = admin(
        &app,
        Method::DELETE,
        "/api/v1/installed-apps/links?platform=windows&app_key=testapp-x86",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, links) = admin(&app, Method::GET, "/api/v1/installed-apps/links", None).await;
    assert_eq!(links.as_array().unwrap().len(), 1);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action IN ('installed_app.link', 'installed_app.unlink', 'feed_lookup.request')").fetch_one(&pool).await.unwrap();
    assert!(n >= 4);
    // Linux-only packages: Android apps can't be linked.
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/installed-apps/links",
        Some(json!({"platform": "android", "app_key": "com.x", "source_id": sid})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let _ = std::fs::remove_dir_all(content);
}

/// Bulk import of a pasted package list, and the blocklist that import, tracking and linking all
/// respect (PLAN.md, "Installed apps linked to feed packages").
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn bulk_import_and_blocklist(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let app = mdm_api::router(state);
    let feed = start_feed().await;
    feed.add("1.0.0", Utc::now() - Duration::days(30));
    let (_, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "lab", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)})),
    )
    .await;
    for (pattern, status) in [
        ("*.portable", StatusCode::CREATED),
        ("utorrent", StatusCode::CREATED),
        ("*", StatusCode::BAD_REQUEST),
        ("bad pattern", StatusCode::BAD_REQUEST),
    ] {
        let (s, v) = admin(
            &app,
            Method::POST,
            "/api/v1/app-updates/blocklist",
            Some(json!({"pattern": pattern, "reason": "not allowed here"})),
        )
        .await;
        assert_eq!(s, status, "{pattern}: {v}");
    }
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/blocklist",
        Some(json!({"pattern": "UTORRENT"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let text = "# our standard apps\ntestapp\n7zip.portable\nuTorrent\ntestapp   # again\n\nnotepadplusplus.install 8.7.1\nbad/id\n";
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources/import",
        Some(json!({"feed_id": f["id"], "text": text, "track": {"approval": "manual"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r: Vec<(String, String)> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["package_id"].as_str().unwrap().to_string(),
                x["result"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        r,
        [
            ("testapp", "added"),
            ("7zip.portable", "blocked"),
            ("uTorrent", "blocked"),
            ("testapp", "exists"),
            ("notepadplusplus.install", "added"),
            ("bad/id", "invalid")
        ]
        .map(|(a, b)| (a.to_string(), b.to_string()))
    );
    assert_eq!(v["added"], 2);
    assert_eq!(v["results"][1]["pattern"], "*.portable");

    // Tracking one by hand is refused too, and the console sees which search results are blocked.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(json!({"feed_id": f["id"], "package_id": "foo.portable"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(v.to_string().contains("blocklist"), "{v}");
    let (_, list) = admin(&app, Method::GET, "/api/v1/app-updates/blocklist", None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    // Blocking something already tracked says so; removing a block lets it through.
    let (_, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/blocklist",
        Some(json!({"pattern": "notepad*"})),
    )
    .await;
    assert_eq!(v["already_tracked"], json!(["notepadplusplus.install"]));
    let id = list[0]["id"].as_str().unwrap();
    let (s, _) = admin(
        &app,
        Method::DELETE,
        &format!("/api/v1/app-updates/blocklist/{id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(json!({"feed_id": f["id"], "package_id": "foo.portable"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    // Too many lines.
    let big: String = (0..201).map(|i| format!("pkg{i}\n")).collect();
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources/import",
        Some(json!({"feed_id": f["id"], "text": big})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// Pause, resume and roll back a rollout (owner, 30 Nov 2026): rolling back an approved version
/// moves every group on it to the previous approved one, rejects it and pauses.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn pause_and_roll_back_a_rollout(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let feed = start_feed().await;
    let t0 = Utc::now();
    feed.add("1.0.0", t0 - Duration::days(30));
    let (_, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "lab", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)})),
    )
    .await;
    let (_, src) = admin(&app, Method::POST, "/api/v1/app-updates/sources", Some(json!({"feed_id": f["id"], "package_id": "testapp", "approval": "automatic", "quarantine_days": 0, "min_watch_hours": 0}))).await;
    let sid = src["id"].as_str().unwrap().to_string();
    staging.poll_due(t0).await.unwrap();
    mdm_api::app_updates::run_engine(&state, t0).await.unwrap();
    let setting1 = version_status(&app, &sid, "1.0.0").await["setting"].clone();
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
    admin(&app, Method::POST, &format!("/api/v1/policies/{pid}/versions"), Some(json!({"settings": [{"type": "desktop.applications@1", "id": "testapp", "value": setting1}]}))).await;
    admin(
        &app,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
    )
    .await;

    // 1.1.0 is approved and rolled out.
    let t1 = t0 + Duration::hours(7);
    feed.add("1.1.0", t1 - Duration::hours(1));
    staging.poll_due(t1).await.unwrap();
    let e = mdm_api::app_updates::run_engine(&state, t1).await.unwrap();
    assert_eq!((e.approved, e.rolled_out), (1, 1), "{e:?}");
    assert_eq!(group_app(&app, &gid, &pid).await.1["version"], "1.1.0");

    // Pause: 1.2.0 waits (not approved, not rolled out) until resumed.
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/pause"),
        Some(json!({"reason": "helpdesk calls"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/pause"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let t2 = t1 + Duration::hours(7);
    feed.add("1.2.0", t2 - Duration::hours(1));
    staging.poll_due(t2).await.unwrap();
    // Paused: neither approved automatically nor rolled out.
    let e = mdm_api::app_updates::run_engine(&state, t2).await.unwrap();
    assert_eq!((e.approved, e.rolled_out), (0, 0), "{e:?}");
    assert_eq!(group_app(&app, &gid, &pid).await.1["version"], "1.1.0");
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/resume"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let e = mdm_api::app_updates::run_engine(&state, t2).await.unwrap();
    assert_eq!((e.approved, e.rolled_out), (1, 1), "{e:?}");
    assert_eq!(group_app(&app, &gid, &pid).await.1["version"], "1.2.0");

    // Roll 1.2.0 back: the group returns to 1.1.0, 1.2.0 is rejected, rollout pauses.
    let (s, r) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/versions/1.2.0/rollback"),
        Some(json!({"reason": "crashes on start"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(
        (
            r["to"].as_str(),
            r["moved"].as_array().unwrap().len(),
            r["paused"].as_bool()
        ),
        (Some("1.1.0"), 1, Some(true)),
        "{r}"
    );
    assert_eq!(group_app(&app, &gid, &pid).await.1["version"], "1.1.0");
    let v12 = version_status(&app, &sid, "1.2.0").await;
    assert_eq!(v12["status"], "rejected");
    assert!(v12["status_reason"]
        .as_str()
        .unwrap()
        .contains("crashes on start"));
    let (_, d) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{sid}"),
        None,
    )
    .await;
    assert!(
        d["source"]["halted_reason"]
            .as_str()
            .unwrap()
            .contains("rolled back"),
        "{}",
        d["source"]
    );
    // Resumed, the engine stays on 1.1.0 (1.2.0 is rejected) and never moves up to it again.
    admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/resume"),
        None,
    )
    .await;
    assert_eq!(
        mdm_api::app_updates::run_engine(&state, t2)
            .await
            .unwrap()
            .rolled_out,
        0
    );
    // Only approved versions roll back; nothing older than 1.0.0 leaves groups where they are.
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/versions/1.2.0/rollback"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action IN ('app_update.pause', 'app_update.resume', 'app_update.rollback')").fetch_one(&pool).await.unwrap();
    assert_eq!(n, 4);
    let _ = std::fs::remove_dir_all(content);
}

/// Update all and update selected: what is behind, and several apps moved at once with one new
/// policy version; pins and paused apps stay.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn update_all_and_selected_apps(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let feed = start_feed().await;
    let t0 = Utc::now() - Duration::days(2);
    feed.add("1.0.0", t0 - Duration::days(30));
    // The same package from two feeds: two tracked apps.
    let mut sids = vec![];
    for name in ["lab", "lab two"] {
        let (s, f) = admin(
            &app,
            Method::POST,
            "/api/v1/app-feeds",
            Some(
                json!({"name": name, "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)}),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{f}");
        let (_, src) = admin(&app, Method::POST, "/api/v1/app-updates/sources", Some(json!({"feed_id": f["id"], "package_id": "testapp", "name": name, "approval": "automatic", "quarantine_days": 0, "min_watch_hours": 0}))).await;
        sids.push(src["id"].as_str().expect("tracked").to_string());
    }
    staging.poll_due(t0).await.unwrap();
    mdm_api::app_updates::run_engine(&state, t0).await.unwrap();
    let mut settings = vec![];
    for (i, sid) in sids.iter().enumerate() {
        let v = version_status(&app, sid, "1.0.0").await["setting"].clone();
        settings
            .push(json!({"type": "desktop.applications@1", "id": format!("app{i}"), "value": v}));
    }
    let (_, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Apps"})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": settings})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut gids = vec![];
    for name in ["Office", "Pilot"] {
        let (_, g) = admin(
            &app,
            Method::POST,
            "/api/v1/device-groups",
            Some(json!({"name": name})),
        )
        .await;
        let gid = g["id"].as_str().unwrap().to_string();
        admin(
            &app,
            Method::PUT,
            &format!("/api/v1/device-groups/{gid}/policies"),
            Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
        )
        .await;
        for sid in &sids {
            let (s, v) = admin(
                &app,
                Method::PUT,
                &format!("/api/v1/app-updates/sources/{sid}/rules/{gid}"),
                Some(json!({"rollout": "manual"})),
            )
            .await;
            assert!(s.is_success(), "{v}");
        }
        gids.push(gid);
    }
    let outdated = || async {
        let (s, v) = admin(&app, Method::GET, "/api/v1/app-updates/outdated", None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["items"].as_array().unwrap().clone()
    };
    let update = |body: Value| {
        let app = app.clone();
        async move { admin(&app, Method::POST, "/api/v1/app-updates/update", Some(body)).await }
    };
    assert!(outdated().await.is_empty(), "nothing is behind yet");

    // 1.1.0 is approved; the groups roll out by hand, so both apps are behind in both groups.
    let t1 = t0 + Duration::hours(7);
    feed.add("1.1.0", t1 - Duration::hours(1));
    staging.poll_due(t1).await.unwrap();
    let e = mdm_api::app_updates::run_engine(&state, t1).await.unwrap();
    assert_eq!((e.approved, e.rolled_out), (2, 0), "{e:?}");
    let rows = outdated().await;
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert!(rows.iter().all(|r| r["current_version"] == "1.0.0"
        && r["newest_version"] == "1.1.0"
        && r["rollout"] == "manual"
        && r.get("held").is_none()));

    // One of them, in one group.
    let (s, r) =
        update(json!({"items": [{"source_id": sids[0], "group_id": gids[1], "version": "1.1.0"}]}))
            .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["moved"].as_array().unwrap().len(), 1, "{r}");
    assert_eq!(outdated().await.len(), 3);
    // Not to a version nobody saw.
    let (_, r) =
        update(json!({"items": [{"source_id": sids[1], "group_id": gids[1], "version": "1.0.9"}]}))
            .await;
    assert_eq!(
        (
            r["moved"].as_array().unwrap().len(),
            r["skipped"][0]["reason"].as_str()
        ),
        (0, Some("changed")),
        "{r}"
    );

    // All in Office: both apps in one new policy version.
    let (s, r) = update(json!({"all": true, "group_ids": [gids[0]]})).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let moved = r["moved"].as_array().unwrap();
    assert_eq!(moved.len(), 2, "{r}");
    assert_eq!(
        moved[0]["policy_version"], moved[1]["policy_version"],
        "{r}"
    );
    let left = outdated().await;
    assert_eq!(
        (left.len(), left[0]["group_id"].as_str()),
        (1, Some(gids[1].as_str())),
        "{left:?}"
    );

    // Pinned: listed with the reason, and neither way moves it.
    let (s, _) = admin(
        &app,
        Method::PUT,
        &format!("/api/v1/app-updates/sources/{}/rules/{}", sids[1], gids[1]),
        Some(json!({"rollout": "manual", "pinned_version": "1.0.0"})),
    )
    .await;
    assert!(s.is_success());
    assert_eq!(outdated().await[0]["held"], "pinned");
    for body in [
        json!({"all": true}),
        json!({"items": [{"source_id": sids[1], "group_id": gids[1]}]}),
    ] {
        let (_, r) = update(body).await;
        assert_eq!(
            (
                r["moved"].as_array().unwrap().len(),
                r["skipped"][0]["reason"].as_str()
            ),
            (0, Some("pinned")),
            "{r}"
        );
    }
    for bad in [
        json!({}),
        json!({"all": true, "items": [{"source_id": sids[0], "group_id": gids[0]}]}),
    ] {
        assert_eq!(update(bad).await.0, StatusCode::BAD_REQUEST);
    }
    // Every move is in the audit log, like a rollout of one app.
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'app_update.rollout'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 3);
    let _ = std::fs::remove_dir_all(content);
}

/// Untracking (docs/design/app-lifecycle-and-internal-app-store.md, "Untracking"): versions stop,
/// the policy keeps what it holds, and tracking again brings the same app back with its history.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn untrack_and_track_again(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let feed = start_feed().await;
    let t0 = Utc::now();
    feed.add("1.0.0", t0 - Duration::days(30));
    let (_, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "lab", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)})),
    )
    .await;
    let track = json!({"feed_id": f["id"], "package_id": "testapp", "approval": "automatic", "quarantine_days": 0, "min_watch_hours": 0});
    let sources = "/api/v1/app-updates/sources";
    let (_, src) = admin(&app, Method::POST, sources, Some(track.clone())).await;
    let sid = src["id"].as_str().unwrap().to_string();
    let app_id = src["app_id"].as_str().unwrap().to_string();
    staging.poll_due(t0).await.unwrap();
    mdm_api::app_updates::run_engine(&state, t0).await.unwrap();
    let setting = version_status(&app, &sid, "1.0.0").await["setting"].clone();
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
    admin(&app, Method::POST, &format!("/api/v1/policies/{pid}/versions"), Some(json!({"settings": [{"type": "desktop.applications@1", "id": "testapp", "value": setting}]}))).await;
    admin(
        &app,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
    )
    .await;

    // Untrack: the answer names the policy that still has the app; a second time there is nothing.
    let one = format!("{sources}/{sid}");
    let (s, v) = admin(&app, Method::DELETE, &one, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["policies"][0]["name"], "Apps", "{v}");
    let (s, _) = admin(&app, Method::DELETE, &one, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, l) = admin(&app, Method::GET, sources, None).await;
    assert_eq!(l.as_array().unwrap().len(), 0, "{l}");
    // The catalog still shows it, because a policy uses it.
    let (_, l) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    assert!(l[0]["untracked_at"].is_string(), "{l}");

    // The nightly cleanup keeps the version the policy installs.
    mdm_api::cleanup::run(&state, "system", t0 + Duration::hours(1))
        .await
        .unwrap();
    let kept: String = sqlx::query_scalar("SELECT status FROM app_upstream_versions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(kept, "approved");

    // A new release is neither fetched nor rolled out; the group keeps 1.0.0.
    let t1 = t0 + Duration::hours(7);
    feed.add("1.1.0", t1 - Duration::hours(1));
    staging.poll_due(t1).await.unwrap();
    let e = mdm_api::app_updates::run_engine(&state, t1).await.unwrap();
    assert_eq!((e.approved, e.rolled_out), (0, 0), "{e:?}");
    assert_eq!(group_app(&app, &gid, &pid).await.1["version"], "1.0.0");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM app_upstream_versions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1);

    // Tracked again: the same app and source, and the newest version goes out.
    let (s, again) = admin(&app, Method::POST, sources, Some(track)).await;
    assert!(s.is_success(), "{again}");
    assert_eq!(
        (again["id"].as_str(), again["app_id"].as_str()),
        (Some(sid.as_str()), Some(app_id.as_str()))
    );
    let t2 = t1 + Duration::hours(7);
    staging.poll_due(t2).await.unwrap();
    mdm_api::app_updates::run_engine(&state, t2).await.unwrap();
    assert_eq!(group_app(&app, &gid, &pid).await.1["version"], "1.1.0");
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'app_source.untrack'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 1);
    let _ = std::fs::remove_dir_all(content);
}

/// One app, several platforms (docs/design/app-lifecycle-and-internal-app-store.md): matches in
/// the other feeds' lists, grouping by itself, and an admin's own choice.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn same_app_on_several_platforms(pool: PgPool) {
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let app = mdm_api::router(state);
    let mut feeds = vec![];
    for (name, kind, url) in [
        (
            "winget",
            "winget_github",
            "https://github.com/microsoft/winget-pkgs",
        ),
        (
            "Chocolatey",
            "nuget_v2",
            "https://community.chocolatey.org/api/v2/",
        ),
    ] {
        let (s, f) = admin(
            &app,
            Method::POST,
            "/api/v1/app-feeds",
            Some(json!({"name": name, "kind": kind, "url": url})),
        )
        .await;
        assert!(s.is_success(), "{f}");
        feeds.push(f["id"].as_str().unwrap().to_string());
    }
    for (feed, id, name) in [
        (&feeds[0], "Mozilla.Firefox", "Mozilla Firefox"),
        (&feeds[1], "firefox", "Mozilla Firefox"),
        (&feeds[1], "htop", "htop"),
    ] {
        sqlx::query("INSERT INTO feed_packages (tenant_id, feed_id, package_id, name, version) VALUES ($1, $2::uuid, $3, $4, '1.0')")
            .bind(DEFAULT_TENANT_ID)
            .bind(feed)
            .bind(id)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
    }
    let (s, m) = admin(
        &app,
        Method::GET,
        &format!(
            "/api/v1/app-updates/matches?feed_id={}&package_id=Mozilla.Firefox",
            feeds[0]
        ),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{m}");
    let got: Vec<_> = m["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["package_id"].as_str().unwrap(),
                p["match"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [("Mozilla.Firefox", "asked"), ("firefox", "known")],
        "{m}"
    );

    let mut ids = vec![];
    for (feed, id) in [(&feeds[0], "Mozilla.Firefox"), (&feeds[1], "firefox")] {
        let (s, v) = admin(
            &app,
            Method::POST,
            "/api/v1/app-updates/sources",
            Some(json!({"feed_id": feed, "package_id": id})),
        )
        .await;
        assert!(s.is_success(), "{v}");
        ids.push(v["app_id"].as_str().unwrap().to_string());
    }
    let keys = || async {
        let (_, l) = admin(&app, Method::GET, "/api/v1/apps", None).await;
        ids.iter()
            .map(|id| {
                let a = l.as_array().unwrap().iter().find(|a| a["id"] == **id);
                a.unwrap()["family"]["key"].as_str().unwrap().to_string()
            })
            .collect::<Vec<_>>()
    };
    let k = keys().await;
    assert_eq!(k[0], k[1]);
    let family = format!("/api/v1/apps/{}/family", ids[1]);
    for (body, same) in [
        (json!({"separate": true}), false),
        (json!({"with_app": ids[0]}), true),
        (json!({"separate": true}), false),
        (json!({}), true),
    ] {
        let (s, v) = admin(&app, Method::PUT, &family, Some(body.clone())).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let k = keys().await;
        assert_eq!(k[0] == k[1], same, "{body}");
    }
}

/// The order of feeds: winget goes first until an admin says otherwise, and the order reaches the
/// feeds list and the matches the Track app dialog chooses from.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_order_of_feeds(pool: PgPool) {
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let app = mdm_api::router(state);
    let mut feeds = vec![];
    for (name, kind, url, id) in [
        (
            "Company",
            "nuget_v3",
            "https://nuget.example/v3/index.json",
            "firefox",
        ),
        (
            "Chocolatey",
            "nuget_v2",
            "https://community.chocolatey.org/api/v2/",
            "firefox",
        ),
        (
            "winget",
            "winget_github",
            "https://github.com/microsoft/winget-pkgs",
            "Mozilla.Firefox",
        ),
        (
            "F-Droid",
            "fdroid",
            "https://f-droid.org/repo",
            "org.mozilla.fennec_fdroid",
        ),
    ] {
        let options = if kind == "fdroid" {
            json!({"fingerprint": "43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab"})
        } else {
            json!({})
        };
        let (s, f) = admin(
            &app,
            Method::POST,
            "/api/v1/app-feeds",
            Some(json!({"name": name, "kind": kind, "url": url, "options": options})),
        )
        .await;
        assert!(s.is_success(), "{f}");
        let feed = f["id"].as_str().unwrap().to_string();
        sqlx::query("INSERT INTO feed_packages (tenant_id, feed_id, package_id, name, version, publisher) VALUES ($1, $2::uuid, $3, 'Mozilla Firefox', '1.0', 'Mozilla')")
            .bind(DEFAULT_TENANT_ID)
            .bind(&feed)
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        feeds.push(feed);
    }
    let windows = || async {
        let (_, l) = admin(&app, Method::GET, "/api/v1/app-feeds", None).await;
        let mut l: Vec<(u64, String)> = l
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["platform"] == "windows")
            .map(|f| {
                (
                    f["order"].as_u64().unwrap(),
                    f["name"].as_str().unwrap().into(),
                )
            })
            .collect();
        l.sort();
        l.into_iter().map(|(_, n)| n).collect::<Vec<_>>()
    };
    // The other Windows feeds with the app, asked from the Android one.
    let matches = || async {
        let uri = format!(
            "/api/v1/app-updates/matches?feed_id={}&package_id=org.mozilla.fennec_fdroid",
            feeds[3]
        );
        let (s, m) = admin(&app, Method::GET, &uri, None).await;
        assert_eq!(s, StatusCode::OK, "{m}");
        let l = m["packages"].as_array().unwrap().clone();
        l.into_iter()
            .filter(|p| p["platform"] == "windows")
            .map(|p| p["feed_name"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    let put = |body: Value| {
        let app = app.clone();
        async move { admin(&app, Method::PUT, "/api/v1/app-feeds/order", Some(body)).await }
    };
    assert_eq!(windows().await, ["winget", "Chocolatey", "Company"]);
    assert_eq!(matches().await, ["winget", "Chocolatey", "Company"]);

    let (s, v) = put(json!({"platform": "windows", "feeds": [feeds[0], feeds[2]]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["feeds"][2]["name"], "Chocolatey", "{v}");
    assert_eq!(windows().await, ["Company", "winget", "Chocolatey"]);
    assert_eq!(matches().await, ["Company", "winget", "Chocolatey"]);

    // Another platform's feed, a feed twice, and a platform without an order change nothing.
    for body in [
        json!({"platform": "windows", "feeds": [feeds[3]]}),
        json!({"platform": "windows", "feeds": [feeds[1], feeds[1]]}),
        json!({"platform": "linux", "feeds": []}),
    ] {
        let (s, v) = put(body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    assert_eq!(windows().await, ["Company", "winget", "Chocolatey"]);

    let (s, v) = put(json!({"platform": "windows", "feeds": []})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(windows().await, ["winget", "Chocolatey", "Company"]);
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'app_feed.order'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audited, 2);
}

/// Like WordCraft (owner, 24 Dec 2026), for an app MyDM doesn't know: winget and Chocolatey name different makers. It is never joined
/// silently, but offered as probably the same app, and one confirmation groups it.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_app_whose_feeds_name_different_makers(pool: PgPool) {
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let app = mdm_api::router(state);
    let mut feeds = vec![];
    for (name, kind, url) in [
        (
            "winget",
            "winget_github",
            "https://github.com/microsoft/winget-pkgs",
        ),
        (
            "Chocolatey",
            "nuget_v2",
            "https://community.chocolatey.org/api/v2/",
        ),
    ] {
        let (s, f) = admin(
            &app,
            Method::POST,
            "/api/v1/app-feeds",
            Some(json!({"name": name, "kind": kind, "url": url})),
        )
        .await;
        assert!(s.is_success(), "{f}");
        feeds.push(f["id"].as_str().unwrap().to_string());
    }
    let packages = [
        (&feeds[0], "Paperworks.Inkloom", "Paperworks"),
        (&feeds[1], "inkloom", "storytold"),
    ];
    let mut ids = vec![];
    for (feed, id, publisher) in packages {
        sqlx::query(
            "INSERT INTO feed_packages (tenant_id, feed_id, package_id, name, version, publisher)
             VALUES ($1, $2::uuid, $3, 'Inkloom', '0.21.0', $4)",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(feed)
        .bind(id)
        .bind(publisher)
        .execute(&pool)
        .await
        .unwrap();
        let (s, v) = admin(
            &app,
            Method::POST,
            "/api/v1/app-updates/sources",
            Some(json!({"feed_id": feed, "package_id": id})),
        )
        .await;
        assert!(s.is_success(), "{v}");
        ids.push(v["app_id"].as_str().unwrap().to_string());
    }
    let mut conn = pool.acquire().await.unwrap();
    use mdm_db::feed_packages::{replace_ids, IdKind};
    replace_ids(
        &mut conn,
        DEFAULT_TENANT_ID,
        feeds[0].parse().unwrap(),
        &[
            (
                "Paperworks.Inkloom",
                IdKind::Product,
                "{cec6de46-720e-4bdf-88eb-531bc85b5279}",
            ),
            ("Paperworks.Inkloom", IdKind::Maker, "learningmachines"),
        ],
    )
    .await
    .unwrap();
    drop(conn);

    let (s, m) = admin(
        &app,
        Method::GET,
        &format!(
            "/api/v1/app-updates/matches?feed_id={}&package_id=inkloom",
            feeds[1]
        ),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["packages"][1]["package_id"], "Paperworks.Inkloom", "{m}");
    assert_eq!(m["packages"][1]["match"], "likely", "{m}");

    let families = || async {
        let (_, l) = admin(&app, Method::GET, "/api/v1/apps", None).await;
        ids.iter()
            .map(|id| {
                let a = l.as_array().unwrap().iter().find(|a| a["id"] == **id);
                a.unwrap()["family"].clone()
            })
            .collect::<Vec<_>>()
    };
    let f = families().await;
    assert_ne!(f[0]["key"], f[1]["key"]);
    assert_eq!(f[1]["similar"][0]["app_id"], ids[0].as_str(), "{f:?}");
    assert_eq!(f[1]["similar"][0]["likely"], true, "{f:?}");
    let family = format!("/api/v1/apps/{}/family", ids[1]);
    let (s, v) = admin(
        &app,
        Method::PUT,
        &family,
        Some(json!({"with_app": ids[0]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let f = families().await;
    assert_eq!(f[0]["key"], f[1]["key"]);
    assert!(f[0]["similar"].is_null() && f[1]["similar"].is_null());
}

/// The package lists leave a portable version out when the app surely has an installer version, and
/// say how many they left out; a tracked one, one asked for by name and an app that only comes as
/// portable stay in sight.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn portable_versions_give_way_to_installers(pool: PgPool) {
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]);
    let app = mdm_api::router(state);
    let mut feeds = vec![];
    for (name, kind, url) in [
        (
            "Chocolatey",
            "nuget_v2",
            "https://community.chocolatey.org/api/v2/",
        ),
        (
            "winget",
            "winget_github",
            "https://github.com/microsoft/winget-pkgs",
        ),
    ] {
        let (s, f) = admin(
            &app,
            Method::POST,
            "/api/v1/app-feeds",
            Some(json!({"name": name, "kind": kind, "url": url})),
        )
        .await;
        assert!(s.is_success(), "{f}");
        feeds.push(f["id"].as_str().unwrap().to_string());
    }
    for (feed, id, name) in [
        (0, "inkpad", "Inkpad"),
        (0, "inkpad.install", "Inkpad (Install)"),
        (0, "inkpad.portable", "Inkpad (Portable)"),
        (0, "solotool.portable", "Solotool (Portable)"),
        (1, "Contoso.Sketch", "Sketch"),
        (1, "Contoso.Sketch.Portable", "Sketch Portable"),
    ] {
        sqlx::query(
            "INSERT INTO feed_packages (tenant_id, feed_id, package_id, name, version, publisher)
             VALUES ($1, $2::uuid, $3, $4, '1.0.0', 'Contoso')",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(&feeds[feed])
        .bind(id)
        .bind(name)
        .execute(&pool)
        .await
        .unwrap();
    }
    use mdm_db::feed_packages::{replace_ids, IdKind};
    replace_ids(
        &mut pool.acquire().await.unwrap(),
        DEFAULT_TENANT_ID,
        feeds[1].parse().unwrap(),
        &[(
            "Contoso.Sketch",
            IdKind::Product,
            "{cec6de46-720e-4bdf-88eb-531bc85b5279}",
        )],
    )
    .await
    .unwrap();
    let read = |uri: String| {
        let app = app.clone();
        async move {
            let (s, v) = admin(&app, Method::GET, &format!("/api/v1{uri}"), None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            v
        }
    };
    let ids = |v: &Value| -> Vec<String> {
        let mut l: Vec<String> = v["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["id"].as_str().unwrap().to_string())
            .collect();
        l.sort();
        l
    };
    let of = |v: &Value, id: &str| -> Value {
        let l = v["packages"].as_array().unwrap();
        l.iter()
            .find(|p| p["id"] == id)
            .cloned()
            .unwrap_or_default()
    };

    // As before unless asked; every portable version is marked, with the installer version it has.
    let all = read("/feed-packages".into()).await;
    assert_eq!(
        (&all["total"], &all["hidden_portable"]),
        (&json!(6), &json!(0)),
        "{all}"
    );
    let p = of(&all, "inkpad.portable");
    assert_eq!(p["portable"], true, "{p}");
    assert_eq!(p["installer"]["package_id"], "inkpad.install", "{p}");
    assert_eq!(p["installer"]["feed_name"], "Chocolatey", "{p}");
    let p = of(&all, "solotool.portable");
    assert_eq!(p["portable"], true, "{p}");
    assert!(p["installer"].is_null(), "{p}");
    assert_eq!(of(&all, "inkpad.install")["portable"], false);

    // Left out: from all feeds, from one, from a search and from the pages.
    let v = read("/feed-packages?hide_portable=true".into()).await;
    assert_eq!(
        (&v["total"], &v["hidden_portable"]),
        (&json!(4), &json!(2)),
        "{v}"
    );
    let shown = [
        "Contoso.Sketch",
        "inkpad",
        "inkpad.install",
        "solotool.portable",
    ];
    assert_eq!(ids(&v), shown);
    let mut paged = vec![];
    for skip in [0, 2] {
        let v = read(format!(
            "/feed-packages?hide_portable=true&limit=2&skip={skip}"
        ))
        .await;
        assert_eq!(v["total"], 4, "{v}");
        paged.extend(ids(&v));
    }
    paged.sort();
    assert_eq!(paged, shown);
    let v = read(format!(
        "/app-feeds/{}/packages?hide_portable=true",
        feeds[1]
    ))
    .await;
    assert_eq!(ids(&v), ["Contoso.Sketch"]);
    assert_eq!(v["hidden_portable"], 1, "{v}");
    let v = read("/feed-packages?hide_portable=true&q=inkpad".into()).await;
    assert_eq!(ids(&v), ["inkpad", "inkpad.install"]);
    assert_eq!(v["hidden_portable"], 1, "{v}");
    // A search that finds none of them says so too.
    let v = read("/feed-packages?hide_portable=true&q=solotool".into()).await;
    assert_eq!(v["hidden_portable"], 0, "{v}");

    // By its own name it is found.
    let v = read("/feed-packages?hide_portable=true&q=inkpad.portable".into()).await;
    assert!(ids(&v).contains(&"inkpad.portable".to_string()), "{v}");

    // The suggestions follow the same rule.
    for (q, want) in [("inkpad", false), ("inkpad.portable", true)] {
        let v = read(format!("/app-updates/suggest?hide_portable=true&q={q}")).await;
        let found = v
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["package_id"] == "inkpad.portable");
        assert_eq!(found.is_some(), want, "{v}");
        assert!(found.is_none_or(|s| s["portable"] == true), "{v}");
    }

    // A blocked installer is no reason to hide the portable version.
    let (s, b) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/blocklist",
        Some(json!({"pattern": "Contoso.Sketch"})),
    )
    .await;
    assert!(s.is_success(), "{b}");
    let v = read("/feed-packages?hide_portable=true".into()).await;
    assert_eq!(v["hidden_portable"], 1, "{v}");

    // Tracked: in sight, whatever else there is.
    let (s, t) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(json!({"feed_id": feeds[0], "package_id": "inkpad.portable"})),
    )
    .await;
    assert!(s.is_success(), "{t}");
    let v = read("/feed-packages?hide_portable=true".into()).await;
    assert_eq!(v["hidden_portable"], 0, "{v}");
    let p = of(&v, "inkpad.portable");
    assert!(p["tracked"].is_string() && p["installer"].is_null(), "{p}");
}

/// An app tracked while its winget package was portable stays portable when a version brings an
/// installer too, until an admin chooses the installer.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_tracked_portable_app_is_not_switched_to_an_installer(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state);
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let feed = start_feed().await;
    let portable = json!({"Architecture": "x64", "InstallerType": "zip",
        "NestedInstallerType": "portable",
        "NestedInstallerFiles": [{"RelativeFilePath": "tool-1.0\\bin\\tool.exe"}],
        "InstallerUrl": format!("{}/files/tool/tool.zip", feed.base),
        "InstallerSha256": hex::encode(sha2::Sha256::digest(tool_zip("tool")))});
    let setup = json!({"Architecture": "x64", "InstallerType": "inno", "Scope": "machine",
        "InstallerUrl": format!("{}/files/app-setup.exe", feed.base),
        "InstallerSha256": hex::encode(sha2::Sha256::digest(INSTALLER))});
    let version = |v: &str, installers: Value| {
        json!({"PackageVersion": v, "Installers": installers,
               "DefaultLocale": {"PackageName": "Tool", "Publisher": "Contoso"}})
    };
    feed.winget
        .lock()
        .unwrap()
        .push(version("1.0.0", json!([portable])));
    let (s, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "winget", "kind": "winget_rest", "url": format!("{}/winget/", feed.base)})),
    )
    .await;
    assert!(s.is_success(), "{f}");
    let (s, src) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(json!({"feed_id": f["id"], "package_id": "Contoso.Tool"})),
    )
    .await;
    assert!(s.is_success(), "{src}");
    let sid = src["id"].as_str().unwrap().to_string();
    let uri = format!("/api/v1/app-updates/sources/{sid}");
    let source = || async { admin(&app, Method::GET, &uri, None).await.1["source"].clone() };
    let t0 = Utc::now();
    staging.poll_due(t0).await.unwrap();
    let v = version_status(&app, &sid, "1.0.0").await;
    assert_eq!(v["setting"]["kind"], "zip", "{v}");
    let s = source().await;
    assert_eq!(s["portable"], true, "{s}");
    assert!(s["prefs"]["installer"].is_null(), "{s}");

    // The next version has both: the zip again, and the choice is on record.
    feed.winget
        .lock()
        .unwrap()
        .push(version("1.1.0", json!([setup, portable])));
    staging.poll_due(t0 + Duration::days(1)).await.unwrap();
    let v = version_status(&app, &sid, "1.1.0").await;
    assert_eq!(v["setting"]["kind"], "zip", "{v}");
    let s = source().await;
    assert_eq!(s["prefs"]["installer"], "portable", "{s}");
    let kept: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'app_source.kept_portable'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kept, 1);

    // The admin's choice switches it.
    let (s, v) = admin(
        &app,
        Method::PATCH,
        &uri,
        Some(json!({"prefs": {"installer": "msi"}})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    staging.poll_due(t0 + Duration::days(2)).await.unwrap();
    let v = version_status(&app, &sid, "1.1.0").await;
    assert_eq!(v["resolved"]["installer"]["installer_type"], "inno", "{v}");
    assert!(v["setting"]["kind"].is_null(), "{v}");
    let _ = std::fs::remove_dir_all(&content);
}

/// Quarantine is per version (PLAN.md, "Upstream updates: quarantine, then automatic or manual
/// approval"): when an app keeps releasing, each version keeps the dates staging first saw it
/// with, waits out its own quarantine, and a newer release neither restarts an older version's
/// quarantine nor skips it; older approved versions stay approved.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn each_version_keeps_its_own_quarantine(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let feed = start_feed().await;
    let (s, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "lab", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{f}");
    let (s, src) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(
            json!({"feed_id": f["id"], "package_id": "testapp", "approval": "automatic",
                    "quarantine_days": 7, "min_watch_hours": 24}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{src}");
    let sid = src["id"].as_str().unwrap().to_string();
    let first_seen = |v: &'static str| {
        let pool = pool.clone();
        let sid = sid.clone();
        async move {
            sqlx::query_scalar::<_, DateTime<Utc>>(
                "SELECT first_seen_at FROM app_upstream_versions WHERE source_id = $1::uuid AND version = $2",
            )
            .bind(sid)
            .bind(v)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let status = |v: &'static str| {
        let app = app.clone();
        let sid = sid.clone();
        async move {
            version_status(&app, &sid, v).await["status"]
                .as_str()
                .unwrap_or("")
                .to_string()
        }
    };

    // Releases on day 0, 3 and 6; staging sees each the day it comes out.
    let t0 = Utc::now() - Duration::days(30);
    feed.add("1.0.0", t0);
    staging.poll_due(t0).await.unwrap();
    let seen10 = first_seen("1.0.0").await;
    feed.add("1.1.0", t0 + Duration::days(3));
    staging.poll_due(t0 + Duration::days(3)).await.unwrap();
    let seen11 = first_seen("1.1.0").await;
    feed.add("1.2.0", t0 + Duration::days(6));
    staging.poll_due(t0 + Duration::days(6)).await.unwrap();
    // Seeing the older versions again doesn't move their dates.
    staging.poll_due(t0 + Duration::days(8)).await.unwrap();
    assert_eq!(first_seen("1.0.0").await, seen10);
    assert_eq!(first_seen("1.1.0").await, seen11);
    assert!(seen11 > seen10);

    // Day 7: only 1.0.0 has served its quarantine; the newer releases didn't restart it.
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(7) + Duration::hours(1))
        .await
        .unwrap();
    assert_eq!(status("1.0.0").await, "approved");
    assert_eq!(status("1.1.0").await, "quarantined");
    assert_eq!(status("1.2.0").await, "quarantined");
    // Day 10: 1.1.0 on its own date (3 + 7); 1.0.0 stays approved; 1.2.0 still waits.
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(10) + Duration::hours(1))
        .await
        .unwrap();
    assert_eq!(status("1.0.0").await, "approved");
    assert_eq!(status("1.1.0").await, "approved");
    assert_eq!(status("1.2.0").await, "quarantined");
    // Day 13: 1.2.0 (6 + 7).
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(13) + Duration::hours(1))
        .await
        .unwrap();
    assert_eq!(status("1.2.0").await, "approved");
    let _ = std::fs::remove_dir_all(&content);
}

/// Apps without an installer (contract §64): a zip becomes `windows.archive_app@1`, a new command
/// waits for a person, an installer never takes a zip's place, and a version an older staging
/// left in review is read once more without being approved.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn zip_packages_become_archive_apps(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let feed = start_feed().await;
    let (_, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "lab", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)})),
    )
    .await;
    let (_, src) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(
            json!({"feed_id": f["id"], "package_id": "testapp", "approval": "automatic",
                    "quarantine_days": 1, "min_watch_hours": 1}),
        ),
    )
    .await;
    let sid = src["id"].as_str().unwrap().to_string();
    let t0 = Utc::now();
    feed.add("1.0.0", t0);
    feed.set_script("1.0.0", &zip_script(&feed.base, "tool"));
    staging.poll_due(t0).await.unwrap();
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(2))
        .await
        .unwrap();
    let v = version_status(&app, &sid, "1.0.0").await;
    assert_eq!(v["status"], "approved", "{v}");
    let value = v["setting"].clone();
    assert_eq!(value["kind"], "zip", "{v}");
    // Only the one folder around everything goes.
    assert_eq!(value["root"], "tool-1.0", "{v}");
    assert_eq!(value["folder"], "testapp", "{v}");
    assert_eq!(
        value["commands"],
        json!([{"path": "bin/tool.exe", "name": "tool"}]),
        "{v}"
    );

    // Into a policy: to install only, as its own setting type, for Windows.
    let (_, pol) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Tools"})),
    )
    .await;
    let pid = pol["id"].as_str().unwrap().to_string();
    let add = format!("/api/v1/app-updates/sources/{sid}/add-to-policy");
    let (s, v) = admin(
        &app,
        Method::POST,
        &add,
        Some(json!({"policy_id": pid, "mode": "store"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = admin(
        &app,
        Method::POST,
        &add,
        Some(json!({"policy_id": pid, "mode": "install"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let setting = |n: i64| {
        let (app, pid) = (app.clone(), pid.clone());
        async move {
            let (_, pv) = admin(
                &app,
                Method::GET,
                &format!("/api/v1/policies/{pid}/versions/{n}"),
                None,
            )
            .await;
            pv["policy"]["settings"][0].clone()
        }
    };
    let held = setting(1).await;
    assert_eq!(held["type"], "windows.archive_app@1", "{held}");
    assert_eq!(held["platforms"], json!(["windows"]), "{held}");

    // The server checks a value against the stored file and the other apps of the policy.
    let publish = |settings: Value| {
        let (app, pid) = (app.clone(), pid.clone());
        async move {
            admin(
                &app,
                Method::POST,
                &format!("/api/v1/policies/{pid}/versions"),
                Some(json!({"settings": settings})),
            )
            .await
        }
    };
    let mut wrong = held.clone();
    wrong["value"]["commands"][0]["path"] = json!("gone.exe");
    let (s, v) = publish(json!([wrong])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("gone.exe"), "{v}");
    let mut second = held.clone();
    second["id"] = json!("second");
    second["value"]["folder"] = json!("second");
    second["value"]["name"] = json!("Second");
    let (s, v) = publish(json!([held, second])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("command tool"), "{v}");

    let (_, g) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Office"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &app,
        Method::PUT,
        &format!("/api/v1/device-groups/{gid}/policies"),
        Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let assigned = || {
        let (app, gid) = (app.clone(), gid.clone());
        async move {
            let (_, v) = admin(
                &app,
                Method::GET,
                &format!("/api/v1/device-groups/{gid}/policies"),
                None,
            )
            .await;
            v["assignments"][0]["version"].as_i64().unwrap()
        }
    };

    // Another command: a person looks at it first, then the group moves and keeps its folder.
    feed.add("1.1.0", t0 + Duration::days(3));
    feed.set_script("1.1.0", &zip_script(&feed.base, "tool+more"));
    staging.poll_due(t0 + Duration::days(3)).await.unwrap();
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(5))
        .await
        .unwrap();
    let v = version_status(&app, &sid, "1.1.0").await;
    assert_eq!(v["status"], "needs_review", "{v}");
    assert!(v["review"].to_string().contains("more"), "{v}");
    assert_eq!(assigned().await, 1);
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/versions/1.1.0/approve"),
        Some(json!({"reason": "looked at"})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(5))
        .await
        .unwrap();
    let n = assigned().await;
    let now = setting(n).await;
    assert_eq!(now["value"]["version"], "1.1.0", "{now}");
    assert_eq!(now["value"]["folder"], "testapp", "{now}");
    assert_eq!(
        now["value"]["commands"].as_array().unwrap().len(),
        2,
        "{now}"
    );

    // The next version is an installer: the group stays.
    feed.add("2.0.0", t0 + Duration::days(6));
    staging.poll_due(t0 + Duration::days(6)).await.unwrap();
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/versions/2.0.0/approve"),
        Some(json!({"reason": "looked at"})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(8))
        .await
        .unwrap();
    assert_eq!(assigned().await, n);

    // As an older staging left it: in review, without a value. Read once more, still not approved.
    feed.add("2.1.0", t0 + Duration::days(9));
    feed.set_script("2.1.0", &zip_script(&feed.base, "tool"));
    staging.poll_due(t0 + Duration::days(9)).await.unwrap();
    sqlx::query(
        "UPDATE app_upstream_versions SET status = 'needs_review', setting = NULL,
            resolved = resolved - 'reader', review = '[\"unpacks a zip\"]'
          WHERE version = '2.1.0'",
    )
    .execute(&pool)
    .await
    .unwrap();
    staging.poll_due(t0 + Duration::days(10)).await.unwrap();
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(12))
        .await
        .unwrap();
    let v = version_status(&app, &sid, "2.1.0").await;
    assert_eq!(v["status"], "needs_review", "{v}");
    assert_eq!(v["setting"]["kind"], "zip", "{v}");
    let _ = std::fs::remove_dir_all(&content);
}

/// While a newer version is still in quarantine, groups keep getting the newest version already
/// approved; they move once the newer one passes. An urgent patch skips the rest of the
/// quarantine and every group's wait, with a reason; a group pinned to a version stays put.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn older_version_deploys_until_newer_passes_and_urgent_skips(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let feed = start_feed().await;
    let (_, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "lab", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)})),
    )
    .await;
    let (_, src) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(
            json!({"feed_id": f["id"], "package_id": "testapp", "approval": "automatic",
                    "quarantine_days": 7, "min_watch_hours": 24}),
        ),
    )
    .await;
    let sid = src["id"].as_str().unwrap().to_string();
    // Simulated days run forward from now: approvals are stamped with the database's clock.
    let t0 = Utc::now();
    feed.add("1.0.0", t0);
    staging.poll_due(t0).await.unwrap();
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(7) + Duration::hours(1))
        .await
        .unwrap();

    // Two groups run the app; "Frozen" is pinned to 1.0.0.
    let (_, pol) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Apps"})),
    )
    .await;
    let pid = pol["id"].as_str().unwrap().to_string();
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-updates/sources/{sid}/add-to-policy"),
        Some(json!({"policy_id": pid, "mode": "install"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut gids = vec![];
    for name in ["Office", "Frozen"] {
        let (_, g) = admin(
            &app,
            Method::POST,
            "/api/v1/device-groups",
            Some(json!({"name": name})),
        )
        .await;
        let g = g["id"].as_str().unwrap().to_string();
        let (s, v) = admin(
            &app,
            Method::PUT,
            &format!("/api/v1/device-groups/{g}/policies"),
            Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        gids.push(g);
    }
    let (office, frozen) = (gids[0].clone(), gids[1].clone());
    let (s, v) = admin(
        &app,
        Method::PUT,
        &format!("/api/v1/app-updates/sources/{sid}/rules/{frozen}"),
        Some(json!({"rollout": "automatic", "extra_days": 0, "pinned_version": "1.0.0"})),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let version_of = |g: String| {
        let app = app.clone();
        let pid = pid.clone();
        async move {
            group_app(&app, &g, &pid).await.1["version"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };

    // 1.1.0 comes out on day 9: while it waits out its quarantine, groups keep 1.0.0.
    feed.add("1.1.0", t0 + Duration::days(9));
    staging.poll_due(t0 + Duration::days(9)).await.unwrap();
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(12))
        .await
        .unwrap();
    assert_eq!(
        version_status(&app, &sid, "1.1.0").await["status"],
        "quarantined"
    );
    assert_eq!(version_of(office.clone()).await, "1.0.0");
    // Day 16: 1.1.0 passed (9 + 7); the office moves, the pinned group doesn't.
    mdm_api::app_updates::run_engine(&state, t0 + Duration::days(16) + Duration::hours(1))
        .await
        .unwrap();
    assert_eq!(version_of(office.clone()).await, "1.1.0");
    assert_eq!(version_of(frozen.clone()).await, "1.0.0");

    // An urgent patch on day 17: no reason, no release; with one, approved and rolled out at
    // once, though its quarantine would end on day 24.
    feed.add("1.1.1", t0 + Duration::days(17));
    staging.poll_due(t0 + Duration::days(17)).await.unwrap();
    assert_eq!(
        version_status(&app, &sid, "1.1.1").await["status"],
        "quarantined"
    );
    let url = format!("/api/v1/app-updates/sources/{sid}/versions/1.1.1/urgent");
    let (s, _) = admin(&app, Method::POST, &url, Some(json!({"reason": " "}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, u) = admin(
        &app,
        Method::POST,
        &url,
        Some(json!({"reason": "fixes an exploited flaw"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{u}");
    assert_eq!(u["skipped_pinned"], json!([frozen]), "{u}");
    let v = version_status(&app, &sid, "1.1.1").await;
    assert_eq!(v["status"], "approved", "{v}");
    assert!(
        v.to_string().contains("urgent: fixes an exploited flaw"),
        "{v}"
    );
    assert_eq!(version_of(office.clone()).await, "1.1.1");
    assert_eq!(version_of(frozen.clone()).await, "1.0.0");
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'app_update.urgent'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 1);
    let _ = std::fs::remove_dir_all(&content);
}

/// A program signed by `org`, with a new certificate from "Test CA" each time.
fn signed_exe(org: &str, payload: &str) -> Vec<u8> {
    use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
    let params = |org: &str| {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::OrganizationName, org);
        p
    };
    let mut ca = params("Test CA");
    ca.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer = Issuer::new(ca, KeyPair::generate().unwrap());
    let mut leaf = params(org);
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    let key = KeyPair::generate().unwrap();
    let cert = leaf.signed_by(&key, &issuer).unwrap();
    let signer =
        mdm_codesign::Signer::new(cert.der().to_vec(), vec![], &key.serialize_der()).unwrap();
    let dir = std::env::temp_dir().join(format!("mdm-signed-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let (input, output) = (dir.join("in.exe"), dir.join("out.exe"));
    std::fs::write(&input, unsigned_exe(payload)).unwrap();
    mdm_codesign::prepare(&input, &signer, &Default::default())
        .unwrap()
        .write(&input, &output, None)
        .unwrap();
    let signed = std::fs::read(&output).unwrap();
    std::fs::remove_dir_all(&dir).ok();
    signed
}

fn unsigned_exe(payload: &str) -> Vec<u8> {
    mdm_codesign::testing::tiny_exe(payload.as_bytes())
}

/// With automatic approval, a new version is approved while the same company signs it; signed by
/// somebody else or by nobody, it waits for an admin ("Signer continuity").
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn another_signer_waits_for_an_admin(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        egress: Default::default(),
        max_bytes: 10 << 20,
    };
    let feed = start_feed().await;
    let mut now = Utc::now();
    let old = now - Duration::days(30);
    feed.add_installer("1.0.0", old, signed_exe("Example, Inc.", "one"));
    let (s, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(
            json!({"name": "Mirror", "kind": "nuget_v2", "url": format!("{}/api/v2/", feed.base)}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{f}");
    let (s, src) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(json!({
        "feed_id": f["id"], "package_id": "testapp", "name": "Test App", "approval": "automatic",
        "quarantine_days": 0, "min_watch_hours": 0})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{src}");
    let sid = src["id"].as_str().unwrap().to_string();
    let row = || async {
        mdm_db::app_updates::source(&pool, DEFAULT_TENANT_ID, sid.parse().unwrap())
            .await
            .unwrap()
            .unwrap()
    };

    // The first version: recorded, nothing to compare with.
    staging.poll_source(&row().await, now).await.unwrap();
    now += Duration::hours(1);
    mdm_api::app_updates::run_engine(&state, now).await.unwrap();
    let v = version_status(&app, &sid, "1.0.0").await;
    assert_eq!(v["status"], "approved", "{v}");
    assert_eq!(v["resolved"]["signer"]["state"], "signed", "{v}");
    assert_eq!(v["resolved"]["signer"]["name"], "Example, Inc.");
    assert_eq!(v["resolved"]["signer"]["issuer"], "Test CA");

    // Each next version against the last approved one, 1.1.0 from here on.
    for (version, installer, status, note) in [
        ("1.1.0", signed_exe("Example Inc", "two"), "approved", ""),
        (
            "1.2.0",
            signed_exe("Somebody Else", "three"),
            "needs_review",
            "now signed by Somebody Else instead of Example Inc (approved version 1.1.0)",
        ),
        (
            "1.3.0",
            unsigned_exe("four"),
            "needs_review",
            "no longer signed: approved version 1.1.0 was signed by Example Inc",
        ),
    ] {
        feed.add_installer(version, now, installer);
        staging.poll_source(&row().await, now).await.unwrap();
        now += Duration::hours(1);
        mdm_api::app_updates::run_engine(&state, now).await.unwrap();
        let v = version_status(&app, &sid, version).await;
        assert_eq!(v["status"], status, "{v}");
        assert!(v["review"].to_string().contains(note), "{v}");
    }

    // Converted while nothing was known about the approved version's signer, then found to
    // differ: the engine compares again before it approves.
    let known = version_status(&app, &sid, "1.1.0").await["resolved"].clone();
    let set = |resolved: Value| {
        let pool = pool.clone();
        async move {
            sqlx::query("UPDATE app_upstream_versions SET resolved = $1 WHERE version = '1.1.0'")
                .bind(resolved)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    let mut unknown = known.clone();
    unknown.as_object_mut().unwrap().remove("signer");
    set(unknown).await;
    feed.add_installer("1.4.0", now, signed_exe("Somebody Else", "five"));
    staging.poll_source(&row().await, now).await.unwrap();
    let v = version_status(&app, &sid, "1.4.0").await;
    assert_eq!(v["review"], json!([]), "not known is not unsigned: {v}");
    set(known).await;
    now += Duration::hours(1);
    mdm_api::app_updates::run_engine(&state, now).await.unwrap();
    let v = version_status(&app, &sid, "1.4.0").await;
    assert_eq!(v["status"], "needs_review", "{v}");
    assert!(
        v["review"].to_string().contains("signed by Somebody Else"),
        "{v}"
    );
}

/// Several apps of one maker, added to one policy before any version is approved: all wait, and
/// each goes in as it is approved, beside the others (owner, 24 Dec 2026).
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn apps_of_one_maker_share_a_policy(pool: PgPool) {
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap());
    let app = mdm_api::router(state);
    signing_ready(&app).await;
    let (s, f) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "winget", "kind": "winget_github",
                    "url": "https://github.com/microsoft/winget-pkgs"})),
    )
    .await;
    assert!(s.is_success(), "{f}");
    let (s, p) = admin(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": "Productivity Apps"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let pid = p["id"].as_str().unwrap().to_string();
    let names = ["DeckCraft", "PdfCraft", "GridCraft", "WordCraft"];
    let mut sources = vec![];
    for (i, name) in names.iter().enumerate() {
        let (s, src) = admin(
            &app,
            Method::POST,
            "/api/v1/app-updates/sources",
            Some(
                json!({"feed_id": f["id"], "package_id": format!("ArtCraft.{name}"),
                        "name": name, "approval": "manual"}),
            ),
        )
        .await;
        assert!(s.is_success(), "{src}");
        let app_id = src["app_id"].as_str().unwrap().to_string();
        let sha = format!("{i}").repeat(64);
        sqlx::query(
            "INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by)
             VALUES ($1, $2, 1000, 'application/x-msi', 'test')",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(&sha)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, sha256, setting)
             VALUES ($1, $2::uuid, '1.0.0', 'quarantined', $3, $4)",
        )
        .bind(DEFAULT_TENANT_ID)
        .bind(src["id"].as_str().unwrap())
        .bind(&sha)
        .bind(json!({"action": "install", "format": "msi", "name": name, "version": "1.0.0",
                     "product_code": format!("{{0FAC5F97-83A4-46A5-9448-A9E376BAB20{i}}}"),
                     "mdm": {"app_id": app_id, "sha256": sha, "size": 1000}}))
        .execute(&pool)
        .await
        .unwrap();
        let (s, v) = admin(
            &app,
            Method::POST,
            &format!("/api/v1/apps/{app_id}/add-to-policy"),
            Some(json!({"policy_id": pid, "mode": "install", "when_approved": true})),
        )
        .await;
        assert_eq!(s, StatusCode::ACCEPTED, "{v}");
        sources.push(src["id"].as_str().unwrap().to_string());
    }
    // The console's policy page lists them from here.
    let (_, list) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    for name in names {
        let row = list
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["name"] == name)
            .unwrap();
        let w = &row["waiting_policies"][0];
        assert_eq!(w["policy_id"], pid.as_str(), "{row}");
        assert_eq!(
            (&w["mode"], &w["status"]),
            (&json!("install"), &json!("waiting"))
        );
    }
    let app_of = |list: &Value, name: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|a| a["name"] == name)
            .unwrap()
            .clone()
    };
    let w = &app_of(&list, "DeckCraft")["waiting_policies"][0];
    assert_eq!(w["version"], "1.0.0", "{w}");
    assert_eq!(w["version_status"], "quarantined", "{w}");
    // It says when the quarantine ends, the same time as on the app's page.
    let id = w["source_id"].as_str().unwrap();
    let path = format!("/api/v1/app-updates/sources/{id}");
    let (_, page) = admin(&app, Method::GET, &path, None).await;
    assert!(w["ready_at"].is_string(), "{w}");
    assert_eq!(w["ready_at"], page["versions"][0]["ready_at"], "{w}");
    // Not only winget: an app of another feed waits the same way, and can be taken back.
    let (s, choco) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "choco", "kind": "nuget_v2",
                    "url": "https://community.chocolatey.org/api/v2/"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{choco}");
    let (s, other) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources",
        Some(
            json!({"feed_id": choco["id"], "package_id": "notepadplusplus.install",
                    "name": "Notepad++", "approval": "manual"}),
        ),
    )
    .await;
    assert!(s.is_success(), "{other}");
    let other_app = other["app_id"].as_str().unwrap();
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/apps/{other_app}/add-to-policy"),
        Some(json!({"policy_id": pid, "mode": "store", "when_approved": true})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let (_, list) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    let w = &app_of(&list, "Notepad++")["waiting_policies"][0];
    assert_eq!((&w["mode"], &w["version"]), (&json!("store"), &Value::Null));
    // One that couldn't be added stays listed with the reason, and isn't tried again.
    sqlx::query(
        "UPDATE app_policy_adds SET status = 'failed', error = 'why' WHERE source_id = $1::uuid",
    )
    .bind(other["id"].as_str().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (_, list) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    let w = &app_of(&list, "Notepad++")["waiting_policies"][0];
    assert_eq!(
        (&w["status"], &w["error"]),
        (&json!("failed"), &json!("why"))
    );
    let cancel = format!("/api/v1/apps/{other_app}/waiting-policies/{pid}");
    let (s, _) = admin(&app, Method::DELETE, &cancel, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = admin(&app, Method::DELETE, &cancel, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Another installer type: the undecided version loses its MSI until staging fetched the EXE,
    // so it can't be approved with the old file meanwhile.
    let deck = format!("/api/v1/app-updates/sources/{}", sources[0]);
    let (s, v) = admin(
        &app,
        Method::PATCH,
        &deck,
        Some(json!({"prefs": {"installer": "zip"}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let kept = |pool: sqlx::PgPool, id: String| async move {
        sqlx::query_as::<_, (Option<Value>, Option<String>)>(
            "SELECT setting, sha256 FROM app_upstream_versions WHERE source_id = $1::uuid",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = kept(pool.clone(), sources[0].clone()).await;
    // The default said out loud changes nothing.
    let (s, v) = admin(
        &app,
        Method::PATCH,
        &deck,
        Some(json!({"prefs": {"installer": "msi"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(kept(pool.clone(), sources[0].clone()).await, before);
    let (s, v) = admin(
        &app,
        Method::PATCH,
        &deck,
        Some(json!({"prefs": {"installer": "exe"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(kept(pool.clone(), sources[0].clone()).await, (None, None));
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("{deck}/versions/1.0.0/approve"),
        Some(json!({"reason": "test"})),
    )
    .await;
    assert!(s.is_client_error(), "{s} {v}");
    // As staging does once it has the package.
    sqlx::query(
        "UPDATE app_upstream_versions SET setting = $2, sha256 = $3 WHERE source_id = $1::uuid",
    )
    .bind(&sources[0])
    .bind(before.0)
    .bind(before.1)
    .execute(&pool)
    .await
    .unwrap();
    let draft = format!("/api/v1/policies/{pid}/draft");
    for (i, sid) in sources.iter().enumerate() {
        if i == 1 {
            // DeckCraft is taken out in a draft: the published version still has it.
            let (s, d) = admin(&app, Method::PUT, &draft, Some(json!({"settings": []}))).await;
            assert_eq!(s, StatusCode::CREATED, "{d}");
            let (_, list) = admin(&app, Method::GET, "/api/v1/apps", None).await;
            let p = &app_of(&list, "DeckCraft")["policies"][0];
            assert_eq!(p["version"], 1, "{p}");
            assert_eq!(p["removed_in_draft"], true, "{p}");
        }
        let (s, v) = admin(
            &app,
            Method::POST,
            &format!("/api/v1/app-updates/sources/{sid}/versions/1.0.0/approve"),
            Some(json!({"reason": "test"})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (s, pv) = admin(
            &app,
            Method::GET,
            &format!("/api/v1/policies/{pid}/versions/{}", i + 1),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{pv}");
        let have: Vec<&str> = pv["policy"]["settings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["value"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(have, names[..=i], "{pv}");
    }
    // The draft took each version along and still leaves DeckCraft out, so it can be published.
    let (_, d) = admin(&app, Method::GET, &draft, None).await;
    assert_eq!(
        (&d["outdated"], &d["base_version"]),
        (&json!(false), &json!(names.len())),
        "{d}"
    );
    let (s, v) = admin(&app, Method::POST, &format!("{draft}/publish"), None).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (_, list) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    assert_eq!(app_of(&list, "DeckCraft")["policies"], json!([]));
    for name in &names[1..] {
        let p = &app_of(&list, name)["policies"][0];
        assert_eq!(p["version"], names.len() + 1, "{p}");
        assert!(p.get("removed_in_draft").is_none(), "{p}");
    }
    let (_, list) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    for a in list.as_array().unwrap() {
        assert_eq!(a["waiting_policies"], json!([]), "{a}");
    }
}

/// Several ticked apps in one step (docs/design/several-apps-at-once.md): one new policy version
/// for all, a result for each, and nothing done by a preview.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn several_apps_at_once(pool: PgPool) {
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap());
    let app = mdm_api::router(state);
    signing_ready(&app).await;
    let post = |path: &str, body: Value| {
        let (app, path) = (app.clone(), format!("/api/v1/{path}"));
        async move { admin(&app, Method::POST, &path, Some(body)).await }
    };
    let ok = |r: (StatusCode, Value)| {
        assert!(r.0.is_success(), "{} {}", r.0, r.1);
        r.1
    };
    let feed = ok(post(
        "app-feeds",
        json!({"name": "winget", "kind": "winget_github",
               "url": "https://github.com/microsoft/winget-pkgs"}),
    )
    .await);
    let upstream = |source: String, app_id: String, name: String, n: usize, ver: &'static str| {
        let pool = pool.clone();
        async move {
            let sha = format!("{n:x}{}", ver.replace('.', "")).repeat(16);
            sqlx::query(
                "INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by)
                 VALUES ($1, $2, 1000, 'application/x-msi', 'test')",
            )
            .bind(DEFAULT_TENANT_ID)
            .bind(&sha)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, sha256, setting)
                 VALUES ($1, $2::uuid, $3, 'quarantined', $4, $5)",
            )
            .bind(DEFAULT_TENANT_ID)
            .bind(&source)
            .bind(ver)
            .bind(&sha)
            .bind(json!({"action": "install", "format": "msi", "name": name, "version": ver,
                         "product_code": format!("{{0FAC5F97-83A4-46A5-9448-A9E376BAB2{n}{}}}", &ver[..1]),
                         "mdm": {"app_id": app_id, "sha256": sha, "size": 1000}}))
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    // (app, source) of Alpha, Beta, Gamma; Gamma has no approved version.
    let mut ids: Vec<(String, String)> = vec![];
    for (i, name) in ["Alpha", "Beta", "Gamma"].iter().enumerate() {
        let src = ok(post(
            "app-updates/sources",
            json!({"feed_id": feed["id"], "package_id": format!("Craft.{name}"), "name": name,
                   "approval": "manual", "quarantine_days": 14, "min_watch_hours": 48}),
        )
        .await);
        let (a, s) = (
            src["app_id"].as_str().unwrap().to_string(),
            src["id"].as_str().unwrap().to_string(),
        );
        upstream(s.clone(), a.clone(), name.to_string(), i + 1, "1.0.0").await;
        if i < 2 {
            ok(post(
                &format!("app-updates/sources/{s}/versions/1.0.0/approve"),
                json!({"reason": "test"}),
            )
            .await);
        }
        ids.push((a, s));
    }
    let pid = ok(post("policies", json!({"name": "Desk"})).await)["id"]
        .as_str()
        .unwrap()
        .to_string();
    let status = |v: &Value| -> Vec<String> {
        v["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["status"].as_str().unwrap().to_string())
            .collect()
    };
    let version = || {
        let (pool, pid) = (pool.clone(), pid.clone());
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COALESCE(max(version), 0) FROM policy_versions WHERE policy_id = $1::uuid",
            )
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // Three apps, one version; the third waits, an unknown one is named.
    let nobody = uuid::Uuid::now_v7();
    let r = ok(post(
        "apps/add-to-policy",
        json!({"policy_id": pid, "mode": "install", "when_approved": true,
               "apps": [{"app_id": ids[0].0}, {"app_id": ids[1].0, "mode": "store"},
                        {"app_id": ids[2].0}, {"app_id": nobody}]}),
    )
    .await);
    assert_eq!(status(&r), ["added", "added", "waiting", "failed"], "{r}");
    assert_eq!((r["version"].as_i64(), version().await), (Some(1), 1));
    // Again: nothing new, so no new version.
    let r = ok(post(
        "apps/add-to-policy",
        json!({"policy_id": pid, "mode": "install",
               "apps": [{"app_id": ids[0].0}, {"app_id": ids[2].0}]}),
    )
    .await);
    assert_eq!(status(&r), ["has", "failed"], "{r}");
    assert!(
        r["results"][1]["error"]
            .as_str()
            .unwrap()
            .contains("approve one first"),
        "{r}"
    );
    assert_eq!((r["version"].as_i64(), version().await), (None, 1));

    let mut groups = vec![];
    for name in ["Office", "Frozen"] {
        let g = ok(post("device-groups", json!({"name": name})).await)["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (s, v) = admin(
            &app,
            Method::PUT,
            &format!("/api/v1/device-groups/{g}/policies"),
            Some(json!({"assignments": [{"policy_id": pid, "version": 1}]})),
        )
        .await;
        assert!(s.is_success(), "{v}");
        groups.push(g);
    }
    let (s, v) = admin(
        &app,
        Method::PUT,
        &format!(
            "/api/v1/app-updates/sources/{}/rules/{}",
            ids[0].1, groups[1]
        ),
        Some(json!({"rollout": "manual", "pinned_version": "1.0.0"})),
    )
    .await;
    assert!(s.is_success(), "{v}");

    // The approval rule for all; without a waiting time, and with it again.
    let rule = |i: usize| {
        let (pool, sid) = (pool.clone(), ids[i].1.clone());
        async move {
            sqlx::query_as::<_, (String, bool, i32, i32)>(
                "SELECT approval, approval_follows, quarantine_days, min_watch_hours
                   FROM app_sources WHERE id = $1::uuid",
            )
            .bind(sid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let two = json!([ids[0].0, ids[1].0]);
    for (name, want) in [
        ("after_quarantine", ("automatic".to_string(), false, 14, 48)),
        ("immediate", ("automatic".to_string(), false, 0, 0)),
        ("default", ("manual".to_string(), true, 7, 24)),
    ] {
        let r = ok(post("apps/approval-rule", json!({"app_ids": two, "rule": name})).await);
        assert_eq!(status(&r), ["changed", "changed"], "{r}");
        assert_eq!((rule(0).await, rule(1).await), (want.clone(), want));
    }
    let r = ok(post(
        "apps/approval-rule",
        json!({"app_ids": two, "rule": "default"}),
    )
    .await);
    assert_eq!(status(&r), ["same", "same"], "{r}");
    let (s, _) = post("apps/approval-rule", json!({"app_ids": two, "rule": "now"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        rule(2).await.2,
        14,
        "an app that wasn't named keeps its rule"
    );

    // Urgent: the preview changes nothing, a reason is needed, a pinned group stays, one rollout.
    for (i, name) in ["Alpha", "Beta"].iter().enumerate() {
        let (a, s) = ids[i].clone();
        upstream(s, a, name.to_string(), i + 1, "2.0.0").await;
    }
    let apps = json!([{"app_id": ids[0].0, "version": "2.0.0"}, {"app_id": ids[1].0}]);
    let r = ok(post("apps/urgent", json!({"apps": apps, "preview": true})).await);
    assert_eq!(status(&r), ["deployed", "deployed"], "{r}");
    let first = &r["results"][0];
    assert_eq!(first["groups"][0]["name"], "Office", "{r}");
    assert_eq!(first["groups"][0]["from"], "1.0.0", "{r}");
    assert_eq!(first["pinned"][0]["name"], "Frozen", "{r}");
    assert_eq!(first["in_quarantine"], true, "{r}");
    assert_eq!(r["results"][1]["groups"].as_array().unwrap().len(), 2);
    assert_eq!(
        version_status(&app, &ids[0].1, "2.0.0").await["status"],
        "quarantined"
    );
    let (s, _) = post("apps/urgent", json!({"apps": apps, "reason": " "})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let r = ok(post("apps/urgent", json!({"apps": apps, "reason": "a flaw"})).await);
    assert_eq!(status(&r), ["deployed", "deployed"], "{r}");
    let (v, held) = group_app(&app, &groups[0], &pid).await;
    assert_eq!(held["version"], "2.0.0", "{held}");
    let (frozen, held) = group_app(&app, &groups[1], &pid).await;
    assert_eq!(held["version"], "1.0.0", "{held}");
    // Office got both apps in one version; Frozen another, with only the app it isn't pinned on.
    assert_eq!(
        std::collections::BTreeSet::from([v, frozen]),
        std::collections::BTreeSet::from([2, 3])
    );
    let r = ok(post("apps/urgent", json!({"apps": apps, "reason": "a flaw"})).await);
    assert_eq!(status(&r), ["current", "current"], "{r}");

    // Out of the policy: first what it means, then one version for both, and nobody waits.
    let all = json!([ids[0].0, ids[1].0, ids[2].0]);
    let before = version().await;
    let r = ok(post(
        "apps/remove-from-policies",
        json!({"app_ids": all, "preview": true}),
    )
    .await);
    let p = &r["policies"][0];
    assert_eq!(p["policy_name"], "Desk", "{r}");
    let waits: Vec<bool> = p["apps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            assert_eq!(a["uninstalls"], false);
            a["waiting"].as_bool().unwrap()
        })
        .collect();
    assert_eq!(waits.iter().filter(|w| **w).count(), 1, "{r}");
    assert_eq!(p["groups"].as_array().unwrap().len(), 2, "{r}");
    assert_eq!(version().await, before);
    // A draft somebody saved takes the removal along instead of becoming outdated.
    let draft = format!("/api/v1/policies/{pid}/draft");
    let (s, d) = admin(&app, Method::PUT, &draft, Some(json!({"settings": []}))).await;
    assert_eq!(s, StatusCode::CREATED, "{d}");
    let r = ok(post(
        "apps/remove-from-policies",
        json!({"app_ids": all, "move_groups": true}),
    )
    .await);
    assert_eq!(r["policies"][0]["version"], before + 1, "{r}");
    assert_eq!(r["policies"][0]["groups_moved"], 1, "{r}");
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/{}", before + 1),
        None,
    )
    .await;
    assert_eq!(pv["policy"]["settings"], json!([]), "{pv}");
    let (_, d) = admin(&app, Method::GET, &draft, None).await;
    assert_eq!(
        (&d["outdated"], &d["base_version"]),
        (&json!(false), &json!(before + 1)),
        "{d}"
    );
    let r = ok(post("apps/remove-from-policies", json!({"app_ids": all})).await);
    assert_eq!(r["policies"], json!([]), "{r}");
    assert_eq!(r["in_no_policy"].as_array().unwrap().len(), 3, "{r}");

    // Copies installed by hand stay: for all, but not for an app that says otherwise.
    let own = ok(post("policies", json!({"name": "By hand"})).await)["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = ok(post(
        "apps/add-to-policy",
        json!({"policy_id": own, "mode": "upgrade", "when_approved": true,
               "leave_manual_copies": true,
               "apps": [{"app_id": ids[0].0}, {"app_id": ids[1].0, "leave_manual_copies": false},
                        {"app_id": ids[2].0}]}),
    )
    .await);
    assert_eq!(status(&r), ["added", "added", "waiting"], "{r}");
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{own}/versions/1"),
        None,
    )
    .await;
    let left: Vec<bool> = pv["policy"]["settings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["value"]["leave_manual_copies"] == true)
        .collect();
    assert_eq!(left, [true, false]);
    let waits: bool = sqlx::query_scalar(
        "SELECT leave_manual_copies FROM app_policy_adds WHERE policy_id = $1::uuid",
    )
    .bind(&own)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(waits);
    // The App Store has no such choice.
    let r = ok(post(
        "apps/add-to-policy",
        json!({"policy_id": pid, "mode": "store", "leave_manual_copies": true,
               "when_approved": true, "apps": [{"app_id": ids[2].0}]}),
    )
    .await);
    assert_eq!(status(&r), ["failed"], "{r}");
}
