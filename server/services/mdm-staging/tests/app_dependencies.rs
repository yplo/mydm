// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App dependencies end to end (docs/design/app-dependencies.md "Exit tests"): a Chocolatey-style
//! app whose second version adds a dependency and whose third drops it, and an apt and an Alpine
//! app whose packages come from two repositories. Needs `DATABASE_URL`.

mod common;
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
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
use mdm_signer::Kek;
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::PgPool;
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

fn sha(b: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(b))
}

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    want: StatusCode,
) -> Value {
    let req = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let s = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert_eq!(s, want, "{method} {uri}: {v}");
    v
}

async fn read(app: &Router, uri: &str) -> Value {
    call(app, Method::GET, uri, None, StatusCode::OK).await
}

async fn post(app: &Router, uri: &str, body: Value, want: StatusCode) -> Value {
    call(app, Method::POST, uri, Some(body), want).await
}

async fn signing_ready(app: &Router) {
    let root = SigningKey::from_bytes(&[7; 32]);
    let pk = mdm_core::envelope::b64(root.verifying_key().as_bytes());
    let created = StatusCode::CREATED;
    let v = post(
        app,
        "/api/v1/key-manifests/trust-roots",
        json!({"public_key": pk}),
        created,
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let mut kids = vec![];
    for role in ["policy", "command"] {
        let v = post(app, "/api/v1/keys", json!({"role": role}), created).await;
        kids.push(v["kid"].as_str().unwrap().to_string());
    }
    let m: KeyManifest =
        serde_json::from_value(read(app, "/api/v1/key-manifests/draft").await).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    post(
        app,
        "/api/v1/key-manifests",
        json!({"envelope": env}),
        created,
    )
    .await;
    for kid in kids {
        let uri = format!("/api/v1/keys/{kid}/activate");
        post(app, &uri, json!({}), StatusCode::OK).await;
    }
}

struct Lab {
    app: Router,
    state: mdm_api::AppState,
    staging: mdm_staging::Staging,
}

async fn lab(pool: &PgPool) -> Lab {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let kek = Kek::parse(&Kek::generate_spec("kek-1")).unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(kek)
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        egress: Default::default(),
        max_bytes: 10 << 20,
    };
    Lab {
        app,
        state,
        staging,
    }
}

impl Lab {
    /// Staging reads every feed, then the engine runs after the quarantine.
    async fn round(&self, now: DateTime<Utc>) -> mdm_api::app_updates::EngineSummary {
        let s = self.staging.poll_due(now).await.unwrap();
        assert_eq!(s.errors, 0, "{s:?}");
        mdm_api::app_updates::run_engine(&self.state, now + Duration::days(2))
            .await
            .unwrap()
    }

    async fn version(&self, source: &str, v: &str) -> Value {
        let d = read(&self.app, &format!("/api/v1/app-updates/sources/{source}")).await;
        let all = d["versions"].as_array().unwrap();
        all.iter().find(|x| x["version"] == v).cloned().unwrap()
    }

    async fn needs(&self, source: &str) -> Value {
        read(
            &self.app,
            &format!("/api/v1/app-updates/sources/{source}/dependencies"),
        )
        .await
    }

    /// A group with a policy holding `value`.
    async fn group(&self, name: &str, value: &Value) -> (String, String) {
        let created = StatusCode::CREATED;
        // Only the Alpine setting names no format.
        let kind = match value["format"].is_null() {
            true => "linux.apk_package@1",
            false => "desktop.applications@1",
        };
        let g = post(
            &self.app,
            "/api/v1/device-groups",
            json!({"name": name}),
            created,
        )
        .await;
        let p = post(
            &self.app,
            "/api/v1/policies",
            json!({"name": name}),
            created,
        )
        .await;
        let (g, p) = (
            g["id"].as_str().unwrap().to_string(),
            p["id"].as_str().unwrap().to_string(),
        );
        post(
            &self.app,
            &format!("/api/v1/policies/{p}/versions"),
            json!({"settings": [{"type": kind, "id": "app", "value": value}]}),
            created,
        )
        .await;
        call(
            &self.app,
            Method::PUT,
            &format!("/api/v1/device-groups/{g}/policies"),
            Some(json!({"assignments": [{"policy_id": p, "version": 1}]})),
            StatusCode::OK,
        )
        .await;
        (g, p)
    }

    /// The app's setting in the policy version the group has.
    async fn held(&self, (group, policy): &(String, String)) -> Value {
        let v = read(
            &self.app,
            &format!("/api/v1/device-groups/{group}/policies"),
        )
        .await;
        let ver = &v["assignments"][0]["version"];
        let v = read(
            &self.app,
            &format!("/api/v1/policies/{policy}/versions/{ver}"),
        )
        .await;
        let p: PolicyVersion = serde_json::from_value(v["policy"].clone()).unwrap();
        p.settings[0].value.clone()
    }
}

// ---------- a NuGet v2 feed ----------

/// (id, version, dependencies of the nuspec)
type Packages = Arc<Mutex<Vec<(String, String, String)>>>;

fn installer(id: &str) -> Vec<u8> {
    format!("MZ installer of {id}").into_bytes()
}

fn nupkg(base: &str, id: &str, version: &str, deps: &str) -> Vec<u8> {
    let script = format!(
        "$packageArgs = @{{\n  packageName = '{id}'\n  fileType = 'exe'\n  url64bit = '{base}/files/{id}.exe'\n  checksum64 = '{}'\n  checksumType64 = 'sha256'\n  silentArgs = '/S'\n  softwareName = '{id}'\n}}\nInstall-ChocolateyPackage @packageArgs\n",
        sha(&installer(id))
    );
    let mut buf = std::io::Cursor::new(Vec::new());
    let mut z = zip::ZipWriter::new(&mut buf);
    let o = zip::write::SimpleFileOptions::default().last_modified_time(zip::DateTime::default());
    z.start_file(format!("{id}.nuspec"), o).unwrap();
    write!(z, r#"<?xml version="1.0"?><package><metadata><id>{id}</id><version>{version}</version><title>{id}</title><authors>Vendor</authors><summary>x</summary><dependencies>{deps}</dependencies></metadata></package>"#).unwrap();
    z.start_file("tools/chocolateyInstall.ps1", o).unwrap();
    z.write_all(script.as_bytes()).unwrap();
    z.finish().unwrap();
    buf.into_inner()
}

#[derive(Clone)]
struct Nuget {
    base: Arc<Mutex<String>>,
    packages: Packages,
}

async fn find_by_id(
    State(f): State<Nuget>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let base = f.base.lock().unwrap().clone();
    let id = q["id"].trim_matches('\'').to_string();
    let entries: String = f.packages.lock().unwrap().iter().filter(|p| p.0 == id).map(|(id, v, deps)| {
        let hash = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(nupkg(&base, id, v, deps)));
        format!(r#"<entry><title type="text">{id}</title><content type="application/zip" src="{base}/api/v2/package/{id}/{v}"/><m:properties><d:Id>{id}</d:Id><d:Version>{v}</d:Version><d:Title>{id}</d:Title><d:IsPrerelease m:type="Edm.Boolean">false</d:IsPrerelease><d:Published m:type="Edm.DateTime">2026-01-01T00:00:00</d:Published><d:PackageStatus>Approved</d:PackageStatus><d:PackageHash>{hash}</d:PackageHash><d:PackageHashAlgorithm>SHA512</d:PackageHashAlgorithm></m:properties></entry>"#)
    }).collect();
    (
        [(header::CONTENT_TYPE, "application/atom+xml")],
        format!(
            r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">{entries}</feed>"#
        ),
    )
}

async fn package(
    State(f): State<Nuget>,
    Path((id, v)): Path<(String, String)>,
) -> impl IntoResponse {
    let base = f.base.lock().unwrap().clone();
    let all = f.packages.lock().unwrap().clone();
    let p = all.iter().find(|p| p.0 == id && p.1 == v).unwrap();
    nupkg(&base, &id, &v, &p.2)
}

impl Nuget {
    async fn start() -> Nuget {
        let f = Nuget {
            base: Default::default(),
            packages: Default::default(),
        };
        let app = Router::new()
            .route("/api/v2/FindPackagesById()", get(find_by_id))
            .route("/api/v2/package/{id}/{version}", get(package))
            .route(
                "/files/{name}",
                get(|Path(n): Path<String>| async move { installer(n.trim_end_matches(".exe")) }),
            )
            .with_state(f.clone());
        let base = serve(app).await;
        *f.base.lock().unwrap() = base;
        f
    }

    fn add(&self, id: &str, version: &str, deps: &str) {
        self.packages
            .lock()
            .unwrap()
            .push((id.into(), version.into(), deps.into()));
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn dependencies_come_and_go_between_versions(pool: PgPool) {
    let lab = lab(&pool).await;
    let feed = Nuget::start().await;
    let url = format!("{}/api/v2/", feed.base.lock().unwrap());
    feed.add("tool", "1.0.0", "");
    feed.add("runtime", "5.0.0", "");
    let f = post(
        &lab.app,
        "/api/v1/app-feeds",
        json!({"name": "mirror", "kind": "nuget_v2", "url": url}),
        StatusCode::CREATED,
    )
    .await;
    let src = post(
        &lab.app,
        "/api/v1/app-updates/sources",
        json!({"feed_id": f["id"], "package_id": "tool", "name": "Tool", "approval": "automatic",
               "quarantine_days": 1, "min_watch_hours": 1, "track_dependencies": false}),
        StatusCode::CREATED,
    )
    .await;
    let sid = src["id"].as_str().unwrap().to_string();

    // 1.0.0 needs nothing.
    let t = Utc::now();
    let e = lab.round(t).await;
    assert_eq!((e.approved, e.waiting_for_dependencies), (1, 0), "{e:?}");
    let d = lab.needs(&sid).await;
    assert_eq!(d["versions"][0]["recorded"], true, "{d}");
    assert_eq!(d["versions"][0]["needs"], json!([]), "{d}");
    let value = lab.version(&sid, "1.0.0").await["setting"].clone();
    let g = lab.group("Office", &value).await;

    // 2.0.0 needs a runtime nobody tracks: automatic approval waits and says for what.
    let t = t + Duration::days(3);
    feed.add(
        "tool",
        "2.0.0",
        r#"<dependency id="runtime" version="5.0.0"/>"#,
    );
    let e = lab.round(t).await;
    assert_eq!((e.approved, e.waiting_for_dependencies), (0, 1), "{e:?}");
    let v = lab.version(&sid, "2.0.0").await;
    assert_eq!(v["status"], "ready", "{v}");
    assert_eq!(v["review"], json!([]), "{v}");
    let d = lab.needs(&sid).await;
    let need = &d["versions"][0]["needs"][0];
    assert_eq!(need["package_id"], "runtime", "{d}");
    assert_eq!(
        (&need["state"], &need["change"], &need["holds"]),
        (&json!("untracked"), &json!("added"), &json!(true)),
        "{d}"
    );
    let list = read(&lab.app, "/api/v1/app-updates/sources").await;
    let mut rows = list.as_array().unwrap().iter();
    let row = rows.find(|s| s["id"] == sid.as_str());
    assert_eq!(row.unwrap()["dependencies_missing"], 1, "{list}");

    // One click tracks it; once it is approved the app follows by itself, with the component.
    let r = post(
        &lab.app,
        &format!("/api/v1/app-updates/sources/{sid}/dependencies/track"),
        json!({}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(r["tracked"][0]["package_id"], "runtime", "{r}");
    let rid = r["tracked"][0]["source_id"].as_str().unwrap().to_string();
    let t = t + Duration::days(3);
    lab.round(t).await;
    lab.round(t + Duration::hours(1)).await;
    assert_eq!(lab.version(&rid, "5.0.0").await["status"], "approved");
    assert_eq!(lab.version(&sid, "2.0.0").await["status"], "approved");
    let held = lab.held(&g).await;
    assert_eq!(held["version"], "2.0.0", "{held}");
    let parts = held["mdm"]["components"].as_array().unwrap();
    assert_eq!(parts.len(), 1, "{held}");
    assert_eq!(parts[0]["mdm"]["sha256"], sha(&installer("runtime")));
    assert_eq!(parts[0]["version"], "5.0.0");
    let d = lab.needs(&rid).await;
    assert_eq!(d["needed_by"][0]["source_id"], sid.as_str(), "{d}");

    // 3.0.0 doesn't need it any more: the component goes, the tracked app stays.
    let t = t + Duration::days(3);
    feed.add("tool", "3.0.0", "");
    lab.round(t).await;
    let held = lab.held(&g).await;
    assert_eq!(held["version"], "3.0.0", "{held}");
    assert!(held["mdm"]["components"]
        .as_array()
        .is_none_or(|c| c.is_empty()));
    let d = lab.needs(&sid).await;
    assert_eq!(d["versions"][0]["removed"], json!(["runtime"]), "{d}");
    assert_eq!(lab.version(&rid, "5.0.0").await["status"], "approved");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_gap_from_before_does_not_stop_updates(pool: PgPool) {
    let lab = lab(&pool).await;
    let feed = Nuget::start().await;
    let url = format!("{}/api/v2/", feed.base.lock().unwrap());
    let dep = r#"<dependency id="runtime" version="[5.0.0,6.0.0)"/>"#;
    feed.add("tool", "1.0.0", dep);
    feed.add("runtime", "5.0.0", "");
    let f = post(
        &lab.app,
        "/api/v1/app-feeds",
        json!({"name": "mirror", "kind": "nuget_v2", "url": url}),
        StatusCode::CREATED,
    )
    .await;
    let src = post(
        &lab.app,
        "/api/v1/app-updates/sources",
        json!({"feed_id": f["id"], "package_id": "tool", "name": "Tool", "approval": "automatic",
               "quarantine_days": 1, "min_watch_hours": 1, "track_dependencies": false}),
        StatusCode::CREATED,
    )
    .await;
    let sid = src["id"].as_str().unwrap().to_string();
    let t = Utc::now();
    lab.staging.poll_due(t).await.unwrap();
    // An admin approves it without the runtime; devices may have it another way.
    post(
        &lab.app,
        &format!("/api/v1/app-updates/sources/{sid}/versions/1.0.0/approve"),
        json!({"reason": "in the image"}),
        StatusCode::OK,
    )
    .await;
    let value = lab.version(&sid, "1.0.0").await["setting"].clone();
    let g = lab.group("Office", &value).await;
    // This group decides by hand, so it stays on 1.0.0.
    let slow = lab.group("Front desk", &value).await;
    call(
        &lab.app,
        Method::PUT,
        &format!("/api/v1/app-updates/sources/{sid}/rules/{}", slow.0),
        Some(json!({"rollout": "manual"})),
        StatusCode::OK,
    )
    .await;
    // The next version has the same gap: it goes on by itself.
    feed.add("tool", "1.1.0", dep);
    let t = t + Duration::days(3);
    let e = lab.round(t).await;
    assert_eq!((e.approved, e.waiting_for_dependencies), (1, 0), "{e:?}");
    assert_eq!(lab.held(&g).await["version"], "1.1.0");

    // The app's own tick box: the engine tracks the runtime without anyone doing anything.
    call(
        &lab.app,
        Method::PATCH,
        &format!("/api/v1/app-updates/sources/{sid}"),
        Some(json!({"track_dependencies": true})),
        StatusCode::OK,
    )
    .await;
    let e = lab.round(t + Duration::hours(1)).await;
    assert_eq!(e.dependencies_tracked, 1, "{e:?}");
    // Approve the app's version and the runtime with it.
    feed.add("tool", "1.2.0", dep);
    lab.staging.poll_due(t + Duration::days(1)).await.unwrap();
    let r = post(
        &lab.app,
        &format!("/api/v1/app-updates/sources/{sid}/versions/1.2.0/approve"),
        json!({"reason": "urgent", "with_dependencies": true}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(r["dependencies_approved"][0]["version"], "5.0.0", "{r}");
    // The automatic group gets it by itself.
    mdm_api::app_updates::run_engine(&lab.state, t + Duration::days(1))
        .await
        .unwrap();
    let held = lab.held(&g).await;
    assert_eq!(held["mdm"]["components"][0]["version"], "5.0.0", "{held}");
    // The other one has the app without it, and gets it when asked, with the version it has.
    let d = lab.needs(&sid).await;
    assert_eq!(
        d["groups_without"],
        json!([{"group_id": slow.0, "group_name": "Front desk"}]),
        "{d}"
    );
    post(
        &lab.app,
        &format!("/api/v1/app-updates/sources/{sid}/rollout"),
        json!({"group_ids": [slow.0], "components_only": true}),
        StatusCode::OK,
    )
    .await;
    let held = lab.held(&slow).await;
    assert_eq!(held["version"], "1.0.0", "{held}");
    assert_eq!(held["mdm"]["components"][0]["version"], "5.0.0", "{held}");
    assert_eq!(lab.needs(&sid).await["groups_without"], json!([]));
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn apps_that_exclude_each_other_are_named(pool: PgPool) {
    let lab = lab(&pool).await;
    let feed = Nuget::start().await;
    let url = format!("{}/api/v2/", feed.base.lock().unwrap());
    let f = post(
        &lab.app,
        "/api/v1/app-feeds",
        json!({"name": "mirror", "kind": "nuget_v2", "url": url}),
        StatusCode::CREATED,
    )
    .await;
    let mut ids = HashMap::new();
    let mut apps = HashMap::new();
    for (id, range) in [
        ("old", "[5.0.0,6.0.0)"),
        ("new", "6.0.0"),
        // Fits with "old" on paper, but gets the newest runtime.
        ("any", "5.1.0"),
        ("same", "[5.0.0,6.0.0)"),
        ("runtime", ""),
    ] {
        let dep = format!(r#"<dependency id="runtime" version="{range}"/>"#);
        feed.add(id, "1.0.0", if range.is_empty() { "" } else { &dep });
        let src = post(
            &lab.app,
            "/api/v1/app-updates/sources",
            json!({"feed_id": f["id"], "package_id": id, "name": id, "approval": "automatic",
                   "quarantine_days": 1, "min_watch_hours": 1, "track_dependencies": false}),
            StatusCode::CREATED,
        )
        .await;
        ids.insert(id, src["id"].as_str().unwrap().to_string());
        apps.insert(id, src["app_id"].as_str().unwrap().to_string());
    }
    let named = |d: Value| {
        let mut n: Vec<String> = d["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap().to_string())
            .collect();
        n.sort();
        n
    };
    let t = Utc::now();
    lab.round(t).await;
    // Runtime 1.0.0 fits nobody: only ranges that can never meet count.
    assert_eq!(named(lab.needs(&ids["old"]).await), ["new"]);
    feed.add("runtime", "6.1.0", "");
    lab.round(t + Duration::days(3)).await;
    assert_eq!(named(lab.needs(&ids["old"]).await), ["any", "new"]);
    assert_eq!(named(lab.needs(&ids["new"]).await), ["old", "same"]);
    assert!(named(lab.needs(&ids["runtime"]).await).is_empty());

    // The readiness check of a policy names the pairs among its own apps, each once.
    let check = |names: &[&str]| {
        let settings: Vec<Value> = names
            .iter()
            .enumerate()
            .map(|(i, n)| {
                json!({"type": "desktop.applications@1", "id": format!("a{i}"),
                                 "value": {"mdm": {"app_id": apps[n]}}})
            })
            .collect();
        post(
            &lab.app,
            "/api/v1/readiness",
            json!({"settings": settings}),
            StatusCode::OK,
        )
    };
    let r = check(&["old", "new", "runtime"]).await;
    let pairs = r["app_conflicts"].as_array().unwrap();
    assert_eq!(pairs.len(), 1, "{r}");
    let mut two = [
        pairs[0]["name"].as_str().unwrap(),
        pairs[0]["other_name"].as_str().unwrap(),
    ];
    two.sort();
    assert_eq!(two, ["new", "old"]);
    assert_eq!(pairs[0]["package_id"], "runtime");
    assert_eq!(check(&["old", "same"]).await["app_conflicts"], json!([]));
}

// ---------- apt ----------

type Files = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// (package, version, stanza lines)
fn put_repo(files: &Files, repo: &str, suite: &str, packages: &[(&str, &str, &str)]) {
    let mut f = files.lock().unwrap();
    let mut index = String::new();
    for (name, version, more) in packages {
        let deb = mdm_pkginfo::build::deb(name, version, "amd64");
        let file = format!("pool/{name}_{version}.deb");
        index.push_str(&format!(
            "Package: {name}\nVersion: {version}\nArchitecture: amd64\nFilename: {file}\nSize: {}\nSHA256: {}\n{more}\n",
            deb.len(),
            sha(&deb)
        ));
        f.insert(format!("/{repo}/{file}"), deb);
    }
    let path = "main/binary-amd64/Packages";
    let release = format!(
        "Suite: {suite}\nSHA256:\n {} {} {path}\n",
        sha(index.as_bytes()),
        index.len()
    );
    f.insert(format!("/{repo}/dists/{suite}/{path}"), index.into_bytes());
    f.insert(
        format!("/{repo}/dists/{suite}/Release"),
        release.into_bytes(),
    );
}

async fn file(State(f): State<Files>, uri: axum::http::Uri) -> impl IntoResponse {
    match f.lock().unwrap().get(uri.path()) {
        Some(b) => (StatusCode::OK, b.clone()),
        None => (StatusCode::NOT_FOUND, vec![]),
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_linux_app_brings_its_packages(pool: PgPool) {
    let lab = lab(&pool).await;
    let files: Files = Default::default();
    let base = serve(Router::new().fallback(file).with_state(files.clone())).await;
    put_repo(
        &files,
        "vendor",
        "stable",
        &[(
            "tool",
            "1.0-1",
            "Depends: libone (>= 2.0), mta, libbase\nDescription: a tool\n",
        )],
    );
    let distro = |one: &str| {
        put_repo(
            &files,
            "distro",
            "noble",
            &[
                ("libone", one, "Depends: libtwo\n"),
                ("libtwo", "1.0-1", ""),
                ("libbase", "1.0-1", "Priority: required\n"),
            ],
        )
    };
    distro("2.1-1");
    let mut feeds = vec![];
    for (name, suite) in [("vendor", "stable"), ("distro", "noble")] {
        let f = post(
            &lab.app,
            "/api/v1/app-feeds",
            json!({"name": name, "kind": "apt", "url": format!("{base}/{name}"),
                   "options": {"suite": suite, "components": ["main"], "trusted": true}}),
            StatusCode::CREATED,
        )
        .await;
        feeds.push(f["id"].clone());
    }
    // The vendor's repository is for any release: what devices run decides.
    let group = post(
        &lab.app,
        "/api/v1/device-groups",
        json!({"name": "Linux"}),
        StatusCode::CREATED,
    )
    .await;
    let device = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO devices (id, tenant_id, device_group_id, platform, hostname, status) VALUES ($1, $2, $3, 'linux', 'u', 'active')")
        .bind(device)
        .bind(DEFAULT_TENANT_ID)
        .bind(group["id"].as_str().unwrap().parse::<uuid::Uuid>().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO device_inventory (device_id, section, data, sha256, observed_at) VALUES ($1, 'os', $2, 'x', now())")
        .bind(device)
        .bind(json!({"distribution": "ubuntu", "os_version": "24.04"}))
        .execute(&pool)
        .await
        .unwrap();
    let src = post(
        &lab.app,
        "/api/v1/app-updates/sources",
        json!({"feed_id": feeds[0], "package_id": "tool", "name": "Tool", "approval": "manual"}),
        StatusCode::CREATED,
    )
    .await;
    let sid = src["id"].as_str().unwrap().to_string();
    let s = lab.staging.poll_due(Utc::now()).await.unwrap();
    assert_eq!((s.converted, s.errors), (1, 0), "{s:?}");

    let v = lab.version(&sid, "1.0-1").await;
    let set = &v["setting"]["mdm"]["package_sets"][0];
    assert_eq!(set["release"], "noble", "{v}");
    let names: Vec<&str> = set["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    // Every installation has libbase; nobody provides a mail server.
    assert_eq!(names, ["libone", "libtwo"], "{v}");
    assert_eq!(
        set["packages"][0]["needed_by"],
        json!({"tool": {"at_least": "2.0"}})
    );
    for p in set["packages"].as_array().unwrap() {
        let sha = p["sha256"].as_str().unwrap();
        assert!(lab.staging.store.exists(sha).await);
        let used = mdm_db::cleanup::referenced_blobs(&pool, DEFAULT_TENANT_ID)
            .await
            .unwrap();
        assert!(used.contains(sha), "cleanup must keep {sha}");
    }
    let d = lab.needs(&sid).await;
    let shown = &d["packages"][0];
    assert_eq!(
        (&shown["recorded"], &shown["sets"][0]["missing"]),
        (&json!(true), &json!(["mta"])),
        "{d}"
    );

    // One approval covers the app and its packages; the policy carries both.
    post(
        &lab.app,
        &format!("/api/v1/app-updates/sources/{sid}/versions/1.0-1/approve"),
        json!({"reason": "lab repository"}),
        StatusCode::OK,
    )
    .await;
    let g = lab.group("Office", &v["setting"]).await;
    assert_eq!(&lab.held(&g).await["mdm"]["package_sets"][0], set);

    // A library got a fix: worked out again when asked, for the approved version too.
    distro("2.2-1");
    let uri = format!("/api/v1/app-updates/sources/{sid}/versions/1.0-1/packages");
    post(&lab.app, &uri, json!({}), StatusCode::ACCEPTED).await;
    assert_eq!(lab.needs(&sid).await["packages"][0]["requested"], true);
    sqlx::query("UPDATE app_sources SET last_poll_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    mdm_staging::forget_indexes();
    assert_eq!(lab.staging.rework_package_sets().await.unwrap(), 1);
    let v = lab.version(&sid, "1.0-1").await;
    assert_eq!(v["status"], "approved", "{v}");
    let set = &v["setting"]["mdm"]["package_sets"][0];
    assert_eq!(set["packages"][0]["version"], "2.2-1", "{v}");
    mdm_api::app_updates::run_engine(&lab.state, Utc::now())
        .await
        .unwrap();
    assert_eq!(&lab.held(&g).await["mdm"]["package_sets"][0], set);
}

// ---------- Alpine ----------

/// A v2 package without a signature, and what the index calls it (`C:`).
fn apk(name: &str, version: &str) -> (Vec<u8>, String) {
    let data = mdm_pkginfo::build::tar_gz(&[("usr/share/x", name.as_bytes())]);
    let info = format!(
        "pkgname = {name}\npkgver = {version}\narch = x86_64\ndatahash = {}\n",
        sha(&data)
    );
    let mut file = mdm_pkginfo::build::tar_gz(&[(".PKGINFO", info.as_bytes())]);
    let id = base64::engine::general_purpose::STANDARD.encode(sha1::Sha1::digest(&file));
    file.extend(data);
    (file, format!("Q1{id}"))
}

/// (package, version, more index lines)
fn put_alpine(files: &Files, repo: &str, packages: &[(&str, &str, &str)]) {
    let mut f = files.lock().unwrap();
    let mut index = String::new();
    for (name, version, more) in packages {
        let (file, id) = apk(name, version);
        index.push_str(&format!(
            "C:{id}\nP:{name}\nV:{version}\nA:x86_64\nS:{}\n{more}\n",
            file.len()
        ));
        f.insert(format!("/{repo}/x86_64/{name}-{version}.apk"), file);
    }
    f.insert(
        format!("/{repo}/x86_64/APKINDEX.tar.gz"),
        mdm_pkginfo::build::tar_gz(&[("APKINDEX", index.as_bytes())]),
    );
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_alpine_app_brings_its_packages(pool: PgPool) {
    let lab = lab(&pool).await;
    let files: Files = Default::default();
    let base = serve(Router::new().fallback(file).with_state(files.clone())).await;
    put_alpine(
        &files,
        "vendor",
        &[(
            "tool",
            "1.0-r0",
            "D:so:libc.musl-x86_64.so.1 so:libone.so.2 mta libbad\n",
        )],
    );
    let distro = |one: &str| {
        put_alpine(
            &files,
            "v3.23/main",
            &[
                ("musl", "1.2.5-r21", "p:so:libc.musl-x86_64.so.1=1\n"),
                ("libone", one, "p:so:libone.so.2=2.1\nD:libtwo~1\n"),
                ("libtwo", "1.0-r0", ""),
                ("libbad", "1.0-r0", ""),
            ],
        );
        // Not the file the index means.
        let mut f = files.lock().unwrap();
        f.insert(
            "/v3.23/main/x86_64/libbad-1.0-r0.apk".into(),
            apk("libbad", "6.6.6-r6").0,
        );
    };
    distro("2.1-r0");
    // Another release's newer library is none of this release's business.
    put_alpine(
        &files,
        "v3.24/main",
        &[("libone", "9.0-r0", "p:so:libone.so.2=9\n")],
    );
    let mut feeds = vec![];
    for path in ["vendor", "v3.23/main", "v3.24/main"] {
        let f = post(
            &lab.app,
            "/api/v1/app-feeds",
            json!({"name": path, "kind": "alpine", "url": format!("{base}/{path}"),
                   "options": {"architecture": "x86_64", "trusted": true}}),
            StatusCode::CREATED,
        )
        .await;
        feeds.push(f["id"].clone());
    }
    let device = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, hostname, status) VALUES ($1, $2, 'linux', 'a', 'active')")
        .bind(device)
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO device_inventory (device_id, section, data, sha256, observed_at) VALUES ($1, 'os', $2, 'x', now())")
        .bind(device)
        .bind(json!({"distribution": "alpine", "os_version": "3.23.2"}))
        .execute(&pool)
        .await
        .unwrap();
    let src = post(
        &lab.app,
        "/api/v1/app-updates/sources",
        json!({"feed_id": feeds[0], "package_id": "tool", "name": "Tool", "approval": "manual"}),
        StatusCode::CREATED,
    )
    .await;
    let sid = src["id"].as_str().unwrap().to_string();
    let s = lab.staging.poll_due(Utc::now()).await.unwrap();
    assert_eq!((s.converted, s.errors), (1, 0), "{s:?}");

    let v = lab.version(&sid, "1.0-r0").await;
    let sets = v["setting"]["mdm"]["package_sets"].as_array().unwrap();
    assert_eq!(sets.len(), 1, "{v}");
    let set = &sets[0];
    assert_eq!(set["release"], "alpine3.23", "{v}");
    assert_eq!(set["architecture"], "x86_64", "{v}");
    let packages = set["packages"].as_array().unwrap();
    let names: Vec<&str> = packages
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["libone", "libtwo"], "{v}");
    assert_eq!(
        packages[0]["needed_by"],
        json!({"tool": {"asks": ["so:libone.so.2"]}})
    );
    assert_eq!(
        packages[1]["needed_by"],
        json!({"libone": {"asks": ["libtwo~1"]}})
    );
    // The hash of the whole file, which the index doesn't give.
    let one = files.lock().unwrap()["/v3.23/main/x86_64/libone-2.1-r0.apk"].clone();
    assert_eq!(packages[0]["sha256"], sha(&one).as_str());
    assert_eq!(packages[0]["size"], one.len());
    let used = mdm_db::cleanup::referenced_blobs(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    for p in packages {
        let sha = p["sha256"].as_str().unwrap();
        assert!(lab.staging.store.exists(sha).await);
        assert!(used.contains(sha), "cleanup must keep {sha}");
    }
    let shown = lab.needs(&sid).await["packages"][0]["sets"][0].clone();
    assert_eq!(shown["missing"], json!(["mta"]), "{shown}");
    let problem = shown["problems"][0].as_str().unwrap();
    assert!(problem.starts_with("libbad: "), "{shown}");

    // The policy carries the set, also after a library got a fix.
    post(
        &lab.app,
        &format!("/api/v1/app-updates/sources/{sid}/versions/1.0-r0/approve"),
        json!({"reason": "lab repository"}),
        StatusCode::OK,
    )
    .await;
    let g = lab.group("Office", &v["setting"]).await;
    assert_eq!(&lab.held(&g).await["mdm"]["package_sets"][0], set);
    distro("2.2-r0");
    // The copy kept of what didn't change is used again.
    files
        .lock()
        .unwrap()
        .remove("/v3.23/main/x86_64/libtwo-1.0-r0.apk");
    let uri = format!("/api/v1/app-updates/sources/{sid}/versions/1.0-r0/packages");
    post(&lab.app, &uri, json!({}), StatusCode::ACCEPTED).await;
    sqlx::query("UPDATE app_sources SET last_poll_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    mdm_staging::forget_indexes();
    assert_eq!(lab.staging.rework_package_sets().await.unwrap(), 1);
    let v = lab.version(&sid, "1.0-r0").await;
    let set = &v["setting"]["mdm"]["package_sets"][0];
    assert_eq!(set["packages"][0]["version"], "2.2-r0", "{v}");
    assert_eq!(set["packages"][1]["name"], "libtwo", "{v}");
    mdm_api::app_updates::run_engine(&lab.state, Utc::now())
        .await
        .unwrap();
    assert_eq!(&lab.held(&g).await["mdm"]["package_sets"][0], set);
}
