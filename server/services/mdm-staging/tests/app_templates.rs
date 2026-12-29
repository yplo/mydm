// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Application templates end to end (PLAN.md, "Application templates (pre-approved app
//! bundles)"): a template is applied to a device group with an apt feed (the signed fixture from
//! mdm-feeds, served locally) → the dry run says what would happen and changes nothing → applying
//! tracks the package with automatic approval, reports what the feeds can't supply, skips preview
//! apps and links the copy a device already has → nothing is offered before a version is approved
//! → after staging converts it and the quarantine passes, the engine adds it to the template's
//! policy as `desktop.store_app@1` and assigns the policy to the group → applying again changes
//! nothing. Needs `DATABASE_URL`; each test gets a fresh database.

mod common;
use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    Router,
};
use chrono::{Duration, Utc};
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
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::Arc;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures/apt"
);

type Files = Arc<HashMap<String, Vec<u8>>>;

async fn file(State(files): State<Files>, uri: axum::http::Uri) -> impl IntoResponse {
    match files.get(uri.path()) {
        Some(b) => (StatusCode::OK, b.clone()),
        None => (StatusCode::NOT_FOUND, vec![]),
    }
}

async fn serve_repo() -> String {
    let mut files = HashMap::new();
    for p in [
        "dists/stable/InRelease",
        "dists/stable/Release",
        "dists/stable/Release.gpg",
        "dists/stable/main/binary-amd64/Packages",
        "dists/stable/main/binary-amd64/Packages.gz",
        "pool/main/h/hello_1.0-1_amd64.deb",
    ] {
        files.insert(
            format!("/repo/{p}"),
            std::fs::read(format!("{FIXTURE}/{p}")).unwrap(),
        );
    }
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = Router::new().fallback(file).with_state(Arc::new(files));
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("{base}/repo")
}

async fn admin(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req
            .header(header::CONTENT_LENGTH, "0")
            .body(Body::empty())
            .unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let s = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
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
    let (_, k) = admin(
        app,
        Method::POST,
        "/api/v1/keys",
        Some(json!({"role": "policy"})),
    )
    .await;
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
    let (s, v) = admin(
        app,
        Method::POST,
        &format!("/api/v1/keys/{}/activate", k["kid"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

fn template() -> mdm_api::app_templates::AppTemplate {
    serde_json::from_value(json!({
        "app_template_format": 1,
        "id": "test-tools",
        "name": "Test tools",
        "category": "development",
        "licensing": "open_source",
        "description": "Apps for the test.",
        "apps": [
            {"key": "hello", "name": "Hello (Linux: GNU Hello)", "homepage": "https://www.gnu.org/software/hello/",
             "licence": "GPL-3.0-or-later", "licence_kind": "open_source", "group": "Tools",
             "linux": {"apt": ["hello"], "dnf": ["hello"]}},
            {"key": "ghost", "name": "Ghost", "homepage": "https://example.org/",
             "licence": "MIT", "licence_kind": "open_source", "group": "Tools",
             "linux": {"apt": ["ghost-tool"]}},
            {"key": "winonly", "name": "Windows Tool", "homepage": "https://example.org/",
             "licence": "MIT", "licence_kind": "open_source", "group": "Tools",
             "windows": {"winget": "Example.WindowsTool"}},
            {"key": "preview", "name": "Preview Tool", "homepage": "https://example.org/",
             "licence": "MIT", "licence_kind": "open_source", "group": "Tools", "maturity": "alpha",
             "linux": {"apt": ["hello"]}}
        ]
    }))
    .unwrap()
}

fn outcome<'a>(v: &'a Value, key: &str, source: &str) -> &'a Value {
    v["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == key && r["source"] == source)
        .unwrap_or_else(|| panic!("no {key}/{source} in {v}"))
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn template_tracks_links_and_offers_apps(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content))
        .with_app_templates(vec![template()]);
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };

    // The catalogue lists the template with its counts; the full template has every app.
    let (s, list) = admin(&app, Method::GET, "/api/v1/app-templates", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list[0]["id"], "test-tools");
    assert_eq!(
        (list[0]["apps"].as_u64(), list[0]["preview"].as_u64()),
        (Some(4), Some(1))
    );
    let (s, t) = admin(&app, Method::GET, "/api/v1/app-templates/test-tools", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        t["apps"][0]["homepage"],
        "https://www.gnu.org/software/hello/"
    );
    let (s, _) = admin(&app, Method::GET, "/api/v1/app-templates/nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // An apt feed (indexed by staging); no winget or rpm feed.
    let url = serve_repo().await;
    let (s, feed) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "test repo", "kind": "apt", "url": url,
                    "options": {"suite": "stable", "components": ["main"], "architecture": "amd64",
                                "signed_by": std::fs::read_to_string(format!("{FIXTURE}/key.asc")).unwrap()}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{feed}");
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 1);

    // A group whose Linux PC already has hello installed.
    let (s, g) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Developers"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let gid = g["id"].as_str().unwrap().to_string();
    let pc = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, status, hostname, device_group_id) VALUES ($1, $2, 'linux', 'active', 'dev1', $3::uuid)")
        .bind(pc).bind(DEFAULT_TENANT_ID).bind(&gid).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO device_apps (device_id, app_key, name, version, source, first_seen, last_seen) VALUES ($1, 'deb:hello', 'hello', '0.9', 'os', now(), now())")
        .bind(pc).execute(&pool).await.unwrap();

    // Unknown apps and a missing group are refused.
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/app-templates/test-tools/apply",
        Some(json!({"group_id": gid, "apps": ["nope"]})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = admin(
        &app,
        Method::POST,
        "/api/v1/app-templates/test-tools/apply",
        Some(json!({"group_id": uuid::Uuid::now_v7()})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Dry run: what would happen, nothing changed.
    let (s, dry) = admin(
        &app,
        Method::POST,
        "/api/v1/app-templates/test-tools/apply",
        Some(json!({"group_id": gid, "dry_run": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{dry}");
    assert_eq!(outcome(&dry, "hello", "apt")["result"], "added");
    assert_eq!(outcome(&dry, "hello", "apt")["installed_linked"], 1);
    assert_eq!(dry["policy_id"], Value::Null);
    let (_, sources) = admin(&app, Method::GET, "/api/v1/app-updates/sources", None).await;
    assert_eq!(sources.as_array().unwrap().len(), 0);

    // Apply: hello tracked (automatic approval, its Linux name), the missing package and the
    // Windows app reported, the preview app left out, the installed copy linked.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-templates/test-tools/apply",
        Some(json!({"group_id": gid})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let hello = outcome(&v, "hello", "apt");
    assert_eq!(
        (hello["result"].as_str(), hello["checked"].as_bool()),
        (Some("added"), Some(true)),
        "{v}"
    );
    assert_eq!(outcome(&v, "hello", "dnf")["result"], "no_feed");
    assert_eq!(outcome(&v, "ghost", "apt")["result"], "not_in_feed");
    assert_eq!(outcome(&v, "winonly", "winget")["result"], "no_feed");
    assert!(
        !v["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["key"] == "preview"),
        "{v}"
    );
    assert_eq!(v["linked"], 1);
    assert_eq!(v["offered"], 0);
    let pid = v["policy_id"].as_str().unwrap().to_string();
    let sid = hello["source_id"].as_str().unwrap().to_string();
    let (_, src) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{sid}"),
        None,
    )
    .await;
    assert_eq!(src["source"]["name"], "GNU Hello", "{src}");
    assert_eq!(src["source"]["approval"], "automatic");
    let (_, links) = admin(&app, Method::GET, "/api/v1/installed-apps/links", None).await;
    assert!(
        links
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["app_key"] == "deb:hello" && l["source_id"] == sid.as_str()),
        "{links}"
    );
    let (_, items) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/app-templates"),
        None,
    )
    .await;
    assert_eq!(items[0]["status"], "waiting", "{items}");
    let (_, pol) = admin(&app, Method::GET, &format!("/api/v1/policies/{pid}"), None).await;
    assert_eq!(pol["name"], "Apps: Test tools (Developers)", "{pol}");
    assert_eq!(
        pol["versions"].as_array().unwrap().len(),
        0,
        "nothing offered before approval"
    );

    // Staging converts the current version; it waits out the quarantine, is approved by the
    // engine and offered in the group's App Store through the template's policy.
    let now = Utc::now();
    staging.poll_due(now).await.unwrap();
    let sum = mdm_api::app_updates::run_engine(&state, now).await.unwrap();
    assert_eq!(sum.template_apps_offered, 0, "still in quarantine");
    let later = now + Duration::days(60);
    let sum = mdm_api::app_updates::run_engine(&state, later)
        .await
        .unwrap();
    assert_eq!(sum.approved, 1, "{sum:?}");
    assert_eq!(sum.template_apps_offered, 1, "{sum:?}");
    let (_, a) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/policies"),
        None,
    )
    .await;
    let asg = a["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["policy_id"] == pid.as_str())
        .unwrap_or_else(|| panic!("{a}"))
        .clone();
    assert_eq!(asg["version"], 1);
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/1"),
        None,
    )
    .await;
    let p: PolicyVersion = serde_json::from_value(pv["policy"].clone()).unwrap();
    let store = p
        .settings
        .iter()
        .find(|s| s.setting_type == "desktop.store_app@1")
        .unwrap();
    assert_eq!(store.id, "tpl-hello");
    assert_eq!(store.value["format"], "deb", "{}", store.value);
    assert_eq!(store.value["package_name"], "hello");
    // Filed in the store under the template's category, in words the stores' icons map.
    assert_eq!(store.value["category"], "Development", "{}", store.value);
    let (_, items) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/device-groups/{gid}/app-templates"),
        None,
    )
    .await;
    assert_eq!(items[0]["status"], "offered", "{items}");
    // Another pass offers nothing again.
    let sum = mdm_api::app_updates::run_engine(&state, later)
        .await
        .unwrap();
    assert_eq!(sum.template_apps_offered, 0);

    // Applying again: already tracked, same policy, no second copy, nothing re-offered.
    let (s, again) = admin(
        &app,
        Method::POST,
        "/api/v1/app-templates/test-tools/apply",
        Some(json!({"group_id": gid})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{again}");
    assert_eq!(outcome(&again, "hello", "apt")["result"], "already_tracked");
    assert_eq!(again["policy_id"], pid.as_str());
    assert_eq!(again["linked"], 0);
    let (_, sources) = admin(&app, Method::GET, "/api/v1/app-updates/sources", None).await;
    assert_eq!(sources.as_array().unwrap().len(), 1);

    // The preview app is opt-in: asked for by key, it comes from the same tracked package.
    let (_, pre) = admin(
        &app,
        Method::POST,
        "/api/v1/app-templates/test-tools/apply",
        Some(json!({"group_id": gid, "apps": ["preview"]})),
    )
    .await;
    assert_eq!(
        outcome(&pre, "preview", "apt")["result"],
        "already_tracked",
        "{pre}"
    );

    // The audit log says who applied what.
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'app_template.applied'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 3);
    let _ = std::fs::remove_dir_all(&content);
}

/// A runtime template (docs/design/runtime-templates.md): each line of a package is a tracked app
/// of its own with its ceiling, and once approved it is installed (`desktop.runtime@1`), not
/// offered in the App Store.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn runtime_template_installs_each_line(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let entry = |key: &str, more: Value| {
        let mut r = json!({"key": key, "name": format!("Runtime {key}"), "source": "apt", "package": "hello",
            "runtime": {"runtime": "dotnet", "arch": "x64", "pc_architectures": ["x86_64"],
                        "os": [{"id": "ubuntu", "min_version": "24.04", "max_version": "24.04"}]}});
        r.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        r
    };
    let template = serde_json::from_value(json!({
        "app_template_format": 1, "id": "test-runtimes", "name": "Test runtimes",
        "category": "runtimes", "licensing": "freeware", "description": "Runtimes for the test.",
        "apps": [{"key": "rt", "name": "Runtime", "homepage": "https://example.org/",
            "licence": "MIT", "licence_kind": "open_source", "group": "Runtimes",
            "runtimes": [
                entry("rt-new", json!({})),
                entry("rt-line", json!({"variant": "line-1", "prefs": {"version_below": "2"}})),
                entry("rt-old", json!({"variant": "line-0", "prefs": {"version_below": "0.5"}})),
                entry("rt-elsewhere", json!({"feeds": ["ubuntu-24.04"]})),
            ]}]
    }))
    .unwrap();
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content))
        .with_app_templates(vec![template]);
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let (_, list) = admin(&app, Method::GET, "/api/v1/app-templates", None).await;
    assert_eq!(
        (&list[0]["installs"], &list[0]["linux"], &list[0]["windows"]),
        (&json!(true), &json!(1), &json!(0))
    );
    let url = serve_repo().await;
    let (s, feed) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "test repo", "kind": "apt", "url": url,
                    "options": {"suite": "stable", "components": ["main"], "architecture": "amd64",
                                "signed_by": std::fs::read_to_string(format!("{FIXTURE}/key.asc")).unwrap()}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{feed}");
    staging.refresh_indexes(Utc::now()).await.unwrap();
    let (_, g) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Servers"})),
    )
    .await;
    let body = json!({"group_id": g["id"], "quarantine_days": 0, "min_watch_hours": 0});
    let uri = "/api/v1/app-templates/test-runtimes/apply";
    let (s, v) = admin(&app, Method::POST, uri, Some(body.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let results: Vec<_> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["result"].as_str().unwrap())
        .collect();
    assert_eq!(results, ["added", "added", "added", "no_feed"], "{v}");
    assert!(
        v["results"][3]["error"]
            .as_str()
            .unwrap()
            .contains("Ubuntu 24.04"),
        "the missing feed is named: {v}"
    );
    let (_, again) = admin(&app, Method::POST, uri, Some(body)).await;
    assert_eq!(again["outcomes"]["already_tracked"], 3, "{again}");

    let now = Utc::now();
    staging.poll_due(now).await.unwrap();
    mdm_api::app_updates::run_engine(&state, now + Duration::days(2))
        .await
        .unwrap();
    let pid = v["policy_id"].as_str().unwrap();
    let (_, pol) = admin(&app, Method::GET, &format!("/api/v1/policies/{pid}"), None).await;
    let newest = pol["versions"].as_array().unwrap().len();
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/{newest}"),
        None,
    )
    .await;
    let p: PolicyVersion = serde_json::from_value(pv["policy"].clone()).unwrap();
    let mut ids: Vec<_> = p.settings.iter().map(|s| s.id.as_str()).collect();
    ids.sort();
    assert_eq!(
        ids,
        ["tpl-rt-line", "tpl-rt-new"],
        "the fixture's 1.0-1 is above the ceiling of rt-old"
    );
    for s in &p.settings {
        assert_eq!(s.setting_type, "desktop.runtime@1");
        assert_eq!(s.value["runtime"], "dotnet");
        assert_eq!(s.value["os"][0]["id"], "ubuntu");
        assert_eq!(s.value["package_name"], "hello");
        assert!(s.value["mdm"]["sha256"].is_string() && s.value.get("action").is_none());
    }
    let _ = std::fs::remove_dir_all(&content);
}

/// A template of the admin's own (docs/design/application-templates-pre-approved-app-bundles.md,
/// "Build spec: own templates"): made, checked, exported, imported, changed and deleted; applied
/// like a built-in one; and what a group got stays as it was applied, whatever happens to the
/// template afterwards.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn own_templates_apply_and_groups_keep_what_they_got(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_kek(Kek::parse(&Kek::generate_spec("kek-1")).unwrap())
        .with_content(mdm_content::ContentStore::new(&content))
        .with_app_templates(vec![template()]);
    let app = mdm_api::router(state.clone());
    signing_ready(&app).await;
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let url = serve_repo().await;
    let (s, feed) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "test repo", "kind": "apt", "url": url,
                    "options": {"suite": "stable", "components": ["main"], "architecture": "amd64",
                                "signed_by": std::fs::read_to_string(format!("{FIXTURE}/key.asc")).unwrap()}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{feed}");
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 1);
    let (_, g) = admin(
        &app,
        Method::POST,
        "/api/v1/device-groups",
        Some(json!({"name": "Finance"})),
    )
    .await;
    let gid = g["id"].as_str().unwrap().to_string();
    const ALL: &str = "/api/v1/app-templates";
    const OURS: &str = "/api/v1/app-templates/own-our-tools";

    // Making one: its name must be free and its feeds known.
    let mut t = json!({
        "app_template_format": 1, "name": "Our tools", "category": "development",
        "licensing": "other", "description": "",
        "apps": [{"key": "hello", "name": "Hello", "homepage": "", "licence": "",
                  "licence_kind": "other", "group": "", "feeds": ["test repo"],
                  "linux": {"apt": ["hello"]}}]
    });
    let (s, made) = admin(&app, Method::POST, ALL, Some(t.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{made}");
    assert_eq!(
        (made["id"].as_str(), made["own"].as_bool()),
        (Some("own-our-tools"), Some(true))
    );
    assert_eq!(made["revision"], 1);
    let (_, list) = admin(&app, Method::GET, ALL, None).await;
    assert_eq!(
        (list[0]["own"].as_bool(), list[1]["own"].as_bool()),
        (Some(false), Some(true)),
        "{list}"
    );
    for (name, feed, want) in [
        ("OUR tools", "test repo", StatusCode::CONFLICT),
        ("Test tools", "test repo", StatusCode::CONFLICT),
        ("More", "https://packages.example/", StatusCode::BAD_REQUEST),
        ("More", "another repo", StatusCode::BAD_REQUEST),
    ] {
        let mut x = t.clone();
        x["name"] = json!(name);
        x["apps"][0]["feeds"] = json!([feed]);
        for uri in [ALL.to_string(), format!("{ALL}/import")] {
            let (s, v) = admin(&app, Method::POST, &uri, Some(x.clone())).await;
            assert_eq!(s, want, "{uri} {name} {feed}: {v}");
        }
    }

    // A built-in one can only be copied.
    let builtin = format!("{ALL}/test-tools");
    let (s, _) = admin(&app, Method::PUT, &builtin, Some(t.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = admin(&app, Method::DELETE, &builtin, None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let draft = format!("{ALL}/draft");
    let (s, copy) = admin(
        &app,
        Method::POST,
        &draft,
        Some(json!({"template": "test-tools", "name": "Copy"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{copy}");
    let (s, v) = admin(&app, Method::POST, ALL, Some(copy["template"].clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        (v["id"].as_str(), v["apps"].as_u64()),
        (Some("own-copy"), Some(4))
    );

    // Exported and imported again: another template; unknown fields are named, not kept.
    let (_, mut file) = admin(&app, Method::GET, OURS, None).await;
    assert_eq!(file["app_template_format"], 1);
    file["name"] = json!("From a file");
    file["apps"][0]["feed_url"] = json!("https://packages.example/");
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("{ALL}/import"),
        Some(file.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["template"]["id"], "own-from-a-file");
    assert_eq!(v["ignored"], json!(["apps[0].feed_url"]));
    file["app_template_format"] = json!(2);
    let (s, _) = admin(&app, Method::POST, &format!("{ALL}/import"), Some(file)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Applied like the built-in ones.
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("{OURS}/apply"),
        Some(json!({"group_id": gid})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(outcome(&v, "hello", "apt")["result"], "added");
    let pid = v["policy_id"].as_str().unwrap().to_string();

    // Changed: the group stays as it is, and the difference is shown.
    t["category"] = json!("games");
    t["apps"] = json!([{"key": "ghost", "name": "Ghost", "homepage": "", "licence": "",
                        "licence_kind": "other", "group": "", "linux": {"apt": ["ghost-tool"]}}]);
    for (revision, want) in [
        ("7", StatusCode::PRECONDITION_FAILED),
        ("1", StatusCode::OK),
    ] {
        let req = Request::builder()
            .method(Method::PUT)
            .uri(OURS)
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::IF_MATCH, format!("\"{revision}\""))
            .body(Body::from(t.to_string()))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), want);
    }
    let (s, d) = admin(&app, Method::GET, &format!("{OURS}/groups"), None).await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d[0]["group_name"], "Finance");
    assert_eq!(
        (d[0]["revision"].as_i64(), d[0]["current_revision"].as_i64()),
        (Some(1), Some(2))
    );
    assert_eq!(d[0]["added"], json!([{"key": "ghost", "name": "Ghost"}]));
    assert_eq!(d[0]["removed"], json!([{"key": "hello", "name": "Hello"}]));

    // Deleted: what waits is still offered, as the template was when it was applied.
    let (s, _) = admin(&app, Method::DELETE, OURS, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = admin(&app, Method::GET, OURS, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let now = Utc::now();
    staging.poll_due(now).await.unwrap();
    let sum = mdm_api::app_updates::run_engine(&state, now + Duration::days(60))
        .await
        .unwrap();
    assert_eq!(sum.template_apps_offered, 1, "{sum:?}");
    let (_, pv) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/policies/{pid}/versions/1"),
        None,
    )
    .await;
    let p: PolicyVersion = serde_json::from_value(pv["policy"].clone()).unwrap();
    assert_eq!(p.settings[0].id, "tpl-own-our-tools-hello");
    assert_eq!(p.settings[0].value["category"], "Development");

    // Its name is free again, its ID isn't: a new template never takes over the group.
    let (s, v) = admin(&app, Method::POST, ALL, Some(t)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["id"], "own-our-tools-2");

    // A draft of what the group's App Store offers; the built-in template knows the app.
    let (s, v) = admin(&app, Method::POST, &draft, Some(json!({"group_id": gid}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["skipped"], json!([]));
    let a = &v["template"]["apps"][0];
    assert_eq!(a["licence"], "GPL-3.0-or-later", "{v}");
    assert_eq!(a["linux"], json!({"apt": ["hello"]}));
    assert_eq!(a["feeds"], json!(["test repo"]));
    let (s, _) = admin(
        &app,
        Method::POST,
        &draft,
        Some(json!({"group_id": gid, "template": "test-tools"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT action FROM audit_log WHERE action LIKE 'app\\_template.%' ORDER BY action",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        actions,
        ["applied", "created", "deleted", "imported", "updated"]
            .map(|a| format!("app_template.{a}"))
    );
    let _ = std::fs::remove_dir_all(&content);
}
