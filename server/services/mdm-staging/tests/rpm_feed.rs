// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! RPM (yum/dnf) repositories as a feed end to end (PLAN.md, "Upstream updates", rpm sources):
//! the signed fixture repository from mdm-feeds, served locally, is added as a feed → staging
//! reads its package list once repomd.xml's signature checks out → the browser and the
//! allow-list box find its packages offline → a tracked package is converted into a
//! `desktop.applications@1` value with format `rpm`, checked by the SHA-256 the signed metadata
//! gives → a feed with the wrong key, or without one, is refused. Needs `DATABASE_URL`.

use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    Router,
};
use chrono::Utc;
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::Arc;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures/rpm"
);

type Files = Arc<HashMap<String, Vec<u8>>>;

/// Package lists handed out, by the repository's file map (its address in memory).
static LISTS_READ: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(vec![]);

async fn file(State(files): State<Files>, uri: axum::http::Uri) -> impl IntoResponse {
    if uri.path().contains("primary") {
        LISTS_READ
            .lock()
            .unwrap()
            .push(Arc::as_ptr(&files) as usize);
    }
    match files.get(uri.path()) {
        Some(b) => (StatusCode::OK, b.clone()),
        None => (StatusCode::NOT_FOUND, vec![]),
    }
}

async fn serve_repo() -> String {
    serve(true).await
}

/// The fixture repository, with or without `repomd.xml.asc` (a repository that signs only its
/// packages, as Fedora and EPEL do).
async fn serve(signed_list: bool) -> String {
    serve_counted(signed_list).await.0
}

/// [`serve`], and how often its package list was downloaded.
async fn serve_counted(signed_list: bool) -> (String, impl Fn() -> usize) {
    let primary = std::fs::read_to_string(format!("{FIXTURE}/primary_name.txt")).unwrap();
    let mut files = HashMap::new();
    for p in [
        "repodata/repomd.xml",
        "repodata/repomd.xml.asc",
        primary.trim(),
        "Packages/h/hello-1.0-1.el9.x86_64.rpm",
    ] {
        if p.ends_with(".asc") && !signed_list {
            continue;
        }
        files.insert(
            format!("/repo/{p}"),
            std::fs::read(format!("{FIXTURE}/{p}")).unwrap(),
        );
    }
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let files = Arc::new(files);
    let me = Arc::as_ptr(&files) as usize;
    let app = Router::new().fallback(file).with_state(files);
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let read = move || {
        LISTS_READ
            .lock()
            .unwrap()
            .iter()
            .filter(|r| **r == me)
            .count()
    };
    (format!("{base}/repo/"), read)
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

fn key(name: &str) -> String {
    std::fs::read_to_string(format!("{FIXTURE}/{name}")).unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn rpm_feed_browse_track_and_convert(pool: PgPool) {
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
    let url = serve_repo().await;

    // An rpm feed needs the repository's key (or `trusted`).
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "nokey", "kind": "rpm", "url": url})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("signed_by"), "{v}");
    let (s, feed) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "rocky test", "kind": "rpm", "url": url,
                    "options": {"architecture": "x86_64", "signed_by": key("key.asc")}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{feed}");
    let id = feed["id"].as_str().unwrap().to_string();
    let (_, wrong) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "wrong key", "kind": "rpm", "url": url,
                    "options": {"signed_by": key("other.asc")}})),
    )
    .await;
    let wrong_id = wrong["id"].as_str().unwrap().to_string();

    // Staging reads both: the signed one is stored (x86_64 and noarch only), the other refused.
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 1);
    let (s, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{id}/packages"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 2, "{page}");
    assert_eq!(page["index"]["signed"], true);
    let hello = page["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "hello")
        .unwrap()
        .clone();
    assert_eq!(hello["latest_version"], "1.0-1.el9");
    assert_eq!(hello["description"], "Prints a friendly greeting");
    assert_eq!(hello["section"], "GPL-3.0-or-later");
    let (_, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{wrong_id}/packages"),
        None,
    )
    .await;
    assert_eq!(page["total"], 0);
    assert!(
        page["index"]["error"]
            .as_str()
            .unwrap()
            .contains("repomd.xml is not signed by a configured key"),
        "{page}"
    );
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 0);

    // Search and suggestions from the stored list: substring and a near miss.
    let (_, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{id}/packages?q=zone"),
        None,
    )
    .await;
    assert_eq!(page["packages"][0]["id"], "tzdata", "{page}");
    let (_, sug) = admin(
        &app,
        Method::GET,
        "/api/v1/app-updates/suggest?q=helo",
        None,
    )
    .await;
    assert!(
        sug.as_array()
            .unwrap()
            .iter()
            .any(|x| x["package_id"] == "hello"),
        "{sug}"
    );

    // Track it and let staging convert the .rpm.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources/import",
        Some(
            json!({"packages": [{"feed_id": id, "package_id": "hello", "name": "Hello"}],
                    "track": {"approval": "manual"}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["results"][0]["result"], "added", "{v}");
    let sum = staging.poll_due(Utc::now()).await.unwrap();
    assert!(sum.converted >= 1, "{sum:?}");
    let (_, sources) = admin(&app, Method::GET, "/api/v1/app-updates/sources", None).await;
    let src_id = sources
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["feed_id"] == id.as_str())
        .map(|s| s["id"].as_str().unwrap().to_string())
        .unwrap();
    let (_, src) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{src_id}"),
        None,
    )
    .await;
    let v = src["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["version"] == "1.0-1.el9")
        .unwrap_or_else(|| panic!("{src}"))
        .clone();
    let rpm = std::fs::read(format!("{FIXTURE}/Packages/h/hello-1.0-1.el9.x86_64.rpm")).unwrap();
    assert_eq!(v["setting"]["format"], "rpm", "{v}");
    assert_eq!(v["setting"]["package_name"], "hello");
    assert_eq!(v["setting"]["version"], "1.0-1.el9");
    assert_eq!(
        v["setting"]["mdm"]["sha256"],
        hex::encode(sha2::Sha256::digest(&rpm)).as_str()
    );
    assert_eq!(v["review"], json!([]), "{v}");
    let (_, apps) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    assert!(
        apps.as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "Hello" && a["platform"] == "linux"),
        "{apps}"
    );
    let _ = std::fs::remove_dir_all(&content);
}

/// Fedora/EPEL style: no signature on `repomd.xml`, so the feed checks each package's own
/// signature (`package_signatures`): the package signed by the feed's key converts without review
/// notes; with another key the list is still read but the package lands in review.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn rpm_feed_with_package_signatures(pool: PgPool) {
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
    let url = serve(false).await;
    let mut ids = Vec::new();
    for (name, k, packages) in [
        ("list must be signed", "key.asc", false),
        ("epel like", "key.asc", true),
        ("epel wrong key", "other.asc", true),
    ] {
        let (s, feed) = admin(
            &app,
            Method::POST,
            "/api/v1/app-feeds",
            Some(json!({"name": name, "kind": "rpm", "url": url,
                        "options": {"signed_by": key(k), "package_signatures": packages}})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{feed}");
        ids.push(feed["id"].as_str().unwrap().to_string());
    }
    // package_signatures needs a key to check them with.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "no key", "kind": "rpm", "url": url,
                    "options": {"trusted": true, "package_signatures": true}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 2);
    let page = |id: String| {
        let app = app.clone();
        async move {
            admin(
                &app,
                Method::GET,
                &format!("/api/v1/app-feeds/{id}/packages"),
                None,
            )
            .await
            .1
        }
    };
    let refused = page(ids[0].clone()).await;
    assert_eq!(refused["total"], 0);
    assert!(
        refused["index"]["error"]
            .as_str()
            .unwrap()
            .contains("package_signatures"),
        "{refused}"
    );
    for id in &ids[1..] {
        let p = page(id.clone()).await;
        assert_eq!(p["total"], 2, "{p}");
        assert_eq!(p["index"]["signed"], false, "{p}");
    }

    for id in &ids[1..] {
        let (s, v) = admin(
            &app,
            Method::POST,
            "/api/v1/app-updates/sources/import",
            Some(
                json!({"packages": [{"feed_id": id, "package_id": "hello", "name": "Hello"}],
                        "track": {"approval": "manual"}}),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let sum = staging.poll_due(Utc::now()).await.unwrap();
    assert!(sum.converted >= 2, "{sum:?}");
    let (_, sources) = admin(&app, Method::GET, "/api/v1/app-updates/sources", None).await;
    let review_of = |feed: &str| {
        let src = sources
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["feed_id"] == feed)
            .map(|s| s["id"].as_str().unwrap().to_string())
            .unwrap();
        let app = app.clone();
        async move {
            let (_, src) = admin(
                &app,
                Method::GET,
                &format!("/api/v1/app-updates/sources/{src}"),
                None,
            )
            .await;
            src["versions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["version"] == "1.0-1.el9")
                .unwrap_or_else(|| panic!("{src}"))["review"]
                .clone()
        }
    };
    assert_eq!(review_of(&ids[1]).await, json!([]));
    let bad = review_of(&ids[2]).await;
    assert!(
        bad.to_string().contains(
            "package signature check failed: the package is not signed by a configured key"
        ),
        "{bad}"
    );
    let _ = std::fs::remove_dir_all(&content);
}

/// The package list of a feed nobody tracks an app of isn't held in memory, and an unchanged
/// repository still isn't downloaded again; once an app is tracked the list stays held.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_unchanged_list_is_downloaded_once(pool: PgPool) {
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
    let (url, lists_read) = serve_counted(true).await;
    let (s, feed) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "rocky test", "kind": "rpm", "url": url,
                    "options": {"architecture": "x86_64", "signed_by": key("key.asc")}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{feed}");
    let day = |n| Utc::now() + chrono::Duration::days(n);

    assert_eq!(staging.refresh_indexes(day(0)).await.unwrap(), 1);
    assert_eq!(lists_read(), 1);
    assert_eq!(staging.refresh_indexes(day(1)).await.unwrap(), 0);
    assert_eq!(lists_read(), 1, "unchanged: only repomd.xml is read");

    // A tracked app needs the packages: read once more, then held through the rounds after it.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources/import",
        Some(
            json!({"packages": [{"feed_id": feed["id"], "package_id": "hello", "name": "Hello"}],
                    "track": {"approval": "manual"}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sum = staging.poll_due(day(1)).await.unwrap();
    assert!(sum.converted >= 1, "{sum:?}");
    assert_eq!(lists_read(), 2);
    staging.release_memory().await.unwrap();
    assert_eq!(staging.refresh_indexes(day(2)).await.unwrap(), 0);
    let sum = staging.poll_due(day(2)).await.unwrap();
    assert_eq!((sum.sources, sum.errors), (1, 0), "{sum:?}");
    assert_eq!(lists_read(), 2);

    // The stored list is still whole.
    let (_, page) = admin(
        &app,
        Method::GET,
        &format!(
            "/api/v1/app-feeds/{}/packages",
            feed["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(page["total"], 2, "{page}");
    let _ = std::fs::remove_dir_all(&content);
}
