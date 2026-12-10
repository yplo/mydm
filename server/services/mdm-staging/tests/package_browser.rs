// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Package browser end to end (PLAN.md, "Upstream updates", package browser and apt sources):
//! an apt repository (the signed fixture from mdm-feeds, served locally) is added as a feed →
//! staging reads its index → the console lists and suggests its packages → packages picked from
//! several feeds are imported as tracked apps (blocklist applied) → staging converts the .deb,
//! checked by the SHA-256 the signed index gives → a feed whose key doesn't match is refused.
//! Needs `DATABASE_URL`; each test gets a fresh database.

mod common;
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

fn key(name: &str) -> String {
    std::fs::read_to_string(format!("{FIXTURE}/{name}")).unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn apt_feed_browse_import_and_convert(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let content = std::env::temp_dir().join(format!("mdm-staging-test-{}", uuid::Uuid::now_v7()));
    let state = mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
        .with_content(mdm_content::ContentStore::new(&content));
    let app = mdm_api::router(state);
    let staging = mdm_staging::Staging {
        // As the restricted role mdm-staging --db-grants sets up.
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    };
    let url = serve_repo().await;

    // An apt feed needs the repository's key (or `trusted`), and a valid suite.
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "nokey", "kind": "apt", "url": url,
                    "options": {"suite": "stable", "components": ["main"]}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("signed_by"), "{v}");
    let (s, apt) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "test repo", "kind": "apt", "url": url,
                    "options": {"suite": "stable", "components": ["main"], "architecture": "amd64",
                                "signed_by": key("key.asc")}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{apt}");
    let apt_id = apt["id"].as_str().unwrap().to_string();
    let (_, wrong) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "wrong key", "kind": "apt", "url": url,
                    "options": {"suite": "stable", "components": ["main"], "signed_by": key("other.asc")}})),
    )
    .await;
    let wrong_id = wrong["id"].as_str().unwrap().to_string();

    // Staging reads both indexes: the signed one is stored, the other is refused.
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 1);
    let (s, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{apt_id}/packages?q=hel"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 1);
    assert_eq!(page["packages"][0]["id"], "hello");
    assert_eq!(page["packages"][0]["latest_version"], "1.0-1");
    assert_eq!(page["index"]["signed"], true);
    assert_eq!(page["index"]["packages"], 1);
    // The fixture's package has no section or tags: it falls under "none", and the category
    // filter combines with the search.
    assert!(page["packages"][0]["category"].is_null(), "{page}");
    assert_eq!(
        page["categories"],
        json!([{"category": "none", "count": 1}])
    );
    for (category, total) in [("none", 1), ("games", 0)] {
        let (s, page) = admin(
            &app,
            Method::GET,
            &format!("/api/v1/app-feeds/{apt_id}/packages?q=hel&category={category}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{page}");
        assert_eq!(page["total"], total, "{category}: {page}");
    }
    let (s, _) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{apt_id}/packages?category=apps"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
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
            .contains("not signed by a configured key"),
        "{page}"
    );
    // The feed list carries each feed's list state (docs/design/app-lifecycle-and-internal-
    // app-store.md, "Feed refresh"): the count, and no refresh running.
    let feed_of = |feeds: &Value, id: &str| -> Value {
        feeds
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id)
            .unwrap_or_else(|| panic!("{feeds}"))
            .clone()
    };
    let (_, feeds) = admin(&app, Method::GET, "/api/v1/app-feeds", None).await;
    let f = feed_of(&feeds, &apt_id);
    assert_eq!(f["refreshable"], true, "{f}");
    assert_eq!(f["index"]["packages"], 1, "{f}");
    assert!(
        f["index"]["started_at"].is_null() && f["index"]["progress"].is_null(),
        "{f}"
    );
    assert!(feed_of(&feeds, &wrong_id)["index"]["error"].is_string());
    // Every feed's packages at once (All feeds), each naming its feed.
    let (s, all) = admin(&app, Method::GET, "/api/v1/feed-packages?q=hel", None).await;
    assert_eq!(s, StatusCode::OK, "{all}");
    assert_eq!(all["total"], 1, "{all}");
    assert_eq!(all["packages"][0]["feed_id"], apt_id.as_str());
    assert_eq!(all["packages"][0]["feed_name"], "test repo");
    assert_eq!(all["packages"][0]["feed_kind"], "apt");
    assert!(all["packages"][0]["tracked"].is_null(), "{all}");
    // Progress is recorded while a read runs and cleared when it ends.
    mdm_db::feed_packages::start(&pool, DEFAULT_TENANT_ID, apt_id.parse().unwrap())
        .await
        .unwrap();
    mdm_db::feed_packages::set_progress(
        &pool,
        DEFAULT_TENANT_ID,
        apt_id.parse().unwrap(),
        &json!({"phase": "download", "bytes": 10, "expected": 20}),
    )
    .await
    .unwrap();
    let (_, feeds) = admin(&app, Method::GET, "/api/v1/app-feeds", None).await;
    let f = feed_of(&feeds, &apt_id);
    assert!(f["index"]["started_at"].is_string(), "{f}");
    assert_eq!(f["index"]["progress"]["bytes"], 10, "{f}");

    // Nothing is due again until an admin asks; the unchanged Release is not stored again.
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 0);
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-feeds/{apt_id}/refresh"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (_, feeds) = admin(&app, Method::GET, "/api/v1/app-feeds", None).await;
    let f = feed_of(&feeds, &apt_id);
    assert!(f["index"]["requested_at"].is_string(), "{f}");
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 0);
    // An unchanged list ends the refresh too: nothing left queued or running.
    let (_, feeds) = admin(&app, Method::GET, "/api/v1/app-feeds", None).await;
    let i = feed_of(&feeds, &apt_id)["index"].clone();
    assert!(i["started_at"].is_null() && i["progress"].is_null(), "{i}");
    assert!(
        i["refreshed_at"].as_str().unwrap() >= i["requested_at"].as_str().unwrap(),
        "{i}"
    );
    assert_eq!(i["packages"], 1, "{i}");
    // A paused feed isn't refreshed; a search-only feed has nothing to refresh.
    let (s, _) = admin(
        &app,
        Method::PATCH,
        &format!("/api/v1/app-feeds/{apt_id}"),
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-feeds/{apt_id}/refresh"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    admin(
        &app,
        Method::PATCH,
        &format!("/api/v1/app-feeds/{apt_id}"),
        Some(json!({"enabled": true})),
    )
    .await;

    // The browser asks staging for a page of one feed (here the apt feed, from its index).
    let (s, l) = admin(
        &app,
        Method::POST,
        "/api/v1/installed-apps/lookups",
        Some(json!({"feed_id": apt_id})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{l}");
    staging.run_lookups().await.unwrap();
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
    assert_eq!(l["results"]["packages"][0]["id"], "hello");
    assert_eq!(l["skip"], 0);

    // Allow-list box: names as the admin types.
    let (s, sug) = admin(&app, Method::GET, "/api/v1/app-updates/suggest?q=he", None).await;
    assert_eq!(s, StatusCode::OK, "{sug}");
    assert!(sug
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["kind"] == "index" && x["package_id"] == "hello"));

    // Import packages picked from the browser, from two feeds; the blocklist still applies.
    admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/blocklist",
        Some(json!({"pattern": "evil*", "feed_id": apt_id})),
    )
    .await;
    let (s, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources/import",
        Some(json!({"packages": [
            {"feed_id": apt_id, "package_id": "hello", "name": "Hello"},
            {"feed_id": apt_id, "package_id": "evil-tool"},
            {"feed_id": wrong_id, "package_id": "hello"},
            {"feed_id": apt_id, "package_id": "hello"},
        ], "track": {"approval": "manual"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r: Vec<&str> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["result"].as_str().unwrap())
        .collect();
    assert_eq!(r, ["added", "blocked", "added", "exists"]);
    // A pasted list from `apt list` output: "name/suite version arch".
    let (_, v) = admin(
        &app,
        Method::POST,
        "/api/v1/app-updates/sources/import",
        Some(json!({"feed_id": apt_id, "text": "hello/stable 1.0-1 amd64 [installed]\n"})),
    )
    .await;
    assert_eq!(v["results"][0]["result"], "exists", "{v}");
    let (_, sources) = admin(&app, Method::GET, "/api/v1/app-updates/sources", None).await;
    let src_id = sources
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["feed_id"] == apt_id.as_str())
        .map(|s| s["id"].as_str().unwrap().to_string())
        .unwrap();
    let (_, src) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/sources/{src_id}"),
        None,
    )
    .await;
    assert_eq!(src["source"]["name"], "Hello", "{src}");
    // The catalog app is a Linux app.
    let (_, apps) = admin(&app, Method::GET, "/api/v1/apps", None).await;
    assert!(
        apps.as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "Hello" && a["platform"] == "linux"),
        "{apps}"
    );

    // Staging records the newest version as the baseline and converts the .deb.
    let sum = staging.poll_due(Utc::now()).await.unwrap();
    assert!(sum.converted >= 1, "{sum:?}");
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
        .find(|v| v["version"] == "1.0-1")
        .unwrap_or_else(|| panic!("{src}"))
        .clone();
    let deb = std::fs::read(format!("{FIXTURE}/pool/main/h/hello_1.0-1_amd64.deb")).unwrap();
    let want = hex::encode(sha2::Sha256::digest(&deb));
    assert_eq!(v["setting"]["format"], "deb", "{v}");
    assert_eq!(v["setting"]["package_name"], "hello");
    assert_eq!(v["setting"]["version"], "1.0-1");
    assert_eq!(v["setting"]["mdm"]["sha256"], want.as_str());
    assert_eq!(v["review"], json!([]), "{v}");
    let _ = std::fs::remove_dir_all(&content);
}
