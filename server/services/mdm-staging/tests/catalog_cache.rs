// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Offline search cache end to end (PLAN.md, "Upstream updates", offline search cache): a
//! Chocolatey-style NuGet v2 feed and a winget feed with a source index are added → staging
//! copies both catalogs (metadata only) → the package browser and the allow-list box find
//! packages by any part of their name, their tags, or a near miss, without asking the feed →
//! an unchanged catalog isn't rewritten, a refresh request is honoured, and the
//! `updates.catalog_cache` setting turns it off. Needs `DATABASE_URL`.

use axum::{
    body::Body,
    extract::Query,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use chrono::Utc;
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashMap;
use std::time::Duration;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const MSIX: &[u8] = include_bytes!("../../../crates/mdm-feeds/tests/fixtures/winget/source2.msix");

fn entry(id: &str, version: &str, title: &str, summary: &str, tags: &str) -> String {
    format!(
        r#"<entry><title type="text">{id}</title><summary type="text">{summary}</summary>
<m:properties><d:Id>{id}</d:Id><d:Version>{version}</d:Version><d:Title>{title}</d:Title>
<d:Tags>{tags}</d:Tags></m:properties></entry>"#
    )
}

async fn packages(Query(q): Query<HashMap<String, String>>) -> impl IntoResponse {
    let entries = if q.contains_key("$skiptoken") {
        vec![entry(
            "nanazip",
            "6.0.0",
            "NanaZip",
            "A 7-Zip derivative",
            "archiver",
        )]
    } else {
        vec![
            entry(
                "7zip",
                "25.1.0",
                "7-Zip",
                "File archiver",
                "zip compression",
            ),
            entry(
                "notepadplusplus",
                "8.8.1",
                "Notepad++",
                "Text editor",
                "editor",
            ),
        ]
    };
    let next = if q.contains_key("$skiptoken") {
        String::new()
    } else {
        r#"<link rel="next" href="Packages?$filter=IsLatestVersion&amp;$skiptoken='2','np'"/>"#
            .into()
    };
    (
        [("content-type", "application/atom+xml")],
        format!(
            r#"<feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">{next}{}</feed>"#,
            entries.concat()
        ),
    )
}

async fn serve() -> String {
    let app = Router::new()
        .route("/choco/api/v2/Packages()", get(packages))
        .route("/choco/api/v2/Packages", get(packages))
        .route("/winget/source2.msix", get(|| async { MSIX.to_vec() }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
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

fn ids(v: &Value, key: &str) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| p[key].as_str().unwrap_or_default().to_string())
        .collect()
}

fn limits() -> mdm_feeds::catalog::Limits {
    mdm_feeds::catalog::Limits {
        page_delay: Duration::from_millis(1),
        max_packages: 10_000,
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn catalogs_are_cached_and_searched_offline(pool: PgPool) {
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
    let base = serve().await;
    let (s, choco) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "choco", "kind": "nuget_v2", "url": format!("{base}/choco/api/v2/")})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{choco}");
    let choco_id = choco["id"].as_str().unwrap().to_string();
    let (s, winget) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(
            json!({"name": "winget", "kind": "winget_github", "url": format!("{base}/winget"),
                    "options": {"index_url": format!("{base}/winget/source2.msix")}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{winget}");
    let winget_id = winget["id"].as_str().unwrap().to_string();

    // Turned off: nothing is read.
    let (s, v) = admin(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"updates.catalog_cache": false}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        staging
            .refresh_catalogs(Utc::now(), limits())
            .await
            .unwrap(),
        0
    );
    admin(
        &app,
        Method::PATCH,
        "/api/v1/settings",
        Some(json!({"values": {"updates.catalog_cache": true}})),
    )
    .await;

    // Both catalogs copied; the apt-only index refresh leaves them alone.
    assert_eq!(staging.refresh_indexes(Utc::now()).await.unwrap(), 0);
    assert_eq!(
        staging
            .refresh_catalogs(Utc::now(), limits())
            .await
            .unwrap(),
        2
    );
    let (s, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{choco_id}/packages"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(page["total"], 3);
    assert_eq!(page["index"]["packages"], 3);
    assert_eq!(page["index"]["signed"], false);
    let (_, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{winget_id}/packages"),
        None,
    )
    .await;
    assert_eq!(page["total"], 600);

    // Substring: "zip" finds 7-Zip and NanaZip on both feeds; prefix and exact matches first.
    let (_, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{choco_id}/packages?q=zip"),
        None,
    )
    .await;
    assert_eq!(ids(&page["packages"], "id"), ["7zip", "nanazip"], "{page}");
    let (_, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{winget_id}/packages?q=nanazip"),
        None,
    )
    .await;
    assert_eq!(page["packages"][0]["id"], "M2Team.NanaZip", "{page}");
    // Tags: "archiver" finds both.
    let (_, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{choco_id}/packages?q=archiver"),
        None,
    )
    .await;
    assert_eq!(page["total"], 2, "{page}");
    // Near miss: "nanzip" (a letter missing) still finds NanaZip.
    let (_, page) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-feeds/{choco_id}/packages?q=nanzip"),
        None,
    )
    .await;
    assert_eq!(ids(&page["packages"], "id"), ["nanazip"], "{page}");

    // The allow-list box: substring and near misses from both catalogs, without a feed call.
    let (s, sug) = admin(&app, Method::GET, "/api/v1/app-updates/suggest?q=zip", None).await;
    assert_eq!(s, StatusCode::OK, "{sug}");
    let names = ids(&sug, "package_id");
    for want in ["7zip", "nanazip", "7zip.7zip", "M2Team.NanaZip"] {
        assert!(names.iter().any(|n| n == want), "{want} missing: {sug}");
    }
    assert!(sug.as_array().unwrap().iter().all(|s| s["kind"] == "index"));
    let (_, sug) = admin(
        &app,
        Method::GET,
        "/api/v1/app-updates/suggest?q=nanzip",
        None,
    )
    .await;
    let names = ids(&sug, "package_id");
    assert!(names.iter().any(|n| n == "M2Team.NanaZip"), "{sug}");
    assert!(names.iter().any(|n| n == "nanazip"), "{sug}");
    // A feed's filter box: only that feed's packages.
    let (_, sug) = admin(
        &app,
        Method::GET,
        &format!("/api/v1/app-updates/suggest?q=zip&feed_id={choco_id}"),
        None,
    )
    .await;
    assert_eq!(ids(&sug, "package_id"), ["7zip", "nanazip"], "{sug}");

    // Unchanged catalogs are not due again, and not rewritten when asked for.
    assert_eq!(
        staging
            .refresh_catalogs(Utc::now(), limits())
            .await
            .unwrap(),
        0
    );
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-feeds/{choco_id}/refresh"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let before = mdm_db::feed_packages::state(&pool, DEFAULT_TENANT_ID, choco_id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        staging
            .refresh_catalogs(Utc::now(), limits())
            .await
            .unwrap(),
        0
    );
    let after = mdm_db::feed_packages::state(&pool, DEFAULT_TENANT_ID, choco_id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(after.refreshed_at > before.refreshed_at);
    // A day later they are read again (still unchanged).
    assert_eq!(
        staging
            .refresh_catalogs(Utc::now() + chrono::Duration::hours(25), limits())
            .await
            .unwrap(),
        0
    );
    // Presets: every one is accepted as a feed, keys and all (nothing is read until staging runs).
    let (s, presets) = admin(&app, Method::GET, "/api/v1/app-feeds/presets", None).await;
    assert_eq!(s, StatusCode::OK, "{presets}");
    let presets = presets.as_array().unwrap().clone();
    assert!(presets.len() >= 25);
    let deb = presets.iter().find(|p| p["id"] == "debian-12").unwrap();
    assert!(deb["options"]["signed_by"]
        .as_str()
        .unwrap()
        .contains("BEGIN PGP PUBLIC KEY BLOCK"));
    for p in &presets {
        let (s, v) = admin(
            &app,
            Method::POST,
            "/api/v1/app-feeds",
            Some(json!({"name": p["name"], "kind": p["kind"], "url": p["url"], "options": p["options"], "enabled": false})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{}: {v}", p["id"]);
    }
    // A NuGet v3 feed has no catalog: refreshing it is refused.
    let (_, v3) = admin(
        &app,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "v3", "kind": "nuget_v3", "url": format!("{base}/v3/index.json")})),
    )
    .await;
    let (s, _) = admin(
        &app,
        Method::POST,
        &format!("/api/v1/app-feeds/{}/refresh", v3["id"].as_str().unwrap()),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let _ = std::fs::remove_dir_all(&content);
}
