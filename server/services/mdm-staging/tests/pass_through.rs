// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Pass-through downloads end to end (PLAN.md, "Pass-through downloads (proxy instead of
//! storing)"): a mock upstream feed, staging's fetch endpoint and mdm-device's cache. Concurrent
//! requests share one upstream download, byte ranges come from the growing file, a changed
//! upstream file ends the stream and is marked `changed`, Store keeps a copy again, the
//! low-space switch has hysteresis and is audited, and the endpoint refuses a wrong key.

use axum::{
    body::Body,
    extract::State,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    Router,
};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_db::pass_through as pt;
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::PgPool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";
const KEY: &str = "fetch-key-0123456789abcdef0123456789abcdef";

#[derive(Clone)]
struct Upstream {
    body: Arc<Mutex<Vec<u8>>>,
    hits: Arc<AtomicUsize>,
}

async fn package(State(u): State<Upstream>) -> impl IntoResponse {
    u.hits.fetch_add(1, Ordering::SeqCst);
    // Slow enough that concurrent requests overlap.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    (StatusCode::OK, u.body.lock().unwrap().clone())
}

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(m)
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
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn read_all(
    pass: &Arc<mdm_device::pass_through::PassThrough>,
    sha: &str,
    size: u64,
    start: u64,
    len: u64,
) -> Result<Vec<u8>, String> {
    let src = pass
        .open(DEFAULT_TENANT_ID, sha, size, 1 << 30)
        .await
        .map_err(|e| e.to_string())?;
    let mut s = Box::pin(mdm_device::pass_through::stream(src, start, len));
    let mut out = vec![];
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn pass_through_streams_shares_checks_and_stores(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let root = std::env::temp_dir().join(format!("mdm-pass-{}", uuid::Uuid::now_v7()));
    let content = root.join("content");
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()])
            .with_content(mdm_content::ContentStore::new(&content)),
    );
    // The upstream feed.
    let bytes: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let sha = hex::encode(sha2::Sha256::digest(&bytes));
    let up = Upstream {
        body: Arc::new(Mutex::new(bytes.clone())),
        hits: Arc::new(AtomicUsize::new(0)),
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = Router::new().fallback(package).with_state(up.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let (s, feed) = admin(
        &api,
        Method::POST,
        "/api/v1/app-feeds",
        Some(json!({"name": "lab", "kind": "nuget_v2", "url": format!("{base}/api/v2/")})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{feed}");
    let feed_id: uuid::Uuid = feed["id"].as_str().unwrap().parse().unwrap();

    // Staging checked the package and kept only its address.
    let mut conn = pool.acquire().await.unwrap();
    pt::register_upstream(
        &mut conn,
        DEFAULT_TENANT_ID,
        &sha,
        bytes.len() as i64,
        "application/octet-stream",
        Some("tool.msi"),
        "feed",
        &format!("{base}/packages/tool.msi"),
        Some(feed_id),
        "test",
    )
    .await
    .unwrap();
    drop(conn);
    let staging = Arc::new(mdm_staging::Staging {
        pool: pool.clone(),
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        max_bytes: 10 << 20,
        egress: Default::default(),
    });
    let fetch = mdm_staging::pass_through::router(staging.clone(), KEY.into());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fetch_addr = l.local_addr().unwrap();
    {
        let f = fetch.clone();
        tokio::spawn(async move { axum::serve(l, f).await.unwrap() });
    }

    // A wrong key gets nothing.
    let r = fetch
        .clone()
        .oneshot(
            Request::get(format!("/fetch/v1/{DEFAULT_TENANT_ID}/{sha}"))
                .header(
                    "mdm-staging-key",
                    "wrong-key-0123456789abcdef0123456789abcd",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Three devices at once: one upstream download, everyone gets the whole file.
    let pass = Arc::new(
        mdm_device::pass_through::PassThrough::new(
            &format!("http://{fetch_addr}"),
            KEY.into(),
            root.join("cache"),
        )
        .unwrap(),
    );
    let size = bytes.len() as u64;
    let (a, b, c) = tokio::join!(
        read_all(&pass, &sha, size, 0, size),
        read_all(&pass, &sha, size, 0, size),
        // A byte range, answered from the growing file.
        read_all(&pass, &sha, size, 1000, 5000),
    );
    assert_eq!(a.unwrap(), bytes);
    assert_eq!(b.unwrap(), bytes);
    assert_eq!(c.unwrap(), bytes[1000..6000].to_vec());
    assert_eq!(up.hits.load(Ordering::SeqCst), 1, "one upstream download");
    // Now from the cache: no new upstream download.
    assert_eq!(read_all(&pass, &sha, size, 0, size).await.unwrap(), bytes);
    assert_eq!(up.hits.load(Ordering::SeqCst), 1);
    assert!(pass.dir().join(&sha).exists());

    // The upstream file changes: the stream ends with an error and the item is marked changed.
    *up.body.lock().unwrap() = vec![7u8; bytes.len()];
    std::fs::remove_file(pass.dir().join(&sha)).unwrap();
    assert!(read_all(&pass, &sha, size, 0, size).await.is_err());
    let u = pt::upstream(&pool, DEFAULT_TENANT_ID, &sha)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u.upstream_status.as_deref(), Some("changed"), "{u:?}");
    let (s, st) = admin(&api, Method::GET, "/api/v1/content/pass-through", None).await;
    assert_eq!(s, StatusCode::OK, "{st}");
    assert_eq!(st["upstream"], 1);
    assert_eq!(st["problems"][0]["sha256"], sha);

    // Store: refused while upstream differs, kept once it matches again.
    let (s, v) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/content/{sha}/store"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(staging.store_round(true, 5).await.unwrap(), 0);
    *up.body.lock().unwrap() = bytes.clone();
    assert_eq!(staging.store_round(true, 5).await.unwrap(), 1);
    assert!(staging.store.exists(&sha).await);
    assert!(pt::upstream(&pool, DEFAULT_TENANT_ID, &sha)
        .await
        .unwrap()
        .is_none());

    // Low space switches pass-through on below 50 GB and off again only above 55 GB; audited.
    assert!(!staging.pass_through_active(Some(80.0)).await.unwrap());
    assert!(staging.pass_through_active(Some(40.0)).await.unwrap());
    assert!(staging.pass_through_active(Some(53.0)).await.unwrap());
    assert!(!staging.pass_through_active(Some(60.0)).await.unwrap());
    let switches: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'content.pass_through_auto'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(switches, 2);
    let _ = std::fs::remove_dir_all(&root);
}
