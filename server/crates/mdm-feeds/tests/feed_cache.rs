// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The feed index cache (`MDM_FEED_CACHE_DIR`, `mdm_feeds::cache`): an unchanged index comes
//! from the cache after a `304 Not Modified`, and a cached index is checked like a fresh one, so
//! a tampered copy is refused.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Router,
};
use mdm_feeds::{FeedClient, FeedConfig, FeedKind};
use serde_json::json;
use sha2::Digest;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/apt");

struct Repo {
    files: HashMap<String, Vec<u8>>,
    full: AtomicUsize,
    not_modified: AtomicUsize,
}

/// Every file with an ETag of its SHA-256; `If-None-Match` with it gets `304`.
async fn file(
    State(r): State<Arc<Repo>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> impl IntoResponse {
    let Some(b) = r.files.get(uri.path()) else {
        return (StatusCode::NOT_FOUND, HeaderMap::new(), vec![]);
    };
    let etag = format!("\"{}\"", hex::encode(sha2::Sha256::digest(b)));
    let mut h = HeaderMap::new();
    h.insert("etag", etag.parse().unwrap());
    if headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some(etag.as_str()) {
        r.not_modified.fetch_add(1, Ordering::SeqCst);
        return (StatusCode::NOT_MODIFIED, h, vec![]);
    }
    r.full.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, h, b.clone())
}

async fn serve() -> (String, Arc<Repo>) {
    let mut files = HashMap::new();
    for p in [
        "dists/stable/InRelease",
        "dists/stable/Release",
        "dists/stable/Release.gpg",
        "dists/stable/main/binary-amd64/Packages",
        "dists/stable/main/binary-amd64/Packages.gz",
    ] {
        files.insert(
            format!("/repo/{p}"),
            std::fs::read(format!("{DIR}/{p}")).unwrap(),
        );
    }
    let repo = Arc::new(Repo {
        files,
        full: AtomicUsize::new(0),
        not_modified: AtomicUsize::new(0),
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = Router::new().fallback(file).with_state(repo.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("{base}/repo"), repo)
}

fn client(url: &str) -> FeedClient {
    let _ = rustls::crypto::ring::default_provider().install_default();
    FeedClient::new(
        FeedKind::Apt,
        FeedConfig {
            kind: Some(FeedKind::Apt),
            url: url.into(),
            options: json!({"suite": "stable", "components": ["main"], "architecture": "amd64",
                "signed_by": std::fs::read_to_string(format!("{DIR}/key.asc")).unwrap()}),
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn unchanged_indexes_come_from_the_cache_and_are_still_checked() {
    let dir = std::env::temp_dir().join(format!(
        "mdm-feed-cache-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    // This test binary is its own process: the variable reaches only these clients.
    std::env::set_var("MDM_FEED_CACHE_DIR", &dir);
    let (url, repo) = serve().await;

    // First read: fetched and kept.
    let found = client(&url).search_page("", 0, 50).await.unwrap();
    assert_eq!(found.len(), 1);
    let fetched = repo.full.load(Ordering::SeqCst);
    assert!(fetched >= 2, "InRelease and a Packages file: {fetched}");
    assert_eq!(repo.not_modified.load(Ordering::SeqCst), 0);

    // A new client (no index in memory): the feed answers 304, the cache supplies the bodies.
    let found = client(&url).search_page("", 0, 50).await.unwrap();
    assert_eq!(found[0].id, "hello");
    assert_eq!(
        repo.full.load(Ordering::SeqCst),
        fetched,
        "nothing fetched again"
    );
    assert!(repo.not_modified.load(Ordering::SeqCst) >= 2);

    // A cached copy someone changed fails the signature check like a changed download.
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "body") {
            let mut b = std::fs::read(&p).unwrap();
            let i = b.len() / 2;
            b[i] ^= 0x20;
            std::fs::write(&p, b).unwrap();
        }
    }
    assert!(client(&url).search_page("", 0, 50).await.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
