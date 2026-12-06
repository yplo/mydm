// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! An apt feed is read only when its Release is signed by a configured key, and its index and
//! packages are tied to that signature by SHA-256 (PLAN.md, "Upstream updates", apt sources).

use axum::{extract::State, http::StatusCode, response::IntoResponse, Router};
use mdm_feeds::{apt, fetch, FeedClient, FeedConfig, FeedError, FeedKind};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/apt");

type Files = Arc<HashMap<String, Vec<u8>>>;

async fn file(State(files): State<Files>, uri: axum::http::Uri) -> impl IntoResponse {
    match files.get(uri.path()) {
        Some(b) => (StatusCode::OK, b.clone()),
        None => (StatusCode::NOT_FOUND, vec![]),
    }
}

/// Serve the fixture repository under `/repo`, with `edit` applied to the files.
async fn serve(edit: impl FnOnce(&mut HashMap<String, Vec<u8>>)) -> String {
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
            std::fs::read(format!("{DIR}/{p}")).unwrap(),
        );
    }
    edit(&mut files);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = Router::new().fallback(file).with_state(Arc::new(files));
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("{base}/repo")
}

fn key(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).unwrap()
}

fn client(url: &str, options: serde_json::Value) -> FeedClient {
    let _ = rustls::crypto::ring::default_provider().install_default();
    FeedClient::new(
        FeedKind::Apt,
        FeedConfig {
            kind: Some(FeedKind::Apt),
            url: url.into(),
            options,
            ..Default::default()
        },
    )
}

fn opts(signed_by: &str) -> serde_json::Value {
    json!({"suite": "stable", "components": ["main"], "architecture": "amd64", "signed_by": signed_by})
}

#[tokio::test]
async fn signed_repository_is_read_and_packages_resolve() {
    let url = serve(|_| {}).await;
    let c = client(&url, opts(&key("key.asc")));
    let found = c.search_page("", 0, 50).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, "hello");
    assert_eq!(found[0].latest_version.as_deref(), Some("1.0-1"));
    let v = c.versions("hello").await.unwrap();
    assert_eq!(
        v.iter().map(|v| v.version.as_str()).collect::<Vec<_>>(),
        ["1.0-1", "0.9-1"]
    );
    let r = c.resolve_apt("hello", "1.0-1").await.unwrap();
    assert!(r.review.is_empty(), "{:?}", r.review);
    let plan = r.installer.unwrap();
    let d = fetch::download(&c, plan.url.as_deref().unwrap(), 1 << 20)
        .await
        .unwrap();
    assert!(fetch::verify(plan.checksum.as_ref().unwrap(), &d.bytes).unwrap());
}

#[tokio::test]
async fn detached_signature_is_used_without_inrelease() {
    let url = serve(|f| {
        f.remove("/repo/dists/stable/InRelease");
    })
    .await;
    let c = client(&url, opts(&key("key.asc")));
    assert_eq!(c.versions("hello").await.unwrap().len(), 2);
}

#[tokio::test]
async fn wrong_key_or_tampered_files_are_refused() {
    let url = serve(|_| {}).await;
    let c = client(&url, opts(&key("other.asc")));
    assert!(matches!(
        c.versions("hello").await,
        Err(FeedError::Refused(_))
    ));

    // InRelease altered after signing.
    let url = serve(|f| {
        let t = String::from_utf8(f["/repo/dists/stable/InRelease"].clone()).unwrap();
        f.insert(
            "/repo/dists/stable/InRelease".into(),
            t.replace("Origin: MyDM test", "Origin: Evil").into_bytes(),
        );
    })
    .await;
    let c = client(&url, opts(&key("key.asc")));
    assert!(matches!(
        c.versions("hello").await,
        Err(FeedError::Refused(_))
    ));

    // An index that doesn't match the signed Release.
    let url = serve(|f| {
        f.insert(
            "/repo/dists/stable/main/binary-amd64/Packages.gz".into(),
            b"not the index".to_vec(),
        );
    })
    .await;
    let c = client(&url, opts(&key("key.asc")));
    assert!(matches!(
        c.versions("hello").await,
        Err(FeedError::Checksum { .. })
    ));
}

#[tokio::test]
async fn trusted_repository_needs_review() {
    let url = serve(|f| {
        f.remove("/repo/dists/stable/InRelease");
        f.remove("/repo/dists/stable/Release.gpg");
    })
    .await;
    let c = client(
        &url,
        json!({"suite": "stable", "components": ["main"], "trusted": true}),
    );
    let r = c.resolve_apt("hello", "1.0-1").await.unwrap();
    assert_eq!(r.review, [apt::UNSIGNED]);
}
