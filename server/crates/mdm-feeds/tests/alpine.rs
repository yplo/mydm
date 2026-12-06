// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! An Alpine feed is read only when its index (v2 `APKINDEX.tar.gz` or v3 `packages.adb`) is
//! signed by a configured key, and a downloaded package must match what the index says (PLAN.md,
//! "Upstream updates", Alpine sources). The fixtures are made with the real tools
//! (`tests/fixtures/alpine/make_fixture.sh`: abuild-sign and apk-tools 3).

use axum::{extract::State, http::StatusCode, response::IntoResponse, Router};
use mdm_feeds::{adb, alpine, fetch, FeedClient, FeedConfig, FeedError, FeedKind};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/alpine");

type Files = Arc<HashMap<String, Vec<u8>>>;

async fn file(State(files): State<Files>, uri: axum::http::Uri) -> impl IntoResponse {
    match files.get(uri.path()) {
        Some(b) => (StatusCode::OK, b.clone()),
        None => (StatusCode::NOT_FOUND, vec![]),
    }
}

const FILES: &[&str] = &[
    "v2/x86_64/APKINDEX.tar.gz",
    "v2/x86_64/hello-1.0-r0.apk",
    "v2/x86_64/hi-2.0-r1.apk",
    "v3/x86_64/packages.adb",
    "v3/x86_64/packages-unsigned.adb",
    "v3/x86_64/hi-2.0-r1.apk",
    "v3/x86_64/hello-1.0-r0.apk",
];

/// Serve the fixture repositories under `/repo`, with `edit` applied to the files.
async fn serve(edit: impl FnOnce(&mut HashMap<String, Vec<u8>>)) -> String {
    let mut files = HashMap::new();
    for p in FILES {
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
        FeedKind::Alpine,
        FeedConfig {
            kind: Some(FeedKind::Alpine),
            url: url.into(),
            options,
            ..Default::default()
        },
    )
}

async fn download_and_check(c: &FeedClient, id: &str, version: &str) -> alpine::Checked {
    let r = c.resolve_alpine(id, version).await.unwrap();
    let plan = r.installer.unwrap();
    assert_eq!(plan.format, mdm_feeds::Format::Alpine);
    let tmp = std::env::temp_dir().join(format!("mdm-alpine-{}", uuid_ish()));
    let f = fetch::download_to(c, plan.url.as_deref().unwrap(), 1 << 20, tmp)
        .await
        .unwrap();
    let ks = alpine::keys(&key("key.rsa.pub")).unwrap();
    alpine::verify_package(f.path(), plan.alpine.as_ref().unwrap(), &ks).unwrap()
}

fn uuid_ish() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

#[tokio::test]
async fn v2_index_is_read_when_signed_and_packages_check_out() {
    let url = serve(|_| {}).await;
    let c = client(
        &format!("{url}/v2"),
        json!({"architecture": "x86_64", "signed_by": key("key.rsa.pub")}),
    );
    let i = c.alpine_index(chrono::Duration::zero()).await.unwrap();
    assert!(i.signed);
    assert_eq!(i.format, Some(alpine::IndexFormat::V2));
    assert_eq!(i.description.as_deref(), Some("MyDM test v2"));
    let names: Vec<&str> = i.newest().iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["hello", "hi"]);
    // Search and versions.
    let s = c.search("hel", 10).await.unwrap();
    assert_eq!(s[0].id, "hello");
    assert_eq!(c.versions("hi").await.unwrap()[0].version, "2.0-r1");
    // Packages: checked against the index's SHA-1, their datahash and their own signature.
    for (id, v, arch) in [("hello", "1.0-r0", "noarch"), ("hi", "2.0-r1", "x86_64")] {
        let checked = download_and_check(&c, id, v).await;
        assert_eq!(checked.format, "v2");
        assert_eq!(checked.name, id);
        assert_eq!(checked.version, v);
        assert_eq!(checked.arch.as_deref(), Some(arch));
        assert!(checked.review.is_empty(), "{:?}", checked.review);
    }
    // Another architecture lists only the noarch package.
    let raw = std::fs::read(format!("{DIR}/v2/x86_64/APKINDEX.tar.gz")).unwrap();
    let o = alpine::options(&json!({"architecture": "aarch64", "trusted": true})).unwrap();
    let i = alpine::parse_index(&raw, alpine::IndexFormat::V2, &[], &o).unwrap();
    let names: Vec<&str> = i.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["hello"]);
}

#[tokio::test]
async fn v2_index_signed_by_another_key_is_refused() {
    let url = serve(|_| {}).await;
    let c = client(
        &format!("{url}/v2"),
        json!({"signed_by": key("other.rsa.pub")}),
    );
    let e = c.alpine_index(chrono::Duration::zero()).await.unwrap_err();
    assert!(matches!(e, FeedError::Refused(_)), "{e}");
    // A changed byte of the index member breaks the signature.
    let url = serve(|f| {
        let b = f.get_mut("/repo/v2/x86_64/APKINDEX.tar.gz").unwrap();
        let n = b.len();
        b[n - 12] ^= 0x01;
    })
    .await;
    let c = client(
        &format!("{url}/v2"),
        json!({"signed_by": key("key.rsa.pub")}),
    );
    assert!(c.alpine_index(chrono::Duration::zero()).await.is_err());
}

#[tokio::test]
async fn trusted_feed_reads_an_index_without_checking_it() {
    let url = serve(|_| {}).await;
    let c = client(&format!("{url}/v2"), json!({"trusted": true}));
    let i = c.alpine_index(chrono::Duration::zero()).await.unwrap();
    assert!(!i.signed);
    let r = c.resolve_alpine("hello", "1.0-r0").await.unwrap();
    assert!(r.review.iter().any(|x| x == alpine::UNSIGNED));
}

#[tokio::test]
async fn a_swapped_package_is_refused() {
    // The server hands out hi in place of hello: its control member doesn't match the index.
    let url = serve(|f| {
        let hi = f["/repo/v2/x86_64/hi-2.0-r1.apk"].clone();
        f.insert("/repo/v2/x86_64/hello-1.0-r0.apk".into(), hi);
    })
    .await;
    let c = client(
        &format!("{url}/v2"),
        json!({"signed_by": key("key.rsa.pub")}),
    );
    let r = c.resolve_alpine("hello", "1.0-r0").await.unwrap();
    let plan = r.installer.unwrap();
    let tmp = std::env::temp_dir().join(format!("mdm-alpine-{}", uuid_ish()));
    let f = fetch::download_to(&c, plan.url.as_deref().unwrap(), 1 << 20, tmp)
        .await
        .unwrap();
    let ks = alpine::keys(&key("key.rsa.pub")).unwrap();
    let e = alpine::verify_package(f.path(), plan.alpine.as_ref().unwrap(), &ks).unwrap_err();
    assert!(matches!(e, FeedError::Checksum { .. }), "{e}");
}

#[test]
fn v2_package_data_and_signature_are_checked() {
    let ks = alpine::keys(&key("key.rsa.pub")).unwrap();
    let other = alpine::keys(&key("other.rsa.pub")).unwrap();
    let raw = std::fs::read(format!("{DIR}/v2/x86_64/APKINDEX.tar.gz")).unwrap();
    let o = alpine::options(&json!({"signed_by": key("key.rsa.pub")})).unwrap();
    let i = alpine::parse_index(&raw, alpine::IndexFormat::V2, &ks, &o).unwrap();
    let p = i.packages.iter().find(|p| p.name == "hi").unwrap();
    let plan = alpine::AlpinePlan {
        name: "hi".into(),
        version: "2.0-r1".into(),
        identity: p.identity.clone(),
    };
    let path = std::path::PathBuf::from(format!("{DIR}/v2/x86_64/hi-2.0-r1.apk"));
    // Signed by a key the feed doesn't have: kept, but needs review.
    let c = alpine::verify_package(&path, &plan, &other).unwrap();
    assert_eq!(c.review, [alpine::PACKAGE_UNSIGNED]);
    // A changed byte in the data member: its SHA-256 no longer matches .PKGINFO.
    let mut b = std::fs::read(&path).unwrap();
    let n = b.len();
    b[n - 20] ^= 0x40;
    let bad = std::env::temp_dir().join(format!("mdm-alpine-bad-{}", uuid_ish()));
    std::fs::write(&bad, &b).unwrap();
    assert!(alpine::verify_package(&bad, &plan, &ks).is_err());
    let _ = std::fs::remove_file(&bad);
}

#[tokio::test]
async fn v3_index_is_read_when_signed_and_packages_check_out() {
    let url = serve(|_| {}).await;
    let c = client(
        &format!("{url}/v3"),
        json!({"architecture": "x86_64", "index": "v3", "signed_by": key("key.rsa.pub")}),
    );
    let i = c.alpine_index(chrono::Duration::zero()).await.unwrap();
    assert!(i.signed);
    assert_eq!(i.format, Some(alpine::IndexFormat::V3));
    assert_eq!(i.description.as_deref(), Some("MyDM test v3"));
    let hi = i.packages.iter().find(|p| p.name == "hi").unwrap();
    assert_eq!(hi.version, "2.0-r1");
    assert_eq!(hi.description.as_deref(), Some("MyDM test package hi"));
    assert_eq!(hi.build_time, Some(1764633600));
    assert_eq!(hi.size, 764);
    assert_eq!(
        hi.identity.as_ref().unwrap().hex,
        "c7d2efe28712c34bcb5de1e8de47ffc60d1dfb342d65fe0d4545fc9815eed1c8"
    );
    // The v3 package: its ADB's SHA-256 and every file's digest.
    let checked = download_and_check(&c, "hi", "2.0-r1").await;
    assert_eq!(checked.format, "v3");
    assert_eq!(checked.arch.as_deref(), Some("x86_64"));
    assert!(checked.review.is_empty(), "{:?}", checked.review);
    // A v2 package listed in a v3 index (SHA-1 of its control member).
    let checked = download_and_check(&c, "hello", "1.0-r0").await;
    assert_eq!(checked.format, "v2");
    assert!(checked.review.is_empty(), "{:?}", checked.review);
    // The same index given as the URL of the .adb file itself.
    let c = client(
        &format!("{url}/v3/x86_64/packages.adb"),
        json!({"signed_by": key("key.rsa.pub")}),
    );
    assert_eq!(
        c.alpine_index(chrono::Duration::zero())
            .await
            .unwrap()
            .packages
            .len(),
        2
    );
}

#[tokio::test]
async fn v3_index_unsigned_or_signed_by_another_key_is_refused() {
    let url = serve(|f| {
        let u = f["/repo/v3/x86_64/packages-unsigned.adb"].clone();
        f.insert("/repo/v3/x86_64/packages.adb".into(), u);
    })
    .await;
    let c = client(
        &format!("{url}/v3"),
        json!({"index": "v3", "signed_by": key("key.rsa.pub")}),
    );
    assert!(matches!(
        c.alpine_index(chrono::Duration::zero()).await.unwrap_err(),
        FeedError::Refused(_)
    ));
    let url = serve(|_| {}).await;
    let c = client(
        &format!("{url}/v3"),
        json!({"index": "v3", "signed_by": key("other.rsa.pub")}),
    );
    assert!(matches!(
        c.alpine_index(chrono::Duration::zero()).await.unwrap_err(),
        FeedError::Refused(_)
    ));
    let c = client(
        &format!("{url}/v3"),
        json!({"index": "v3", "trusted": true}),
    );
    assert!(
        !c.alpine_index(chrono::Duration::zero())
            .await
            .unwrap()
            .signed
    );
}

#[test]
fn v3_package_with_a_changed_file_is_refused() {
    let raw = std::fs::read(format!("{DIR}/v3/x86_64/hi-2.0-r1.apk")).unwrap();
    // Unpack, change one byte of the last data block, and read it again.
    let mut plain = adb::decompress(&raw, 1 << 20).unwrap();
    let ks = alpine::keys(&key("key.rsa.pub")).unwrap();
    let ok = adb::read_package(&mut plain.as_slice(), &ks).unwrap();
    assert_eq!(ok.name, "hi");
    assert!(ok.signed);
    let other = alpine::keys(&key("other.rsa.pub")).unwrap();
    assert!(
        !adb::read_package(&mut plain.as_slice(), &other)
            .unwrap()
            .signed
    );
    let pos = plain
        .windows(b"second file".len())
        .position(|w| w == b"second file")
        .unwrap();
    plain[pos] ^= 0x20;
    assert!(adb::read_package(&mut plain.as_slice(), &ks).is_err());
}
