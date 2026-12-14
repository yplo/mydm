// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A FreeBSD feed is read only when its catalogue (`packagesite.pkg`) is signed by a key the feed
//! trusts, by fingerprint or by public key, and a downloaded package must have the checksum the
//! catalogue gives (docs/design/freebsd-agent.md, "pkg repositories as app feeds"). The fixtures
//! are made with the real pkg (`tests/fixtures/freebsd/make_fixture.sh`).

use axum::{extract::State, http::StatusCode, response::IntoResponse, Router};
use mdm_feeds::{fetch, freebsd, FeedClient, FeedConfig, FeedError, FeedKind, Format};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/freebsd");
const FILES: &[&str] = &[
    "prints/packagesite.pkg",
    "prints/All/hello-1.0.pkg",
    "prints/All/hi-2.0_1,1.pkg",
    "pubkey/packagesite.pkg",
    "unsigned/packagesite.pkg",
];

type Files = Arc<HashMap<String, Vec<u8>>>;

async fn file(State(files): State<Files>, uri: axum::http::Uri) -> impl IntoResponse {
    match files.get(uri.path()) {
        Some(b) => (StatusCode::OK, b.clone()),
        None => (StatusCode::NOT_FOUND, vec![]),
    }
}

/// Serve the fixture repositories under `/FreeBSD:14:amd64`, with `edit` applied to the files.
async fn serve(edit: impl FnOnce(&mut HashMap<String, Vec<u8>>)) -> String {
    let mut files = HashMap::new();
    for p in FILES {
        files.insert(
            format!("/FreeBSD:14:amd64/{p}"),
            std::fs::read(format!("{DIR}/{p}")).unwrap(),
        );
    }
    edit(&mut files);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = Router::new().fallback(file).with_state(Arc::new(files));
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    // As a repository's configuration names it.
    format!("{base}/${{ABI}}")
}

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).unwrap()
}

fn client(url: &str, options: Value) -> FeedClient {
    let _ = rustls::crypto::ring::default_provider().install_default();
    FeedClient::new(
        FeedKind::Freebsd,
        FeedConfig {
            kind: Some(FeedKind::Freebsd),
            url: url.into(),
            options,
            ..Default::default()
        },
    )
}

fn prints() -> Value {
    json!({"abi": "FreeBSD:14:amd64", "fingerprints": [read("fingerprint").trim()]})
}

#[tokio::test]
async fn reads_repositories_signed_either_way() {
    let url = serve(|_| ()).await;
    for (repo, options) in [
        ("prints", prints()),
        ("pubkey", json!({"signed_by": read("pubkey.pub")})),
    ] {
        let c = client(&format!("{url}/{repo}"), options);
        let i = c.freebsd_index(chrono::Duration::zero()).await.unwrap();
        assert!(i.signed, "{repo}");
        let got: Vec<(&str, &str)> = i
            .newest()
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str()))
            .collect();
        assert_eq!(got, [("hello", "1.0"), ("hi", "2.0_1,1")], "{repo}");
        let hi = i.versions_of("hi")[0];
        assert_eq!(hi.comment.as_deref(), Some("MyDM test package hi"));
        assert_eq!(hi.license.as_deref(), Some("MIT"));
        assert_eq!(hi.depends, ["hello@1.0"]);
        assert!(hi.sum.is_some());
    }
}

#[tokio::test]
async fn refuses_catalogues_without_a_trusted_signature() {
    let url = serve(|f| {
        // The signed catalogue with one byte of its compressed data changed.
        let mut b = f["/FreeBSD:14:amd64/prints/packagesite.pkg"].clone();
        let n = b.len() / 2;
        b[n] ^= 0x55;
        f.insert("/FreeBSD:14:amd64/broken/packagesite.pkg".into(), b);
    })
    .await;
    let refused = |e: FeedError| matches!(e, FeedError::Refused(_));
    for (repo, options) in [
        ("prints", json!({"fingerprints": ["0".repeat(64)]})),
        ("prints", json!({"signed_by": read("other.pub")})),
        ("pubkey", json!({"signed_by": read("other.pub")})),
        ("pubkey", prints()),
        ("unsigned", prints()),
        // A key next to `trusted` is still checked.
        (
            "unsigned",
            json!({"trusted": true, "signed_by": read("pubkey.pub")}),
        ),
    ] {
        let c = client(&format!("{url}/{repo}"), options.clone());
        match c.freebsd_index(chrono::Duration::zero()).await {
            Err(e) => assert!(refused(e), "{repo} {options}"),
            Ok(_) => panic!("{repo} {options}: accepted"),
        }
    }
    let c = client(&format!("{url}/broken"), prints());
    assert!(c.freebsd_index(chrono::Duration::zero()).await.is_err());
    // Read without a signature only when the admin says so, and then every version is reviewed.
    let c = client(&format!("{url}/unsigned"), json!({"trusted": true}));
    let i = c.freebsd_index(chrono::Duration::zero()).await.unwrap();
    assert!(!i.signed);
    let r = c.resolve_freebsd("hi", "2.0_1,1").await.unwrap();
    assert_eq!(r.review, [freebsd::UNSIGNED]);
}

#[test]
fn a_catalogue_changed_after_signing_is_refused() {
    // The tar rebuilt with another package list and the old signature.
    let bytes = std::fs::read(format!("{DIR}/prints/packagesite.pkg")).unwrap();
    let o = freebsd::options(&prints()).unwrap();
    let tar = freebsd::unpack(&bytes).unwrap();
    assert!(freebsd::parse_index(&tar, &o).unwrap().signed);
    let at = tar
        .windows(20)
        .position(|w| w == b"MyDM test package hi")
        .unwrap();
    let mut changed = tar.clone();
    changed[at] = b'X';
    assert!(matches!(
        freebsd::parse_index(&changed, &o),
        Err(FeedError::Refused(_))
    ));
}

#[tokio::test]
async fn packages_are_checked_against_the_catalogue() {
    let url = serve(|_| ()).await;
    let c = client(&format!("{url}/prints"), prints());
    let r = c.resolve_freebsd("hi", "2.0_1,1").await.unwrap();
    assert!(r.review.is_empty(), "{:?}", r.review);
    let plan = r.installer.unwrap();
    assert_eq!(plan.format, Format::Freebsd);
    assert_eq!(plan.abi.as_deref(), Some("FreeBSD:14:amd64"));
    assert_eq!(plan.architecture.as_deref(), Some("amd64"));
    let dir = std::env::temp_dir().join(format!("mdm-freebsd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = fetch::download_to(
        &c,
        plan.url.as_deref().unwrap(),
        1 << 20,
        dir.join("hi.pkg"),
    )
    .await
    .unwrap();
    let want = plan.checksum.unwrap();
    assert!(want.is_strong());
    assert!(f.verify(&want).unwrap(), "{want:?}");
    assert!(freebsd::check_package(f.path(), "hi", "2.0_1,1").is_empty());
    let notes = freebsd::check_package(f.path(), "hi", "2.0_2,1");
    assert_eq!(notes, ["the .pkg is hi 2.0_1,1, not hi 2.0_2,1"]);
    // Not a package at all.
    let bad = dir.join("bad.pkg");
    std::fs::write(&bad, b"<html>not found</html>").unwrap();
    assert!(freebsd::check_package(&bad, "hi", "1")[0].contains("not a FreeBSD package"));
    // Built for every processor: no architecture to hold devices back.
    let r = c.resolve_freebsd("hello", "1.0").await.unwrap();
    assert_eq!(r.installer.unwrap().architecture, None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// FreeBSD's own repositories from their presets (network), and one small package from each:
/// `cargo test -p mdm-feeds --test freebsd -- --ignored`.
#[tokio::test]
#[ignore]
async fn the_presets_live() {
    for p in mdm_feeds::presets::all()
        .into_iter()
        .filter(|p| p.kind == "freebsd")
    {
        let c = client(&p.url, p.options.clone());
        let i = c.freebsd_index(chrono::Duration::zero()).await.unwrap();
        assert!(i.signed);
        let n = i.newest().len();
        assert!(n > 20_000, "{}: {n}", p.id);
        let v = i.versions_of("tree")[0].version.clone();
        let r = c.resolve_freebsd("tree", &v).await.unwrap();
        assert!(r.review.is_empty(), "{:?}", r.review);
        let plan = r.installer.unwrap();
        let tmp = std::env::temp_dir().join(format!("mdm-{}.pkg", p.id));
        let f = fetch::download_to(&c, plan.url.as_deref().unwrap(), 1 << 20, tmp)
            .await
            .unwrap();
        assert!(f.verify(&plan.checksum.unwrap()).unwrap());
        assert!(freebsd::check_package(f.path(), "tree", &v).is_empty());
        eprintln!("{}: {n} packages, tree {v} checked", p.id);
    }
}
