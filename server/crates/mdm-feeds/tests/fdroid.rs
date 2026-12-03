// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! An F-Droid feed is read only when its entry.jar is signed by the key whose fingerprint the
//! admin configured, and its index and APKs are tied to that signature by SHA-256 (PLAN.md, "App
//! catalog import from Google Play and F-Droid"). The fixture comes from
//! `tests/fixtures/fdroid/make_fixture.sh` (jarsigner, aapt2, apksigner).

use axum::{extract::State, http::StatusCode, response::IntoResponse, Router};
use mdm_feeds::{fdroid, jar, FeedClient, FeedConfig, FeedError, FeedKind, Format};
use serde_json::json;
use sha2::Digest;
use std::collections::HashMap;
use std::sync::Arc;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fdroid");

type Files = Arc<HashMap<String, Vec<u8>>>;

async fn file(State(files): State<Files>, uri: axum::http::Uri) -> impl IntoResponse {
    match files.get(uri.path()) {
        Some(b) => (StatusCode::OK, b.clone()),
        None => (StatusCode::NOT_FOUND, vec![]),
    }
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{name}")).unwrap()
}

fn text(name: &str) -> String {
    String::from_utf8(read(name)).unwrap().trim().to_string()
}

/// Serve the fixture repository under `/repo`, with `edit` applied to the files.
async fn serve(edit: impl FnOnce(&mut HashMap<String, Vec<u8>>)) -> String {
    let mut files = HashMap::new();
    for p in ["entry.jar", "index-v2.json", "org.example.hello_3.apk"] {
        files.insert(format!("/repo/{p}"), read(p));
    }
    edit(&mut files);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = Router::new().fallback(file).with_state(Arc::new(files));
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("{base}/repo")
}

fn client(url: &str, fingerprint: &str) -> FeedClient {
    let _ = rustls::crypto::ring::default_provider().install_default();
    FeedClient::new(
        FeedKind::Fdroid,
        FeedConfig {
            kind: Some(FeedKind::Fdroid),
            url: url.into(),
            options: json!({ "fingerprint": fingerprint }),
            ..Default::default()
        },
    )
}

#[test]
fn entry_jar_verifies_against_its_fingerprint_only() {
    let entry = jar::verify(&read("entry.jar"), &text("fingerprint.txt"), "entry.json").unwrap();
    assert!(String::from_utf8(entry).unwrap().contains("index-v2.json"));
    // Signed by another key: refused, naming both fingerprints.
    match jar::verify(
        &read("entry-other.jar"),
        &text("fingerprint.txt"),
        "entry.json",
    ) {
        Err(jar::JarError::Fingerprint { expected, actual }) => {
            assert_eq!(expected, text("fingerprint.txt"));
            assert_eq!(actual, text("fingerprint-other.txt"));
        }
        other => panic!("expected a fingerprint error, got {other:?}"),
    }
    // Any byte of the signed content changed: refused.
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(read("entry.jar"))).unwrap();
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..z.len() {
        let mut f = z.by_index(i).unwrap();
        let name = f.name().to_string();
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut b).unwrap();
        if name == "entry.json" {
            b = String::from_utf8(b)
                .unwrap()
                .replace("\"numPackages\": 1", "\"numPackages\": 2")
                .into_bytes();
        }
        out.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        std::io::Write::write_all(&mut out, &b).unwrap();
    }
    let tampered = out.finish().unwrap().into_inner();
    let e = jar::verify(&tampered, &text("fingerprint.txt"), "entry.json").unwrap_err();
    assert!(e.to_string().contains("does not match"), "{e}");
}

#[tokio::test]
async fn reads_the_signed_index_and_resolves_the_apk() {
    let url = serve(|_| {}).await;
    let c = client(&url, &text("fingerprint.txt"));
    let found = c.search("hello", 10).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, "org.example.hello");
    assert_eq!(found[0].name, "Hello");
    assert_eq!(found[0].latest_version.as_deref(), Some("1.2"));
    let v = c.versions("org.example.hello").await.unwrap();
    assert_eq!(v[0].version, "1.2");
    assert!(v[0].published_at.is_some());

    let r = c
        .resolve_fdroid("org.example.hello", "1.2", &["arm64-v8a".into()])
        .await
        .unwrap();
    assert!(r.review.is_empty(), "{:?}", r.review);
    assert_eq!(r.license.as_deref(), Some("Apache-2.0"));
    let p = r.installer.unwrap();
    assert_eq!(p.format, Format::Apk);
    let android = p.android.unwrap();
    assert_eq!(android.version_code, 3);
    assert_eq!(android.signers, [text("apk-signer.txt")]);

    // What staging checks on the download: the bytes by SHA-256, then the APK itself.
    let apk = read("org.example.hello_3.apk");
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&apk)),
        p.checksum.unwrap().hex
    );
    let info = mdm_apk::parse(std::io::Cursor::new(&apk)).unwrap();
    assert_eq!(info.package_name, "org.example.hello");
    assert_eq!(info.version_code, 3);
    assert_eq!(info.signing_cert_sha256, [text("apk-signer.txt")]);
}

#[tokio::test]
async fn wrong_key_or_changed_index_is_refused() {
    let url = serve(|_| {}).await;
    let e = client(&url, &text("fingerprint-other.txt"))
        .search("", 10)
        .await
        .unwrap_err();
    assert!(matches!(e, FeedError::Refused(_)), "{e}");

    let url = serve(|f| {
        let i = f.get_mut("/repo/index-v2.json").unwrap();
        *i = String::from_utf8(i.clone())
            .unwrap()
            .replace("A test app", "A tasty app")
            .into_bytes();
    })
    .await;
    let e = client(&url, &text("fingerprint.txt"))
        .search("", 10)
        .await
        .unwrap_err();
    assert!(matches!(e, FeedError::Checksum { .. }), "{e}");
}

#[tokio::test]
async fn an_older_index_than_the_one_held_is_refused() {
    let url = serve(|_| {}).await;
    let c = client(&url, &text("fingerprint.txt"));
    let held = c.fdroid_index(chrono::Duration::zero()).await.unwrap();
    let newer = fdroid::Index {
        date: held.date.map(|d| d + chrono::Duration::days(1)),
        release_sha256: "other".into(),
        ..(*held).clone()
    };
    let c = client(&url, &text("fingerprint.txt")).with_fdroid_index(Some(Arc::new(newer)));
    let e = c.fdroid_index(chrono::Duration::zero()).await.unwrap_err();
    assert!(
        e.to_string().contains("older than the one read before"),
        "{e}"
    );
}

/// f-droid.org's real entry.jar against its published fingerprint (network; run by hand:
/// `cargo test -p mdm-feeds --test fdroid -- --ignored`).
#[tokio::test]
#[ignore]
async fn live_f_droid_org() {
    let c = client(
        "https://f-droid.org/repo",
        "43238D512C1E5EB2D6569F4A3AFBF5523418B82E0A3ED1552770ABB9A9C9CCAB",
    );
    let i = c.fdroid_index(chrono::Duration::zero()).await.unwrap();
    assert!(i.apps.len() > 3000, "{}", i.apps.len());
    let f = i.app("org.fdroid.fdroid").unwrap();
    assert_eq!(f.name.as_deref(), Some("F-Droid"));
    let r = fdroid::resolve(
        &c.cfg.url,
        &i,
        "org.fdroid.fdroid",
        f.newest().unwrap(),
        &["arm64-v8a".into()],
    )
    .unwrap();
    assert!(r.installer.is_some());
}
