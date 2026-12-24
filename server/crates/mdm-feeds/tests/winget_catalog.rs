// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The winget source index read for the offline search cache (`catalog::winget_index`), against
//! a fixture made with real SQLite (`tests/fixtures/winget/make_fixture.py`): interior pages, a
//! WITHOUT ROWID tag map and an overflow chain.

use mdm_feeds::catalog;

const MSIX: &[u8] = include_bytes!("fixtures/winget/source2.msix");

#[test]
fn reads_every_package_with_tags_and_monikers() {
    let cat = catalog::winget_index(MSIX).unwrap();
    let expected: usize = include_str!("fixtures/winget/expected.txt")
        .trim()
        .parse()
        .unwrap();
    assert_eq!(cat.packages.len(), expected);
    let get = |id: &str| cat.packages.iter().find(|p| p.id == id).unwrap();
    let z = get("7zip.7zip");
    assert_eq!(z.name.as_deref(), Some("7-Zip"));
    assert_eq!(z.version, "26.06");
    assert_eq!(z.publisher.as_deref(), Some("7zip"));
    assert_eq!(z.keywords.as_deref(), Some("7zip archiver compression zip"));
    assert_eq!(
        z.products,
        ["{23170f69-40c1-2702-2409-000001000000}", "7-zip"]
    );
    assert_eq!(z.makers, ["igorpavlov"]);
    let n = get("M2Team.NanaZip");
    assert!(n.products.is_empty() && n.makers.is_empty());
    assert_eq!(n.name.as_deref(), Some("NanaZip"));
    assert_eq!(n.keywords.as_deref(), Some("nanazip archiver zip"));
    // A name longer than a page: read through its overflow pages.
    let l = get("Long.Name");
    assert_eq!(l.name.as_deref().map(str::len), Some(3003));
    assert_eq!(get("Vendor595.App595").version, "1.595");
    assert_eq!(get("Vendor595.App595").keywords.as_deref(), Some("editor"));
    assert_eq!(cat.digest.len(), 64);
}

#[test]
fn refuses_a_package_without_the_index() {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        z.start_file::<_, ()>("AppxManifest.xml", Default::default())
            .unwrap();
        std::io::Write::write_all(&mut z, b"<Package/>").unwrap();
        z.finish().unwrap();
    }
    assert!(catalog::winget_index(buf.get_ref()).is_err());
    assert!(catalog::winget_index(b"not a zip").is_err());
}

/// The real index from Microsoft's CDN (network): `cargo test -p mdm-feeds --test
/// winget_catalog -- --ignored`.
#[tokio::test]
#[ignore]
async fn live_winget_index() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let c = mdm_feeds::FeedClient::new(
        mdm_feeds::FeedKind::WingetGithub,
        mdm_feeds::FeedConfig {
            url: "https://github.com/microsoft/winget-pkgs".into(),
            ..Default::default()
        },
    );
    let cat = catalog::fetch(&c, catalog::Limits::default())
        .await
        .unwrap();
    assert!(cat.packages.len() > 10_000, "{}", cat.packages.len());
    assert!(cat.packages.iter().any(|p| p.id == "M2Team.NanaZip"));
}
