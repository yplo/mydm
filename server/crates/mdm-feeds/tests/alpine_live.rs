// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A real Alpine repository (network): Alpine 3.23 main for x86_64 from its preset, the index
//! checked against Alpine's keys, and a small package downloaded and checked against the index
//! and its own signature. `cargo test -p mdm-feeds --test alpine_live -- --ignored`.

use mdm_feeds::{alpine, fetch, presets, FeedClient, FeedConfig, FeedKind};

#[tokio::test]
#[ignore]
async fn alpine_main_index_and_a_package() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for (preset, pkg) in [
        ("alpine-3.23-main", "htop"),
        ("alpine-edge-community", "btop"),
    ] {
        let p = presets::all().into_iter().find(|p| p.id == preset).unwrap();
        let c = FeedClient::new(
            FeedKind::Alpine,
            FeedConfig {
                kind: Some(FeedKind::Alpine),
                url: p.url.clone(),
                options: p.options.clone(),
                ..Default::default()
            },
        );
        let i = c.alpine_index(chrono::Duration::zero()).await.unwrap();
        assert!(i.signed);
        let newest = i.newest();
        assert!(newest.len() > 1000, "{}", newest.len());
        let found = newest.iter().find(|x| x.name == pkg).unwrap();
        let r = c.resolve_alpine(pkg, &found.version).await.unwrap();
        assert!(r.review.is_empty(), "{:?}", r.review);
        let plan = r.installer.unwrap();
        let tmp = std::env::temp_dir().join(format!("mdm-alpine-live-{pkg}.apk"));
        let f = fetch::download_to(&c, plan.url.as_deref().unwrap(), 64 << 20, tmp)
            .await
            .unwrap();
        let ks = alpine::keys(p.options["signed_by"].as_str().unwrap()).unwrap();
        let checked = alpine::verify_package(f.path(), plan.alpine.as_ref().unwrap(), &ks).unwrap();
        assert_eq!(checked.name, pkg);
        assert_eq!(checked.version, found.version);
        assert!(checked.review.is_empty(), "{:?}", checked.review);
        eprintln!(
            "{preset}: {} packages; {pkg} {} ({}) checked",
            newest.len(),
            found.version,
            checked.format
        );
        // A changed byte in the data is refused.
        let mut bytes = std::fs::read(f.path()).unwrap();
        let n = bytes.len();
        bytes[n - 100] ^= 0x55;
        let bad = std::env::temp_dir().join(format!("mdm-alpine-live-{pkg}-bad.apk"));
        std::fs::write(&bad, &bytes).unwrap();
        assert!(alpine::verify_package(&bad, plan.alpine.as_ref().unwrap(), &ks).is_err());
        let _ = std::fs::remove_file(&bad);
    }
}
