// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A real yum/dnf repository (network): Rocky Linux 9 AppStream, its repomd.xml checked against
//! Rocky's published key. `cargo test -p mdm-feeds --test rpm_live -- --ignored`.

use mdm_feeds::{FeedClient, FeedConfig, FeedKind};

#[tokio::test]
#[ignore]
async fn rocky_appstream() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let key = reqwest::get("https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9")
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let c = FeedClient::new(
        FeedKind::Rpm,
        FeedConfig {
            kind: Some(FeedKind::Rpm),
            url: "https://dl.rockylinux.org/pub/rocky/9/AppStream/x86_64/os/".into(),
            options: serde_json::json!({"architecture": "x86_64", "signed_by": key}),
            ..Default::default()
        },
    );
    let i = c.rpm_index(chrono::Duration::zero()).await.unwrap();
    assert!(i.signed);
    let newest = i.newest();
    assert!(newest.len() > 1000, "{}", newest.len());
    let firefox = newest.iter().find(|p| p.name == "firefox").unwrap();
    let r = c.resolve_rpm("firefox", &firefox.version).await.unwrap();
    assert!(r.review.is_empty(), "{:?}", r.review);
    eprintln!(
        "{} packages; firefox {} at {:?}",
        newest.len(),
        firefox.version,
        r.installer.and_then(|p| p.url)
    );
}

/// EPEL 9 and Fedora 45 updates sign their packages, not repomd.xml: read each list with the
/// preset's key and `package_signatures`, download a small package, and check its own signature
/// (and that another distribution's key refuses it).
/// `cargo test -p mdm-feeds --test rpm_live -- --ignored package_signatures`.
#[tokio::test]
#[ignore]
async fn package_signatures_on_epel_and_fedora() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let presets = mdm_feeds::presets::all();
    for id in ["epel-9", "fedora-45-updates"] {
        let p = presets.iter().find(|p| p.id == id).unwrap();
        let c = FeedClient::new(
            FeedKind::Rpm,
            FeedConfig {
                kind: Some(FeedKind::Rpm),
                url: p.url.clone(),
                options: p.options.clone(),
                ..Default::default()
            },
        );
        let i = c.rpm_index(chrono::Duration::zero()).await.unwrap();
        assert!(!i.signed && i.package_signatures, "{id}");
        // A small package every release has.
        let pkg = ["htop", "tmux", "nano"]
            .iter()
            .find_map(|n| i.newest().into_iter().find(|p| p.name == *n).cloned())
            .unwrap();
        let r = c.resolve_rpm(&pkg.name, &pkg.version).await.unwrap();
        assert!(r.review.is_empty(), "{id}: {:?}", r.review);
        let plan = r.installer.unwrap();
        let dir = std::env::temp_dir().join(format!("mdm-rpm-live-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = mdm_feeds::fetch::download_to(
            &c,
            plan.url.as_deref().unwrap(),
            64 << 20,
            dir.join("pkg.rpm"),
        )
        .await
        .unwrap();
        d.verify(plan.checksum.as_ref().unwrap()).unwrap();
        assert_eq!(c.check_rpm_package(d.path()).await.unwrap(), None, "{id}");
        let rocky = presets.iter().find(|p| p.id == "rocky-9-baseos").unwrap();
        let other = mdm_feeds::apt::keys(rocky.options["signed_by"].as_str().unwrap()).unwrap();
        assert!(
            mdm_feeds::rpm::verify_package(d.path(), &other).is_err(),
            "{id}"
        );
        eprintln!("{id}: {} {} signature checked", pkg.name, pkg.version);
        drop(d);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
