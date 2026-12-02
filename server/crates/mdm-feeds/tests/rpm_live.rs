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
