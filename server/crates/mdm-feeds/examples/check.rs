// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Live check of a feed (metadata only, nothing is downloaded):
//! `cargo run -p mdm-feeds --example check -- <kind> <url> <package> [version]`
//! e.g. `nuget_v2 https://community.chocolatey.org/api/v2/ 7zip.install` or
//! `winget_github https://github.com/microsoft/winget-pkgs 7zip.7zip`. NuGet feeds: set
//! `CONVERT=1` to also download the `.nupkg` (not the installer) and show the conversion.

use mdm_feeds::{FeedClient, FeedConfig, FeedKind};

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let a: Vec<String> = std::env::args().skip(1).collect();
    let kind = FeedKind::parse(&a[0]);
    let c = FeedClient::new(
        kind,
        FeedConfig {
            kind: Some(kind),
            url: a[1].clone(),
            credential: std::env::var("FEED_TOKEN").ok(),
            options: serde_json::json!({}),
            ..Default::default()
        },
    );
    let v = c.versions(&a[2]).await.expect("versions");
    println!("{} versions; newest:", v.len());
    for x in v.iter().take(5) {
        println!(
            "  {} published {:?} listed {} moderated {:?} prerelease {}",
            x.version, x.published_at, x.listed, x.moderated_ok, x.prerelease
        );
    }
    let ver = a.get(3).cloned().unwrap_or_else(|| v[0].version.clone());
    if kind.is_nuget() && std::env::var("CONVERT").is_ok() {
        let x = v.iter().find(|x| x.version == ver).expect("version");
        let d = mdm_feeds::fetch::download(&c, x.download_url.as_deref().expect("url"), 200 << 20)
            .await
            .expect("download");
        if let Some((algo, h)) = &x.package_hash {
            println!(
                "package hash {algo} ok: {:?}",
                mdm_feeds::fetch::verify_package_hash(algo, h, &d.bytes)
            );
        }
        let pkg = mdm_feeds::choco::Package::open(d.bytes).expect("nupkg");
        let mut r = mdm_feeds::choco::convert(&pkg, true);
        if std::env::var("SCRIPT").is_ok() {
            println!("{}", r.script.clone().unwrap_or_default());
        }
        r.script = None;
        println!("{}", serde_json::to_string_pretty(&r).unwrap());
    }
    if !kind.is_nuget() {
        println!("published_at {:?}", c.published_at(&a[2], &ver).await);
        let r = c
            .resolve_winget(&a[2], &ver, &Default::default())
            .await
            .expect("resolve");
        println!("{}", serde_json::to_string_pretty(&r).unwrap());
    }
}
