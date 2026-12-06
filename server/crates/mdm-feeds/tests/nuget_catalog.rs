// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Whole-catalog read of a NuGet v2 feed for the offline search cache (`catalog::fetch`): pages
//! followed through `rel="next"`, newest version per id, unlisted packages left out, a feed that
//! refuses `$select` asked again without it, and a size cap.

use axum::{extract::Query, http::StatusCode, response::IntoResponse, routing::get, Router};
use mdm_feeds::{catalog, FeedClient, FeedConfig, FeedKind};
use std::collections::HashMap;
use std::time::Duration;

fn entry(id: &str, version: &str, title: &str, summary: &str, tags: &str, listed: bool) -> String {
    format!(
        r#"<entry><title type="text">{id}</title><summary type="text">{summary}</summary>
<author><name>Someone</name></author>
<m:properties><d:Id>{id}</d:Id><d:Version>{version}</d:Version><d:Title>{title}</d:Title>
<d:Tags>{tags}</d:Tags><d:ProjectUrl>https://example.org/{id}</d:ProjectUrl>
<d:Published>{}</d:Published></m:properties></entry>"#,
        if listed {
            "2026-11-01T00:00:00"
        } else {
            "1900-01-01T00:00:00"
        }
    )
}

fn page(entries: &[String], next: Option<&str>) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
{}{}</feed>"#,
        next.map(|n| format!(r#"<link rel="next" href="{n}"/>"#))
            .unwrap_or_default(),
        entries.concat()
    )
}

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

fn client(base: &str) -> FeedClient {
    FeedClient::new(
        FeedKind::NugetV2,
        FeedConfig {
            kind: Some(FeedKind::NugetV2),
            url: format!("{base}/api/v2/"),
            ..Default::default()
        },
    )
}

fn limits(max: usize) -> catalog::Limits {
    catalog::Limits {
        page_delay: Duration::from_millis(1),
        max_packages: max,
    }
}

/// Two pages; the second is reached through the skiptoken link. `strict` refuses `$select`.
fn feed(strict: bool) -> Router {
    let h = get(move |Query(q): Query<HashMap<String, String>>| async move {
        if strict && q.contains_key("$select") {
            return (StatusCode::BAD_REQUEST, String::new()).into_response();
        }
        let body = if q.contains_key("$skiptoken") {
            page(
                &[
                    entry(
                        "nanazip",
                        "6.0.0",
                        "NanaZip",
                        "7-Zip derivative",
                        "zip archiver",
                        true,
                    ),
                    entry("gone", "1.0.0", "Gone", "Unlisted", "", false),
                ],
                None,
            )
        } else {
            page(
                &[
                    entry("7zip", "24.8.0", "7-Zip", "Old", "zip", true),
                    entry(
                        "7zip",
                        "25.1.0",
                        "7-Zip",
                        "File archiver",
                        "zip compression",
                        true,
                    ),
                    entry("git", "2.50.0", "git", "Version control", "vcs", true),
                ],
                Some("Packages?$filter=IsLatestVersion&amp;$skiptoken='3','git'"),
            )
        };
        ([("content-type", "application/atom+xml")], body).into_response()
    });
    Router::new()
        .route("/api/v2/Packages()", h.clone())
        .route("/api/v2/Packages", h)
}

#[tokio::test]
async fn reads_every_page_newest_listed_only() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let base = serve(feed(false)).await;
    let cat = catalog::fetch(&client(&base), limits(1000)).await.unwrap();
    let ids: Vec<&str> = cat.packages.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, ["7zip", "git", "nanazip"]);
    let z = &cat.packages[0];
    assert_eq!(z.version, "25.1.0");
    assert_eq!(z.name.as_deref(), Some("7-Zip"));
    assert_eq!(z.description.as_deref(), Some("File archiver"));
    assert_eq!(z.keywords.as_deref(), Some("zip compression"));
    assert_eq!(z.homepage.as_deref(), Some("https://example.org/7zip"));
    assert_eq!(z.publisher.as_deref(), Some("Someone"));
    // The title equal to the id is not kept as a separate name.
    assert_eq!(cat.packages[1].name, None);
    // Same catalog, same digest.
    let again = catalog::fetch(&client(&base), limits(1000)).await.unwrap();
    assert_eq!(cat.digest, again.digest);
}

#[tokio::test]
async fn feeds_refusing_select_are_read_whole() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let base = serve(feed(true)).await;
    let cat = catalog::fetch(&client(&base), limits(1000)).await.unwrap();
    assert_eq!(cat.packages.len(), 3);
}

#[tokio::test]
async fn refuses_a_catalog_over_the_cap() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let base = serve(feed(false)).await;
    let e = catalog::fetch(&client(&base), limits(2)).await.unwrap_err();
    assert!(e.to_string().contains("more than 2 packages"), "{e}");
}
