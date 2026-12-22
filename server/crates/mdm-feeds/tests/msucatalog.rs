// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Microsoft Update Catalog reader (PLAN.md, "Driver updates from Windows Update"): search,
//! detail and download pages against a local server serving hand-written pages shaped like the
//! catalog's, and one live check (`cargo test -p mdm-feeds --test msucatalog -- --ignored`).

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Form, Router,
};
use base64::Engine;
use mdm_feeds::msucatalog::{self, Details, Target};
use mdm_feeds::{FeedClient, FeedConfig, FeedError, FeedKind};
use sha2::Digest;
use std::collections::HashMap;
use std::sync::Arc;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/msucatalog");

fn page(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).unwrap()
}

const CAB: &[u8] = b"MSCF not really a cabinet";

struct Site {
    base: String,
    download_host: String,
}

async fn search(Query(q): Query<HashMap<String, String>>) -> impl IntoResponse {
    let q = q.get("q").cloned().unwrap_or_default();
    if q.contains("FFFF") {
        page("empty.html")
    } else if q.contains("BROKEN") {
        "<html><body>Service unavailable</body></html>".to_string()
    } else {
        page("search.html")
    }
}

async fn details(Query(q): Query<HashMap<String, String>>) -> impl IntoResponse {
    match q.get("updateid").map(String::as_str) {
        Some("11111111-aaaa-4bbb-8ccc-000000000001") => (StatusCode::OK, page("details.html")),
        _ => (StatusCode::NOT_FOUND, String::new()),
    }
}

async fn dialog(
    State(s): State<Arc<Site>>,
    Form(f): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let ids = f.get("updateIDs").cloned().unwrap_or_default();
    if !ids.contains("11111111-aaaa-4bbb-8ccc-000000000001") {
        return "<html><body></body></html>".to_string();
    }
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    page("download.html")
        .replace("'URL'", &format!("'{}/files/x.cab'", s.download_host))
        .replace("'SHA1'", &format!("'{}'", b64(&sha1::Sha1::digest(CAB))))
        .replace(
            "'SHA256'",
            &format!("'{}'", b64(&sha2::Sha256::digest(CAB))),
        )
}

async fn serve(download_host: Option<&str>) -> (FeedClient, Arc<Site>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let site = Arc::new(Site {
        download_host: download_host
            .map(str::to_string)
            .unwrap_or_else(|| base.clone()),
        base: base.clone(),
    });
    let app = Router::new()
        .route("/Search.aspx", get(search))
        .route("/ScopedViewInline.aspx", get(details))
        .route("/DownloadDialog.aspx", post(dialog))
        .route("/files/x.cab", get(|| async { CAB.to_vec() }))
        .with_state(site.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let c = FeedClient::new(
        FeedKind::Unknown,
        FeedConfig {
            url: base,
            ..Default::default()
        },
    );
    (c, site)
}

#[tokio::test]
async fn search_reads_rows_totals_and_sizes() {
    let (c, _) = serve(None).await;
    let p = msucatalog::search(&c, "PCI\\VEN_8086&DEV_15BB 2026")
        .await
        .unwrap();
    assert_eq!(p.total, Some(3));
    assert!(!p.truncated());
    assert_eq!(p.rows.len(), 3);
    let r = &p.rows[0];
    assert_eq!(r.update_id, "11111111-aaaa-4bbb-8ccc-000000000001");
    assert_eq!(r.title, "Example Net Driver Update (12.19.2.68)");
    assert_eq!(r.classification, "Drivers (Networking)");
    assert_eq!(r.version.as_deref(), Some("12.19.2.68"));
    assert_eq!(r.size, Some(295657));
    assert_eq!(r.last_updated, chrono::NaiveDate::from_ymd_opt(2026, 2, 8));
    assert!(r.products.contains("Upgrade & Servicing Drivers"));
    // "n/a" versions and missing sizes stay empty.
    assert_eq!(p.rows[2].version, None);
    assert_eq!(p.rows[2].size, None);
}

#[tokio::test]
async fn no_results_is_empty_but_a_changed_page_is_an_error() {
    let (c, _) = serve(None).await;
    let p = msucatalog::search(&c, "PCI\\VEN_FFFF&DEV_FFF0 2026")
        .await
        .unwrap();
    assert!(p.rows.is_empty());
    let e = msucatalog::search(&c, "BROKEN").await.unwrap_err();
    assert!(matches!(e, FeedError::Parse(_)), "{e}");
}

#[tokio::test]
async fn details_list_every_hardware_id() {
    let (c, _) = serve(None).await;
    let d = msucatalog::details(&c, "11111111-AAAA-4BBB-8CCC-000000000001")
        .await
        .unwrap();
    assert_eq!(d.update_id, "11111111-aaaa-4bbb-8ccc-000000000001");
    assert_eq!(d.title, "Example Net Driver Update (12.19.2.68)");
    assert_eq!(d.architectures, vec!["AMD64"]);
    assert_eq!(d.classification.as_deref(), Some("Drivers"));
    assert_eq!(
        d.products,
        vec![
            "Windows 11 Client, version 25H2 and later, Servicing Drivers",
            "Windows 11 Client, version 25H2 and later, Upgrade & Servicing Drivers"
        ]
    );
    assert_eq!(d.company.as_deref(), Some("EXAMPLE BOARDS INT'L CORP"));
    assert_eq!(d.manufacturer.as_deref(), Some("Example"));
    assert_eq!(d.driver_class.as_deref(), Some("Networking"));
    assert_eq!(d.models.len(), 2);
    assert_eq!(d.provider.as_deref(), Some("Example"));
    assert_eq!(d.version.as_deref(), Some("12.19.2.68"));
    assert_eq!(d.version_date, chrono::NaiveDate::from_ymd_opt(2026, 2, 8));
    assert_eq!(
        d.hardware_ids,
        vec![
            "pci\\ven_8086&dev_15bb",
            "pci\\ven_8086&dev_15bb&subsys_00008086",
            "pci\\ven_8086&dev_0d4f"
        ]
    );
    assert_eq!(d.restart_behavior.as_deref(), Some("Can request restart"));
    assert_eq!(d.may_request_user_input, Some(false));
    // Only update IDs are sent; anything else is refused before a request.
    assert!(matches!(
        msucatalog::details(&c, "../x").await,
        Err(FeedError::Refused(_))
    ));
}

#[tokio::test]
async fn download_dialog_gives_link_and_hashes() {
    let (c, site) = serve(None).await;
    let f = msucatalog::download_files(&c, "11111111-aaaa-4bbb-8ccc-000000000001")
        .await
        .unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].url, format!("{}/files/x.cab", site.base));
    assert_eq!(
        f[0].sha1.as_deref(),
        Some(hex::encode(sha1::Sha1::digest(CAB)).as_str())
    );
    assert_eq!(
        f[0].sha256.as_deref(),
        Some(hex::encode(sha2::Sha256::digest(CAB)).as_str())
    );
    assert_eq!(
        f[0].file_name,
        "11111111-aaaa-4bbb-8ccc-000000000001_example.cab"
    );
    let none = msucatalog::download_files(&c, "22222222-aaaa-4bbb-8ccc-000000000001").await;
    assert!(matches!(none, Err(FeedError::NotFound(_))));
}

#[tokio::test]
async fn download_links_elsewhere_are_refused() {
    let (c, _) = serve(Some("https://downloads.example.com")).await;
    let e = msucatalog::download_files(&c, "11111111-aaaa-4bbb-8ccc-000000000001")
        .await
        .unwrap_err();
    assert!(matches!(e, FeedError::Refused(_)), "{e}");
}

fn d(id: &str, version: &str, company: &str, modified: (i32, u32, u32)) -> Details {
    Details {
        update_id: id.into(),
        version: Some(version.into()),
        company: Some(company.into()),
        provider: Some("Intel".into()),
        architectures: vec!["AMD64".into()],
        products: vec!["Windows 11 Client, version 24H2 and later, Servicing Drivers".into()],
        hardware_ids: vec!["pci\\ven_8086&dev_15bb".into()],
        last_modified: chrono::NaiveDate::from_ymd_opt(modified.0, modified.1, modified.2),
        ..Default::default()
    }
}

#[test]
fn choose_prefers_newest_then_the_computers_maker() {
    let all = vec![
        d("a", "12.19.2.66", "Dell Inc.", (2025, 11, 15)),
        d(
            "b",
            "12.19.2.68",
            "BIOSTAR MICROTECH INT'L CORP",
            (2026, 2, 8),
        ),
        d("c", "12.19.2.68", "Dell Inc.", (2026, 1, 2)),
        d("e", "12.19.2.68", "Intel Corporation", (2026, 2, 9)),
    ];
    let mut t = Target {
        hardware_id: "PCI\\VEN_8086&DEV_15BB",
        manufacturer: Some("Dell"),
        architecture: "AMD64",
        product: Some("Windows 11"),
    };
    assert_eq!(msucatalog::choose(&all, &t).unwrap().update_id, "c");
    // The driver's date goes before its version number.
    let mut dated = all.clone();
    for (d, day) in dated.iter_mut().zip([20, 8, 8, 8]) {
        d.version_date = chrono::NaiveDate::from_ymd_opt(2026, 2, day);
    }
    assert_eq!(msucatalog::choose(&dated, &t).unwrap().update_id, "a");
    // No submission from the maker: the driver's own provider.
    t.manufacturer = Some("LENOVO");
    assert_eq!(msucatalog::choose(&all, &t).unwrap().update_id, "e");
    // Other architecture, product or hardware: nothing.
    t.architecture = "ARM64";
    assert!(msucatalog::choose(&all, &t).is_none());
    t.architecture = "AMD64";
    t.product = Some("Server");
    assert!(msucatalog::choose(&all, &t).is_none());
    t.product = None;
    t.hardware_id = "PCI\\VEN_8086&DEV_0000";
    assert!(msucatalog::choose(&all, &t).is_none());
}

/// The real catalog: a common Intel network adapter has driver updates, details list its
/// hardware ID, and the download link is on Windows Update's download host.
#[tokio::test]
#[ignore]
async fn live_catalog() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let c = FeedClient::new(
        FeedKind::Unknown,
        FeedConfig {
            url: msucatalog::DEFAULT_BASE.into(),
            ..Default::default()
        },
    );
    let hw = "PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086";
    let p = msucatalog::search(&c, &msucatalog::query_for(hw, Some(2026)))
        .await
        .unwrap();
    assert!(!p.rows.is_empty(), "no 2026 rows for {hw}");
    let r = &p.rows[0];
    let d = msucatalog::details(&c, &r.update_id).await.unwrap();
    assert!(
        d.hardware_ids.iter().any(|h| h == &hw.to_ascii_lowercase()),
        "{d:?}"
    );
    assert!(d.version.is_some() && d.provider.is_some(), "{d:?}");
    let f = msucatalog::download_files(&c, &r.update_id).await.unwrap();
    assert!(
        f[0].url.starts_with("https://") && f[0].sha256.is_some(),
        "{f:?}"
    );
    let empty = msucatalog::search(&c, "PCI\\VEN_FFFF&DEV_FFF0 2026")
        .await
        .unwrap();
    assert!(empty.rows.is_empty());
}
