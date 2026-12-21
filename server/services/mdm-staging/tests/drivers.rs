// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Driver updates on staging (PLAN.md, "Driver updates from Windows Update"), as the restricted
//! staging role, against a local catalog serving the same hand-written pages as
//! `mdm-feeds/tests/msucatalog.rs`: the fleet's hardware ID is looked up (metadata only, nothing
//! downloaded), and once a driver is approved its file is downloaded, checked against the
//! catalog's hashes and kept in the content store; a file over the space left is refused.

mod common;

use axum::{
    extract::{Query, State},
    routing::{get, post},
    Form, Router,
};
use base64::Engine;
use chrono::Utc;
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::json;
use sha2::Digest;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const PAGES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures/msucatalog"
);
const SIGNED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures/authenticode"
);
const DRIVER: &str = "11111111-aaaa-4bbb-8ccc-000000000001";

fn page(name: &str) -> String {
    std::fs::read_to_string(format!("{PAGES}/{name}")).unwrap()
}

struct Catalog {
    base: String,
    cab: Mutex<Vec<u8>>,
    searches: Mutex<Vec<String>>,
    downloads: Mutex<usize>,
    /// Serve a page the reader doesn't know (the catalog's layout changed).
    broken: std::sync::atomic::AtomicBool,
    /// Answer searches for hardware other than the known-good one with "no results" ...
    no_driver: std::sync::atomic::AtomicBool,
    /// ... or every search (the catalog has a bad moment).
    nothing: std::sync::atomic::AtomicBool,
}

async fn search(State(c): State<Arc<Catalog>>, Query(q): Query<HashMap<String, String>>) -> String {
    let q = q.get("q").cloned().unwrap_or_default();
    c.searches.lock().unwrap().push(q.clone());
    if c.broken.load(std::sync::atomic::Ordering::SeqCst) {
        return "<html><body><div id=\"newCatalog\">Results</div></body></html>".into();
    }
    let on = |b: &std::sync::atomic::AtomicBool| b.load(std::sync::atomic::Ordering::SeqCst);
    if on(&c.nothing) || (on(&c.no_driver) && q != mdm_feeds::msucatalog::CANARY_QUERY) {
        return page("empty.html");
    }
    // This year has nothing; last year has the driver.
    if q.ends_with(&Utc::now().format("%Y").to_string()) {
        page("empty.html")
    } else {
        page("search.html")
    }
}

async fn details(Query(q): Query<HashMap<String, String>>) -> (axum::http::StatusCode, String) {
    match q.get("updateid").map(String::as_str) {
        Some(DRIVER) => (axum::http::StatusCode::OK, page("details.html")),
        // The other rows of the search page: an older version of the same driver.
        Some(id) => (
            axum::http::StatusCode::OK,
            page("details.html")
                .replace("11111111-AAAA-4bbb-8ccc-000000000001", id)
                .replace("12.19.2.68", "12.19.2.66"),
        ),
        None => (axum::http::StatusCode::NOT_FOUND, String::new()),
    }
}

async fn dialog(State(c): State<Arc<Catalog>>, Form(_f): Form<HashMap<String, String>>) -> String {
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    page("download.html")
        .replace("'URL'", &format!("'{}/files/x.cab'", c.base))
        .replace(
            "'SHA1'",
            &format!("'{}'", b64(&sha1_of(&c.cab.lock().unwrap()))),
        )
        .replace(
            "'SHA256'",
            &format!("'{}'", b64(&sha2::Sha256::digest(&*c.cab.lock().unwrap()))),
        )
}

fn sha1_of(b: &[u8]) -> Vec<u8> {
    use sha1::Digest as _;
    sha1::Sha1::digest(b).to_vec()
}

async fn catalog(cab: Vec<u8>) -> Arc<Catalog> {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let c = Arc::new(Catalog {
        base,
        cab: Mutex::new(cab),
        searches: Mutex::default(),
        downloads: Mutex::default(),
        broken: Default::default(),
        no_driver: Default::default(),
        nothing: Default::default(),
    });
    let app = Router::new()
        .route("/Search.aspx", get(search))
        .route("/ScopedViewInline.aspx", get(details))
        .route("/DownloadDialog.aspx", post(dialog))
        .route(
            "/files/x.cab",
            get(|State(c): State<Arc<Catalog>>| async move {
                *c.downloads.lock().unwrap() += 1;
                c.cab.lock().unwrap().clone()
            }),
        )
        .with_state(c.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    c
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn looks_up_fleet_hardware_and_keeps_approved_drivers(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // Signed test cabinets from mdm-feeds (throwaway roots); the catalog first serves an
    // unsigned one.
    let fx = |n: &str| std::fs::read(format!("{SIGNED}/{n}")).unwrap();
    let cab = fx("good.cab");
    let roots = mdm_feeds::authenticode::Roots::from_der(vec![fx("root.cer")]);
    let cat = catalog(fx("unsigned.cab")).await;
    std::env::set_var("MDM_DRIVER_CATALOG_URL", &cat.base);

    // A Windows PC reporting its network adapter, and one that reports no hardware (older agent).
    for (serial, report) in [("A", true), ("B", false)] {
        let id = Uuid::now_v7();
        sqlx::query("INSERT INTO devices (id, tenant_id, platform, status, hostname) VALUES ($1, $2, 'windows', 'active', $3)")
            .bind(id)
            .bind(DEFAULT_TENANT_ID)
            .bind(format!("pc-{serial}"))
            .execute(&pool)
            .await
            .unwrap();
        if report {
            let mut conn = pool.acquire().await.unwrap();
            let r: mdm_core::api::InventoryReport = serde_json::from_value(json!({"sections": {
                "hardware": {"manufacturer": "Example Boards", "arch": "x86_64"},
                "pnp_devices": {"devices": [{"instance_id": "PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086\\3&1&0&FE",
                    "hardware_ids": ["PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086&REV_10", "PCI\\VEN_8086&DEV_15BB"],
                    "driver": {"inf": "oem12.inf", "version": "12.19.2.60"}}]}
            }}))
            .unwrap();
            mdm_db::inventory::apply_report(&mut conn, DEFAULT_TENANT_ID, id, &r)
                .await
                .unwrap();
        }
    }

    let content = std::env::temp_dir().join(format!("mdm-staging-drivers-{}", Uuid::now_v7()));
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        egress: Default::default(),
        max_bytes: 10 << 20,
    };

    // The catalog's pages changed: lookups stop at the first page, the lookup stays due, and the
    // status says so (instead of looking like "no drivers").
    cat.broken.store(true, std::sync::atomic::Ordering::SeqCst);
    let s = staging.driver_round_with(Utc::now(), &roots).await.unwrap();
    assert_eq!((s.lookups, s.found, s.errors), (1, 0, 1), "{s:?}");
    // The lookup and the known-good check both failed: a changed page, not one odd answer.
    assert_eq!(cat.searches.lock().unwrap().len(), 2);
    let st = mdm_db::drivers::catalog_status(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert!(st.changed(), "{st:?}");
    let l = mdm_db::drivers::lookups(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert!(l[0].checked_at.is_none() && l[0].error.is_some(), "{l:?}");
    // Back to normal (a reader update): the same lookup runs at the next round.
    cat.broken.store(false, std::sync::atomic::Ordering::SeqCst);

    // The catalog answers nothing at all, not even for a known driver: the lookup stays due.
    cat.nothing.store(true, std::sync::atomic::Ordering::SeqCst);
    let s = staging.driver_round_with(Utc::now(), &roots).await.unwrap();
    assert_eq!((s.lookups, s.found, s.errors), (1, 0, 1), "{s:?}");
    let l = mdm_db::drivers::lookups(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert!(l[0].checked_at.is_none() && l[0].error.is_some(), "{l:?}");
    cat.nothing
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // Really no driver for this hardware (the known one is found): recorded as checked.
    cat.no_driver
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let s = staging.driver_round_with(Utc::now(), &roots).await.unwrap();
    assert_eq!((s.lookups, s.found, s.errors), (1, 0, 0), "{s:?}");
    let l = mdm_db::drivers::lookups(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert!(l[0].checked_at.is_some() && l[0].error.is_none(), "{l:?}");
    cat.no_driver
        .store(false, std::sync::atomic::Ordering::SeqCst);
    sqlx::query("UPDATE driver_lookups SET checked_at = NULL")
        .execute(&pool)
        .await
        .unwrap();
    cat.searches.lock().unwrap().clear();

    // Discovery: one lookup, this year then last year, three candidates, nothing downloaded.
    let s = staging.driver_round_with(Utc::now(), &roots).await.unwrap();
    assert_eq!(
        (s.lookups, s.found, s.fetched, s.errors),
        (1, 3, 0, 0),
        "{s:?}"
    );
    let q = cat.searches.lock().unwrap().clone();
    assert_eq!(q.len(), 2);
    assert!(
        q[0].starts_with("PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086 "),
        "{q:?}"
    );
    assert_eq!(*cat.downloads.lock().unwrap(), 0);
    assert!(!mdm_db::drivers::catalog_status(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .changed());
    let all = mdm_db::drivers::list(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap();
    assert_eq!(all.len(), 3);
    let d = all.iter().find(|d| d.update_id == DRIVER).unwrap();
    assert_eq!(d.version.as_deref(), Some("12.19.2.68"));
    assert!(d
        .hardware_ids
        .contains(&"PCI\\VEN_8086&DEV_15BB".to_string()));
    assert_eq!(d.size, Some(295657));
    // Not due again until the recheck interval.
    let s = staging.driver_round_with(Utc::now(), &roots).await.unwrap();
    assert_eq!(s.lookups, 0);

    // Approved: downloaded once, hash-checked, kept.
    let mut conn = pool.acquire().await.unwrap();
    mdm_db::update_approvals::put(
        &mut conn,
        DEFAULT_TENANT_ID,
        &mdm_db::update_approvals::NewApproval {
            item_kind: "driver",
            item_id: DRIVER,
            group_id: None,
            action: "install",
            route: "agent",
            deadline: None,
            rule: None,
        },
        "admin",
    )
    .await
    .unwrap();
    // Not signed: refused with the reason, nothing kept.
    let s = staging.driver_round_with(Utc::now(), &roots).await.unwrap();
    assert_eq!((s.fetched, s.errors), (0, 1), "{s:?}");
    let d = mdm_db::drivers::get(&pool, DEFAULT_TENANT_ID, DRIVER)
        .await
        .unwrap()
        .unwrap();
    assert!(d.file_sha256.is_none());
    assert!(d.fetch_error.unwrap().contains("not signed"));
    // Signed: kept, with who signed it.
    *cat.cab.lock().unwrap() = cab.clone();
    let s = staging.driver_round_with(Utc::now(), &roots).await.unwrap();
    assert_eq!((s.fetched, s.errors), (1, 0), "{s:?}");
    let d = mdm_db::drivers::get(&pool, DEFAULT_TENANT_ID, DRIVER)
        .await
        .unwrap()
        .unwrap();
    let sha = hex::encode(sha2::Sha256::digest(&cab));
    assert_eq!(d.file_sha256.as_deref(), Some(sha.as_str()));
    assert_eq!(d.file_size, Some(cab.len() as i64));
    assert_eq!(d.signer.as_deref(), Some("MyDM Hardware Publisher"));
    assert!(d.signature_checked_at.is_some() && d.signature_error.is_none());
    assert!(staging.store.path(&sha).unwrap().exists());
    assert_eq!(
        mdm_db::drivers::cache_bytes(&pool, DEFAULT_TENANT_ID)
            .await
            .unwrap(),
        cab.len() as i64
    );
    let s = staging.driver_round_with(Utc::now(), &roots).await.unwrap();
    assert_eq!(s.fetched, 0);
    assert_eq!(*cat.downloads.lock().unwrap(), 2);

    // A second approved driver that doesn't fit in the space left: refused with the reason.
    let other = mdm_db::drivers::list(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.update_id != DRIVER)
        .unwrap();
    mdm_db::update_approvals::put(
        &mut conn,
        DEFAULT_TENANT_ID,
        &mdm_db::update_approvals::NewApproval {
            item_kind: "driver",
            item_id: &other.update_id,
            group_id: None,
            action: "install",
            route: "agent",
            deadline: None,
            rule: None,
        },
        "admin",
    )
    .await
    .unwrap();
    let tiny = mdm_staging::Staging {
        max_bytes: 100,
        ..staging
    };
    let s = tiny.driver_round_with(Utc::now(), &roots).await.unwrap();
    assert_eq!((s.fetched, s.errors), (0, 1), "{s:?}");
    let o = mdm_db::drivers::get(&pool, DEFAULT_TENANT_ID, &other.update_id)
        .await
        .unwrap()
        .unwrap();
    assert!(o.file_sha256.is_none());
    assert!(o.fetch_error.unwrap().contains("larger than"));

    // A file kept before the check existed is checked once: a failure is marked, not removed.
    let third = mdm_db::drivers::list(&pool, DEFAULT_TENANT_ID)
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.update_id != DRIVER && d.update_id != other.update_id)
        .unwrap();
    let old = tiny
        .store
        .put_bytes(&fx("unsigned.cab"), 1 << 20)
        .await
        .unwrap();
    mdm_db::drivers::set_file(
        &mut conn,
        DEFAULT_TENANT_ID,
        &third.update_id,
        "https://x/y.cab",
        None,
        &old.sha256,
        197,
    )
    .await
    .unwrap();
    tiny.driver_round_with(Utc::now(), &roots).await.unwrap();
    let t = mdm_db::drivers::get(&pool, DEFAULT_TENANT_ID, &third.update_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        t.signature_error
            .as_deref()
            .unwrap_or_default()
            .contains("not signed"),
        "{t:?}"
    );
    assert_eq!(t.file_sha256.as_deref(), Some(old.sha256.as_str()));
    // Checked once only.
    let checked = t.signature_checked_at;
    tiny.driver_round_with(Utc::now(), &roots).await.unwrap();
    let t = mdm_db::drivers::get(&pool, DEFAULT_TENANT_ID, &third.update_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(t.signature_checked_at, checked);
    let _ = std::fs::remove_dir_all(&content);
}
