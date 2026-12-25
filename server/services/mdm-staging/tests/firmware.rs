// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Firmware on staging (docs/design/linux-firmware-updates-fwupd.md), as the restricted staging
//! role, against a local copy of a list signed with a throwaway root (mdm-feeds'
//! tests/fixtures/lvfs): nothing is asked while no device reports firmware, the list is read once
//! a day, a list with a foreign signature or an older one is refused, and only an approved file
//! is downloaded and only when it is the one the list names.

mod common;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::get,
    Router,
};
use chrono::{Duration, Utc};
use mdm_core::DEFAULT_TENANT_ID;
use mdm_db::firmware as db;
use mdm_feeds::authenticode::Roots;
use serde_json::json;
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/mdm-feeds/tests/fixtures/lvfs"
);
const GUID: &str = "2082b5e0-7a64-478a-b1b2-e3404fab6dad";

fn fx(n: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{n}")).unwrap()
}

#[derive(Default)]
struct Lvfs {
    jcat: Mutex<Vec<u8>>,
    /// What `dock-1.2.4.cab` answers.
    cab: Mutex<Vec<u8>>,
    asked: Mutex<Vec<String>>,
}

async fn serve(State(l): State<Arc<Lvfs>>, Path(f): Path<String>) -> (StatusCode, Vec<u8>) {
    l.asked.lock().unwrap().push(f.clone());
    match f.as_str() {
        "firmware.xml.zst" => (StatusCode::OK, fx("list.xml.zst")),
        "firmware.xml.zst.jcat" => (StatusCode::OK, l.jcat.lock().unwrap().clone()),
        "dock-1.2.4.cab" => (StatusCode::OK, l.cab.lock().unwrap().clone()),
        _ => (StatusCode::NOT_FOUND, vec![]),
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn reads_the_signed_list_and_keeps_approved_firmware(pool: PgPool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let roots = Roots::from_der(vec![fx("root.cer")]);
    let lvfs = Arc::new(Lvfs {
        jcat: Mutex::new(fx("foreign.jcat")),
        cab: Mutex::new(b"this stands for the dock's cabinet\n9.9.9".to_vec()),
        ..Default::default()
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/firmware.xml.zst", l.local_addr().unwrap());
    let app = Router::new()
        .route("/{file}", get(serve))
        .with_state(lvfs.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let asked = || std::mem::take(&mut *lvfs.asked.lock().unwrap());

    let content = std::env::temp_dir().join(format!("mdm-staging-firmware-{}", Uuid::now_v7()));
    let staging = mdm_staging::Staging {
        pool: common::staging_role_pool(&pool).await,
        tenant_id: DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(&content),
        feed_keys: vec![],
        egress: Default::default(),
        max_bytes: 10 << 20,
    };
    let now = Utc::now();
    let mut conn = pool.acquire().await.unwrap();

    // A Linux PC whose fwupd didn't answer: nothing is asked of the internet.
    let device = Uuid::now_v7();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, status, hostname) VALUES ($1, $2, 'linux', 'active', 'l1')")
        .bind(device)
        .bind(DEFAULT_TENANT_ID)
        .execute(&pool)
        .await
        .unwrap();
    for (section, asks) in [
        (json!({"answered": false, "reason": "no fwupd"}), false),
        (
            json!({"answered": true, "devices": [{"name": "Dock", "guids": [GUID],
                "version": "1.2.2", "version_format": "triplet", "updatable": true}]}),
            true,
        ),
    ] {
        let r: mdm_core::api::InventoryReport =
            serde_json::from_value(json!({"sections": {"firmware": section}})).unwrap();
        mdm_db::inventory::apply_report(&mut conn, DEFAULT_TENANT_ID, device, &r)
            .await
            .unwrap();
        let s = staging
            .firmware_round_with(now, &url, &roots)
            .await
            .unwrap();
        assert_eq!(!asked().is_empty(), asks);
        // The second time the list carries somebody else's signature: refused, and the page says so.
        assert_eq!((s.releases, s.errors), (0, usize::from(asks)), "{s:?}");
    }
    let st = db::status(&pool, DEFAULT_TENANT_ID).await.unwrap();
    assert!(st.error.is_some() && st.ok_at.is_none(), "{st:?}");
    assert!(db::list(&pool, DEFAULT_TENANT_ID).await.unwrap().is_empty());

    // After a failure it is asked again after four hours, not at once.
    *lvfs.jcat.lock().unwrap() = fx("list.jcat");
    staging
        .firmware_round_with(now, &url, &roots)
        .await
        .unwrap();
    assert!(asked().is_empty());
    let now = now + Duration::hours(4);
    let s = staging
        .firmware_round_with(now, &url, &roots)
        .await
        .unwrap();
    assert_eq!((s.releases, s.fetched, s.errors), (2, 0, 0), "{s:?}");
    assert!(!asked().iter().any(|f| f.ends_with(".cab")));
    let st = db::status(&pool, DEFAULT_TENANT_ID).await.unwrap();
    assert!(st.error.is_none() && st.ok_at.is_some(), "{st:?}");
    let all = db::list(&pool, DEFAULT_TENANT_ID).await.unwrap();
    let r = all.iter().find(|r| r.version == "1.2.4").unwrap().clone();
    assert_eq!(
        (r.name.as_str(), r.urgency.as_deref()),
        ("Dock", Some("critical"))
    );
    // Once a day.
    staging
        .firmware_round_with(now + Duration::hours(23), &url, &roots)
        .await
        .unwrap();
    assert!(asked().is_empty());

    // Approved: a file that isn't the one the list names is refused, the right one kept.
    mdm_db::update_approvals::put(
        &mut conn,
        DEFAULT_TENANT_ID,
        &mdm_db::update_approvals::NewApproval {
            item_kind: db::KIND,
            item_id: &r.release_id,
            group_id: None,
            action: "install",
            route: "agent",
            deadline: None,
            rule: None,
        },
        "test",
    )
    .await
    .unwrap();
    let s = staging
        .firmware_round_with(now, &url, &roots)
        .await
        .unwrap();
    assert_eq!((s.fetched, s.errors), (0, 1), "{s:?}");
    let e = db::get(&pool, DEFAULT_TENANT_ID, &r.release_id)
        .await
        .unwrap()
        .unwrap();
    assert!(e.file_sha256.is_none() && e.fetch_error.is_some(), "{e:?}");
    *lvfs.cab.lock().unwrap() = b"this stands for the dock's cabinet\n1.2.4".to_vec();
    let s = staging
        .firmware_round_with(now, &url, &roots)
        .await
        .unwrap();
    assert_eq!((s.fetched, s.errors), (1, 0), "{s:?}");
    let k = db::get(&pool, DEFAULT_TENANT_ID, &r.release_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(k.file_sha256.as_deref(), Some(r.cab_digest.as_str()));
    assert!(k.fetch_error.is_none());
    assert!(staging.store.path(&r.cab_digest).unwrap().exists());
    asked();
    let s = staging
        .firmware_round_with(now, &url, &roots)
        .await
        .unwrap();
    assert_eq!(s, Default::default());
    assert!(asked().is_empty());

    // A signed but older list than the one read before is refused, and what is known stays.
    sqlx::query("UPDATE firmware_catalog_status SET newest_release_at = $1")
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    let s = staging
        .firmware_round_with(now + Duration::hours(24), &url, &roots)
        .await
        .unwrap();
    assert_eq!(s.errors, 1);
    let st = db::status(&pool, DEFAULT_TENANT_ID).await.unwrap();
    assert!(st.error.unwrap().contains("older"));
    assert_eq!(db::list(&pool, DEFAULT_TENANT_ID).await.unwrap().len(), 2);

    // At most the day's downloads, counted per day.
    let day = now.date_naive() + Duration::days(9);
    for want in [true, true, false] {
        assert_eq!(
            db::take_download(&mut conn, DEFAULT_TENANT_ID, day, 2)
                .await
                .unwrap(),
            want
        );
    }
    let next = day + Duration::days(1);
    assert!(db::take_download(&mut conn, DEFAULT_TENANT_ID, next, 2)
        .await
        .unwrap());
    let _ = std::fs::remove_dir_all(content);
}
