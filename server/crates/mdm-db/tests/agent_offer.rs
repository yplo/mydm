// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Which agent packages the install scripts name after the publisher's index brings a new
//! version: the newest one that can be had, stored or not (15 Dec 2026: an updated server kept
//! offering the agents it had stored before).

use mdm_core::updates::AgentIndex;
use mdm_core::DEFAULT_TENANT_ID as T;
use mdm_db::{agent_updates as db, apps};
use serde_json::json;
use sqlx::PgPool;

fn index(serial: u64, version: &str, packages: &[(&str, &str)]) -> AgentIndex {
    let now = chrono::Utc::now();
    let packages: Vec<_> = packages
        .iter()
        .map(|(f, sha)| json!({"flavour": f, "sha256": sha, "size": 1, "url": format!("https://x.example/{version}/{f}")}))
        .collect();
    serde_json::from_value(json!({
        "format": "agent_index@1", "serial": serial,
        "published_at": now, "expires_at": now + chrono::Duration::days(30),
        "agents": [{"version": version, "packages": packages}],
    }))
    .unwrap()
}

/// The package is fetched, as staging or mdm-api record it.
async fn store(pool: &PgPool, sha: &str) {
    let p = db::package(pool, T, sha).await.unwrap().unwrap();
    let mut conn = pool.acquire().await.unwrap();
    db::mark_cached(&mut conn, T, &p, "test").await.unwrap();
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn install_scripts_name_the_newest_package(pool: PgPool) {
    let [deb_old, deb_new, msi_old, msi_new, rpm_new, deb_older] =
        ["a", "b", "c", "d", "e", "f"].map(|c| c.repeat(64));
    let mut conn = pool.acquire().await.unwrap();
    let first = index(
        1,
        "26.12.2",
        &[("deb-x86_64", &deb_old), ("msi-x86_64", &msi_old)],
    );
    db::upsert_packages(&mut conn, T, &first, false)
        .await
        .unwrap();
    store(&pool, &deb_old).await;
    store(&pool, &msi_old).await;

    // A server update brings the next version: every flavour moves at once, before anything of
    // it is stored, and 26.12.16 is newer than 26.12.2 (numbers, not text).
    let next = index(
        2,
        "26.12.16",
        &[
            ("deb-x86_64", &deb_new),
            ("msi-x86_64", &msi_new),
            ("rpm-x86_64", &rpm_new),
        ],
    );
    db::upsert_packages(&mut conn, T, &next, true)
        .await
        .unwrap();
    let offered = apps::current_desktop_packages(&pool, T).await.unwrap();
    assert_eq!(offered["deb-x86_64"], deb_new);
    assert_eq!(offered["msi-x86_64"], msi_new);
    assert_eq!(offered["rpm-x86_64"], rpm_new);

    // Storing one changes nothing: the scripts (and their hash in copied commands) stay as they are.
    store(&pool, &deb_new).await;
    assert_eq!(
        apps::current_desktop_packages(&pool, T).await.unwrap(),
        offered
    );

    // An older listed version never replaces a stored newer one.
    let older = index(3, "26.12.1", &[("deb-x86_64", &deb_older)]);
    db::upsert_packages(&mut conn, T, &older, false)
        .await
        .unwrap();
    assert_eq!(
        apps::current_desktop_packages(&pool, T).await.unwrap(),
        offered
    );

    // A package that can't be downloaded falls back to the stored one; a flavour without a
    // stored one keeps its name, so the next device that asks tries again.
    for sha in [&msi_new, &rpm_new] {
        for _ in 0..3 {
            db::mark_failed(&mut conn, T, sha, "no route")
                .await
                .unwrap();
        }
    }
    let after = apps::current_desktop_packages(&pool, T).await.unwrap();
    assert_eq!(after["msi-x86_64"], msi_old);
    assert_eq!(after["rpm-x86_64"], rpm_new);

    // Wanted again (Fetch in the console): offered again.
    db::want(&mut conn, T, &msi_new, "test").await.unwrap();
    let again = apps::current_desktop_packages(&pool, T).await.unwrap();
    assert_eq!(again["msi-x86_64"], msi_new);
}
