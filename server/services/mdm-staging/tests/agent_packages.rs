// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Agent packages from the publisher's index (PLAN.md, "Agent and server updates from the
//! console"): once staging has a package in the content store it records the agent release,
//! as its restricted role. Needs `DATABASE_URL`.

mod common;
use mdm_core::DEFAULT_TENANT_ID;
use mdm_db::agent_updates as db;
use sqlx::PgPool;

async fn listed(owner: &PgPool, sha: &str, version: &str) {
    sqlx::query(
        "INSERT INTO agent_source_packages (tenant_id, sha256, version, flavour, size, url, state, wanted_by, wanted_at)
         VALUES ($1, $2, $3, 'deb-x86_64', 10, $4, 'wanted', 'download', now())",
    )
    .bind(DEFAULT_TENANT_ID)
    .bind(sha)
    .bind(version)
    .bind(format!("https://example.org/mydm-agent_{version}_amd64.deb"))
    .execute(owner)
    .await
    .unwrap();
}

/// The NAS's agent downloads never finished (14 Dec 2026): the package was downloaded every
/// minute, then recording its release failed with "permission denied for table agent_releases".
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn staging_records_downloaded_agent_releases(pool: PgPool) {
    let staging = common::staging_role_pool(&pool).await;
    let new = "a".repeat(64);
    let old = "b".repeat(64);
    listed(&pool, &new, "26.12.14").await;
    listed(&pool, &old, "26.12.2").await;

    let wanted = db::wanted(&staging, DEFAULT_TENANT_ID, false)
        .await
        .unwrap();
    assert_eq!(wanted.len(), 2);
    // The newer one first (it becomes current), then the older one (kept, not current).
    for sha in [&new, &old] {
        let p = wanted.iter().find(|p| &p.sha256 == sha).unwrap();
        let mut tx = staging.begin().await.unwrap();
        db::mark_cached(&mut tx, DEFAULT_TENANT_ID, p, "system:staging")
            .await
            .expect("staging may record the release it downloaded");
        tx.commit().await.unwrap();
    }

    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT version, is_current FROM agent_releases WHERE tenant_id = $1 AND flavour = 'deb-x86_64' ORDER BY version",
    )
    .bind(DEFAULT_TENANT_ID)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            ("26.12.14".to_string(), true),
            ("26.12.2".to_string(), false)
        ]
    );
    let cached: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_source_packages WHERE tenant_id = $1 AND state = 'cached'",
    )
    .bind(DEFAULT_TENANT_ID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cached, 2);
}
