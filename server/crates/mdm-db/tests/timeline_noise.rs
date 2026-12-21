// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Migration `20261220000900_timeline_noise` takes out exactly the rows that the change log no
//! longer writes: the cases of `mdm_core::inventory`'s own test, run through the SQL.
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

const CLEANUP: i64 = 20261220000900;

#[sqlx::test(migrations = false)]
async fn the_migration_removes_only_noise(pool: PgPool) {
    for m in mdm_db::MIGRATOR.iter().filter(|m| m.version < CLEANUP) {
        sqlx::raw_sql(&m.sql).execute(&pool).await.unwrap();
    }
    let tenant = mdm_core::DEFAULT_TENANT_ID;
    let device = Uuid::new_v4();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, hostname, serial) VALUES ($1, $2, 'linux', 'h', 'SN')")
        .bind(device)
        .bind(tenant)
        .execute(&pool)
        .await
        .unwrap();
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../mdm-core/tests/data/timeline-noise.json"
    ))
    .unwrap();
    let insert = |c: &Value, change: &'static str, name: String| {
        sqlx::query(
            "INSERT INTO inventory_changes (tenant_id, device_id, section, item, change, old_value, new_value, observed_at, received_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, now(), now() - interval '40 days' * $8)",
        )
        .bind(tenant)
        .bind(device)
        .bind(c["section"].as_str().unwrap().to_string())
        .bind(c["item"].as_str().unwrap().to_string())
        .bind(change)
        .bind((change == "changed").then(|| c["old"].clone()))
        .bind(c["new"].clone())
        // Rows of several months, so more than one partition is cleaned.
        .bind((name.len() % 3) as f64)
    };
    let mut kept = vec![];
    for c in &cases {
        let name = c["name"].as_str().unwrap().to_string();
        insert(c, "changed", name.clone())
            .execute(&pool)
            .await
            .unwrap();
        // A first report is never noise.
        insert(c, "added", name).execute(&pool).await.unwrap();
        if c["changed"] == true {
            kept.push(c["new"].clone());
        }
    }
    let m = mdm_db::MIGRATOR
        .iter()
        .find(|m| m.version == CLEANUP)
        .unwrap();
    sqlx::raw_sql(&m.sql).execute(&pool).await.unwrap();
    let left: Vec<Value> = sqlx::query_scalar(
        "SELECT new_value FROM inventory_changes WHERE change = 'changed' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(left, kept);
    let added: i64 =
        sqlx::query_scalar("SELECT count(*) FROM inventory_changes WHERE change = 'added'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(added as usize, cases.len());
    // The log is append-only again.
    assert!(sqlx::query("DELETE FROM inventory_changes")
        .execute(&pool)
        .await
        .is_err());
}
