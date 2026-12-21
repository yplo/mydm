// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The history tables split by month (docs/design/scalability-device-side-decisions-queues-and-
//! server-pools.md, "Build spec: monthly partitions"): an upgrade keeps every row, pruning never
//! touches another month, and months go whole except for what always stays.
use chrono::{Duration, Utc};
use mdm_db::cleanup::{self, HISTORY};
use sqlx::PgPool;
use uuid::Uuid;

const SPLIT: i64 = 20261219000100;
const TABLES: [&str; 3] = ["device_reports", "inventory_changes", "compliance_results"];

async fn sql(pool: &PgPool, q: &str) {
    sqlx::raw_sql(q)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{q}: {e}"));
}

async fn count(pool: &PgPool, q: &str) -> i64 {
    sqlx::query_scalar(q)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{q}: {e}"))
}

async fn device(pool: &PgPool, tenant: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO devices (id, tenant_id, platform, hostname, serial) VALUES ($1, $2, 'linux', 'h', 'SN')")
        .bind(id)
        .bind(tenant)
        .execute(pool)
        .await
        .unwrap();
    id
}

async fn second_tenant(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'second')")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    id
}

/// One row in each table, dated `at` (an SQL expression).
async fn rows_at(pool: &PgPool, t: Uuid, d: Uuid, at: &str) {
    sql(pool, &format!(
        "INSERT INTO device_reports (tenant_id, device_id, observed_at, received_at) VALUES ('{t}', '{d}', {at}, {at});
         INSERT INTO inventory_changes (tenant_id, device_id, section, item, change, observed_at, received_at)
              VALUES ('{t}', '{d}', 'os', '', 'changed', {at}, {at});
         INSERT INTO compliance_results (tenant_id, device_id, setting_id, profile_id, profile_version, rule_id, outcome, checked_at)
              VALUES ('{t}', '{d}', 's', 'p', 1, 'r', 'pass', {at});"
    ))
    .await;
}

/// A month of its own for September 2025, as a server that ran since then would have: the table
/// from before the split then starts in October.
async fn old_month(pool: &PgPool, table: &str, col: &str) {
    sql(pool, &format!(
        "BEGIN;
         SET LOCAL mdm.history_prune = 'partitioned';
         DO $$ DECLARE hi text; BEGIN
             SELECT substring(pg_get_expr(relpartbound, oid) FROM 'TO \\(''([^'']+)''\\)') INTO hi
               FROM pg_class WHERE oid = '{table}_before_split'::regclass;
             ALTER TABLE {table} DETACH PARTITION {table}_before_split;
             CREATE TABLE {table}_y2025m09 PARTITION OF {table} FOR VALUES FROM ('2025-09-01Z') TO ('2025-10-01Z');
             INSERT INTO {table}_y2025m09 SELECT * FROM {table}_before_split WHERE {col} < '2025-10-01Z';
             DELETE FROM {table}_before_split WHERE {col} < '2025-10-01Z';
             EXECUTE format('ALTER TABLE {table} ATTACH PARTITION {table}_before_split FOR VALUES FROM (''2025-10-01Z'') TO (%L)', hi);
         END $$;
         COMMIT;"
    ))
    .await;
}

fn rule(table: &str) -> &'static cleanup::HistoryRule {
    HISTORY.iter().find(|r| r.table == table).unwrap()
}

#[sqlx::test(migrations = false)]
async fn an_upgrade_keeps_every_row(pool: PgPool) {
    for m in mdm_db::MIGRATOR.iter().filter(|m| m.version < SPLIT) {
        sql(&pool, &m.sql).await;
    }
    let a = mdm_core::DEFAULT_TENANT_ID;
    let b = second_tenant(&pool).await;
    let (da, db) = (device(&pool, a).await, device(&pool, b).await);
    for (t, d) in [(a, da), (b, db)] {
        for at in [
            "now() - interval '400 days'",
            "now() - interval '40 days'",
            "now()",
            "now() + interval '2 years'",
        ] {
            rows_at(&pool, t, d, at).await;
        }
    }
    let sum = |t: &str| format!("SELECT (count(*) * 1000 + sum(id))::bigint FROM {t}");
    let mut before = vec![];
    for t in TABLES {
        before.push(count(&pool, &sum(t)).await);
    }
    let m = mdm_db::MIGRATOR
        .iter()
        .find(|m| m.version == SPLIT)
        .unwrap();
    sql(&pool, &m.sql).await;
    for (t, n) in TABLES.iter().zip(before) {
        assert_eq!(count(&pool, &sum(t)).await, n, "{t}");
        // The clock that is two years ahead waits in the default partition.
        assert_eq!(
            count(&pool, &format!("SELECT count(*) FROM {t}_default")).await,
            2,
            "{t}"
        );
        // The same indexes as before, by name, and valid on every month.
        let invalid = count(
            &pool,
            &format!(
                "SELECT count(*) FROM pg_index WHERE NOT indisvalid AND indrelid = '{t}'::regclass"
            ),
        )
        .await;
        assert_eq!(invalid, 0, "{t}");
        assert!(
            count(
                &pool,
                &format!("SELECT count(*) FROM pg_indexes WHERE tablename = '{t}'")
            )
            .await
                >= 3,
            "{t}"
        );
    }
    // New rows get new ids from the same sequence.
    rows_at(&pool, a, da, "now()").await;
    for t in TABLES {
        assert_eq!(
            count(
                &pool,
                &format!("SELECT count(*) - count(DISTINCT id) FROM {t}")
            )
            .await,
            0
        );
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn pruning_never_touches_another_month(pool: PgPool) {
    let t = mdm_core::DEFAULT_TENANT_ID;
    let d = device(&pool, t).await;
    rows_at(&pool, t, d, "'2025-09-10Z'").await;
    for (table, col) in [
        ("device_reports", "received_at"),
        ("inventory_changes", "received_at"),
        ("compliance_results", "checked_at"),
    ] {
        old_month(&pool, table, col).await;
    }
    rows_at(&pool, t, d, "now()").await;
    for table in TABLES {
        // The old row and today's lie at the same place of their month's file or could: make sure.
        let places = count(
            &pool,
            &format!("SELECT count(DISTINCT tableoid) FROM {table}"),
        )
        .await;
        assert_eq!(places, 2, "{table}");
        // The previous release's statement is refused, so a server rolled back deletes nothing.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('mdm.history_prune', 'on', true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let old = sqlx::query(&format!(
            "DELETE FROM {table} WHERE ctid IN (SELECT ctid FROM {table} LIMIT 1)"
        ))
        .execute(&mut *tx)
        .await;
        assert!(old.is_err(), "{table}");
        drop(tx);
        let gone = cleanup::prune_history(&pool, t, rule(table), Utc::now() - Duration::days(90))
            .await
            .unwrap();
        assert_eq!(gone, 1, "{table}");
        let left = count(
            &pool,
            &format!(
                "SELECT count(*) FROM {table} t WHERE tableoid <> '{table}_y2025m09'::regclass"
            ),
        )
        .await;
        assert_eq!(
            (
                left,
                count(&pool, &format!("SELECT count(*) FROM {table}")).await
            ),
            (1, 1),
            "{table}"
        );
    }
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_month_goes_whole_and_the_newest_stays(pool: PgPool) {
    let a = mdm_core::DEFAULT_TENANT_ID;
    let b = second_tenant(&pool).await;
    // Device 1 still reports; 2 has been silent since September 2025; 3 is another tenant's.
    let (d1, d2, d3) = (
        device(&pool, a).await,
        device(&pool, a).await,
        device(&pool, b).await,
    );
    for (t, d) in [(a, d1), (a, d2), (b, d3)] {
        rows_at(&pool, t, d, "'2025-09-10Z'").await;
        rows_at(&pool, t, d, "'2025-09-20Z'").await;
    }
    rows_at(&pool, a, d1, "now()").await;
    for (table, col, keeps) in [
        ("device_reports", "received_at", true),
        ("compliance_results", "checked_at", true),
        ("inventory_changes", "received_at", false),
    ] {
        old_month(&pool, table, col).await;
        // A cutoff inside the month leaves it alone.
        let none =
            cleanup::drop_history_months(&pool, table, "2025-09-25T00:00:00Z".parse().unwrap())
                .await
                .unwrap();
        assert!(none.is_empty(), "{table}");
        let mut gone = cleanup::drop_history_months(&pool, table, Utc::now() - Duration::days(90))
            .await
            .unwrap();
        gone.sort_by_key(|g| g.0 == b);
        let expect = if keeps {
            vec![(a, 3), (b, 1)]
        } else {
            vec![(a, 4), (b, 2)]
        };
        assert_eq!(gone, expect, "{table}");
        assert_eq!(
            count(
                &pool,
                &format!("SELECT count(*) FROM pg_class WHERE relname = '{table}_y2025m09'")
            )
            .await,
            0
        );
        for d in [d2, d3] {
            let newest = count(
                &pool,
                &format!(
                "SELECT count(*) FROM {table} WHERE device_id = '{d}' AND {col} = '2025-09-20Z'"
            ),
            )
            .await;
            assert_eq!(newest, i64::from(keeps), "{table}");
        }
        assert_eq!(
            count(
                &pool,
                &format!("SELECT count(*) FROM {table} WHERE device_id = '{d1}'")
            )
            .await,
            1
        );
        // Again: nothing left to drop, the newest rows stay where they are.
        assert!(cleanup::drop_history_months(&pool, table, Utc::now())
            .await
            .unwrap()
            .is_empty());
    }
    assert!(cleanup::drop_history_months(&pool, "audit_log", Utc::now())
        .await
        .is_err());
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_month_made_late_takes_its_rows_from_the_default(pool: PgPool) {
    let t = mdm_core::DEFAULT_TENANT_ID;
    let d = device(&pool, t).await;
    let next: String = sqlx::query_scalar(
        "SELECT to_char(now() AT TIME ZONE 'UTC' + interval '2 months', 'YYYY\"m\"MM')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    for table in TABLES {
        sql(&pool, &format!("DROP TABLE {table}_y{next}")).await;
    }
    rows_at(&pool, t, d, "now() + interval '2 months'").await;
    assert_eq!(
        count(&pool, "SELECT count(*) FROM device_reports_default").await,
        1
    );
    assert_eq!(cleanup::make_history_months(&pool).await.unwrap(), 3);
    assert_eq!(cleanup::make_history_months(&pool).await.unwrap(), 0);
    for table in TABLES {
        assert_eq!(
            count(&pool, &format!("SELECT count(*) FROM {table}_default")).await,
            0,
            "{table}"
        );
        assert_eq!(
            count(&pool, &format!("SELECT count(*) FROM {table}_y{next}")).await,
            1,
            "{table}"
        );
    }
}

/// Requests (`mdm_app`) neither drop months nor see another tenant's rows, whether they read the
/// table or a month of it.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn requests_stay_within_their_tenant(pool: PgPool) {
    let a = mdm_core::DEFAULT_TENANT_ID;
    let b = second_tenant(&pool).await;
    let (da, db) = (device(&pool, a).await, device(&pool, b).await);
    rows_at(&pool, a, da, "now()").await;
    rows_at(&pool, b, db, "now()").await;
    let mut c = pool.acquire().await.unwrap();
    sqlx::raw_sql(&format!("SET ROLE mdm_app; SET mdm.tenant_id = '{a}'"))
        .execute(&mut *c)
        .await
        .unwrap();
    for table in TABLES {
        for from in [table.to_string(), format!("{table}_before_split")] {
            let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {from}"))
                .fetch_one(&mut *c)
                .await
                .unwrap();
            assert_eq!(n, 1, "{from}");
        }
    }
    assert!(
        sqlx::query("SELECT * FROM mdm_history_drop_months('device_reports', now())")
            .fetch_all(&mut *c)
            .await
            .is_err()
    );
    sqlx::raw_sql("RESET ROLE; RESET mdm.tenant_id")
        .execute(&mut *c)
        .await
        .unwrap();
}
