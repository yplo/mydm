// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Row-level security (docs/design/multi-tenancy.md, "Row-level security"): inside a request's
//! tenant scope a query without its own `tenant_id` filter sees, changes and adds only that
//! tenant's rows; outside a scope (background work) everything stays visible; and every table
//! with a `tenant_id` carries the forced policy, so a new table can't be forgotten.

use mdm_core::DEFAULT_TENANT_ID as A;
use mdm_db::tenant_scope::{guard, scope};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use uuid::Uuid;

async fn two_tenants(pool: &PgPool) -> Uuid {
    let b = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'second') ON CONFLICT DO NOTHING")
        .bind(A)
        .execute(pool)
        .await
        .ok();
    sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'other')")
        .bind(b)
        .execute(pool)
        .await
        .unwrap();
    for (t, name) in [(A, "ours"), (b, "theirs")] {
        sqlx::query("INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, $3)")
            .bind(Uuid::new_v4())
            .bind(t)
            .bind(name)
            .execute(pool)
            .await
            .unwrap();
    }
    b
}

async fn names(pool: &PgPool) -> Vec<String> {
    // Deliberately no tenant filter: the policy has to do it.
    sqlx::query_scalar("SELECT name FROM device_groups ORDER BY name")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_request_sees_only_its_tenant(opts: PgPoolOptions, connect: PgConnectOptions) {
    let pool = guard(opts.max_connections(2))
        .connect_with(connect)
        .await
        .unwrap();
    let b = two_tenants(&pool).await;

    // Background work (no scope): every tenant.
    assert_eq!(names(&pool).await, ["ours", "theirs"]);
    // A request of tenant A: only A's rows, for reads, changes and deletes.
    scope(A, async {
        assert_eq!(names(&pool).await, ["ours"]);
        let changed = sqlx::query("UPDATE device_groups SET name = name || '!'")
            .execute(&pool)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(changed, 1);
        let gone = sqlx::query("DELETE FROM device_groups WHERE name = 'theirs'")
            .execute(&pool)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(gone, 0, "another tenant's row can't be deleted");
        // Adding a row for another tenant is refused.
        let e = sqlx::query("INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, 'x')")
            .bind(Uuid::new_v4())
            .bind(b)
            .execute(&pool)
            .await;
        assert!(e.is_err(), "{e:?}");
        // In a transaction too.
        let mut tx = pool.begin().await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM device_groups")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(n, 1);
        tx.commit().await.unwrap();
    })
    .await;
    // Tenant B sees its own row, untouched.
    scope(b, async { assert_eq!(names(&pool).await, ["theirs"]) }).await;
    // The tenant doesn't stick to a pooled connection after the request.
    assert_eq!(names(&pool).await, ["ours!", "theirs"]);
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn every_tenant_table_has_the_forced_policy(pool: PgPool) {
    let missing: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = current_schema()
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
         WHERE c.relkind = 'r'
           AND NOT (c.relrowsecurity AND c.relforcerowsecurity
                    AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid))
         ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        missing.is_empty(),
        "tables with tenant_id but no forced row-level security (add them in a migration like \
         20261205000900_row_level_security): {missing:?}"
    );
}
