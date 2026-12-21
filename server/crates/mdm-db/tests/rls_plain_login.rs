// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Row-level security for a login that is not a superuser (a managed database): superusers skip
//! every policy, so only such a login shows whether the policy itself works. A test file of its
//! own, because `tenant_scope` remembers per process whether the login can switch to `mdm_app`.

use mdm_core::DEFAULT_TENANT_ID as A;
use mdm_db::tenant_scope::{guard, scope};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use uuid::Uuid;

const ROLE: &str = "mdm_rls_plain_test";

async fn names(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT name FROM device_groups ORDER BY name")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn background_work_and_requests_on_a_plain_login(
    opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let owner = opts.clone().connect_with(connect.clone()).await.unwrap();
    let b = Uuid::new_v4();
    for (t, name) in [(A, "ours"), (b, "theirs")] {
        sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(t)
            .bind(name)
            .execute(&owner)
            .await
            .unwrap();
        sqlx::query("INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, $3)")
            .bind(Uuid::new_v4())
            .bind(t)
            .bind(name)
            .execute(&owner)
            .await
            .unwrap();
    }
    let password = Uuid::new_v4().to_string();
    for sql in [
        format!(
            "DO $$ BEGIN CREATE ROLE {ROLE}; EXCEPTION WHEN duplicate_object THEN NULL; END $$"
        ),
        format!("ALTER ROLE {ROLE} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{password}'"),
        format!("GRANT mdm_app TO {ROLE}"),
    ] {
        sqlx::query(&sql).execute(&owner).await.unwrap();
    }

    let pool = guard(opts.max_connections(1))
        .connect_with(connect.username(ROLE).password(&password))
        .await
        .unwrap();
    // Outside a request, on a new connection and on a used one; inside one, only its tenant.
    for _ in 0..2 {
        assert_eq!(names(&pool).await, ["ours", "theirs"]);
        assert_eq!(scope(A, names(&pool)).await, ["ours"]);
        assert_eq!(scope(b, names(&pool)).await, ["theirs"]);
    }
    pool.close().await;
    sqlx::query(&format!("DROP ROLE {ROLE}"))
        .execute(&owner)
        .await
        .unwrap();
}
