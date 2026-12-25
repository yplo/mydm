// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The logins of mdm-device and mdm-broker (docs/design/database-roles-per-service.md): what each
//! may not do, row-level security under them, and that every table has been thought about.

use mdm_core::DEFAULT_TENANT_ID as A;
use mdm_db::roles::{as_broker, as_device, device_tables, DEVICE_NONE};
use mdm_db::tenant_scope::scope;
use sqlx::PgPool;
use std::collections::BTreeSet;
use uuid::Uuid;

async fn refused(pool: &PgPool, sql: &str) {
    let e = sqlx::query(sql).execute(pool).await.unwrap_err();
    let code = e.as_database_error().and_then(|d| d.code()).unwrap();
    assert_eq!(code, "42501", "{sql}: {e}");
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_device_service_is_held_to_its_tables(pool: PgPool) {
    let device = as_device(&pool);
    for t in ["devices", "policy_versions", "signing_keys"] {
        sqlx::query(&format!("SELECT count(*) FROM {t}"))
            .execute(&device)
            .await
            .unwrap();
    }
    for t in DEVICE_NONE {
        refused(&device, &format!("SELECT count(*) FROM {t}")).await;
    }
    refused(&device, "UPDATE policy_versions SET version = 2").await;
    refused(&device, "DELETE FROM audit_log").await;
    refused(&device, "INSERT INTO api_tokens DEFAULT VALUES").await;
    refused(&device, "ALTER TABLE devices DISABLE ROW LEVEL SECURITY").await;
    refused(&device, "CREATE TABLE mine (id int)").await;
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn the_broker_is_held_to_its_tables(pool: PgPool) {
    let broker = as_broker(&pool);
    sqlx::query("SELECT count(*) FROM devices")
        .execute(&broker)
        .await
        .unwrap();
    refused(&broker, "SELECT count(*) FROM signing_key_material").await;
    refused(&broker, "SELECT count(*) FROM admin_users").await;
    refused(&broker, "INSERT INTO issued_certs DEFAULT VALUES").await;
    // Command results go to mdm-device through the ingest queue, which it can't read either.
    refused(&broker, "UPDATE device_commands SET status = 'done'").await;
    refused(&broker, "INSERT INTO audit_log DEFAULT VALUES").await;
    refused(&broker, "SELECT payload FROM ingest_queue").await;
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn row_level_security_binds_the_device_service(pool: PgPool) {
    let b = Uuid::new_v4();
    for (t, name) in [(A, "ours"), (b, "theirs")] {
        sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(t)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, $3)")
            .bind(Uuid::new_v4())
            .bind(t)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
    }
    let device = as_device(&pool);
    let names = || async {
        sqlx::query_scalar::<_, String>("SELECT name FROM device_groups ORDER BY name")
            .fetch_all(&device)
            .await
            .unwrap()
    };
    assert_eq!(scope(A, names()).await, ["ours"]);
    assert_eq!(scope(b, names()).await, ["theirs"]);
    assert_eq!(names().await, ["ours", "theirs"]);
}

/// A migration that adds a table has to say whether `mdm-device` uses it.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn every_table_is_classified_for_the_device_role(pool: PgPool) {
    let real: BTreeSet<String> = sqlx::query_scalar(
        // Monthly partitions of the history tables are reached through their parent, whose
        // rights are the ones checked.
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p') AND NOT c.relispartition",
    )
    .fetch_all(&pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    let used: BTreeSet<String> = device_tables().map(String::from).collect();
    let none: BTreeSet<String> = DEVICE_NONE.iter().map(|t| t.to_string()).collect();
    let both: Vec<_> = used.intersection(&none).collect();
    assert!(both.is_empty(), "in both lists: {both:?}");
    let listed: BTreeSet<String> = used.union(&none).cloned().collect();
    let forgotten: Vec<_> = real.difference(&listed).collect();
    assert!(
        forgotten.is_empty(),
        "add these to DEVICE or DEVICE_NONE in mdm_db::roles: {forgotten:?}"
    );
    let gone: Vec<_> = listed.difference(&real).collect();
    assert!(gone.is_empty(), "no such table: {gone:?}");
}

/// The roles as mdm-api makes them: log in, keep working with a changed password, and wait for
/// the schema instead of changing it.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn a_service_logs_in_with_its_own_role(pool: PgPool) {
    const ROLE: &str = "mdm_device_login_test";
    let connect = |pw: &'static str| {
        let o = (*pool.connect_options())
            .clone()
            .username(ROLE)
            .password(pw);
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(o)
    };
    let grants = || mdm_db::roles::device_grants(ROLE).unwrap();
    for pw in ["first-password-0123456789", "second-password-0123456789"] {
        mdm_db::roles::provision(&pool, ROLE, pw, grants())
            .await
            .unwrap();
        let own = connect(pw).await.unwrap();
        mdm_db::migrate_or_wait(&own).await.unwrap();
        refused(&own, "SET ROLE mdm_app").await;
        refused(&own, "SELECT count(*) FROM admin_users").await;
        own.close().await;
    }
    sqlx::query(&format!("DROP OWNED BY {ROLE}"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!("DROP ROLE {ROLE}"))
        .execute(&pool)
        .await
        .unwrap();
}
