// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Rolling back to an older release: its migrations run on a database a newer release already
//! migrated further (docs/UPGRADING.md, "Roll back").
use sqlx::PgPool;

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn an_older_release_starts_on_a_newer_database(pool: PgPool) {
    // A migration this build doesn't know, as a newer release would have left it.
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (99991231000000, 'from a newer release', true, '\\x00'::bytea, 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    mdm_db::migrate(&pool)
        .await
        .expect("the older release starts");
    // And it still refuses a database whose own migrations were changed.
    sqlx::query("UPDATE _sqlx_migrations SET checksum = '\\x00'::bytea WHERE version = (SELECT min(version) FROM _sqlx_migrations)")
        .execute(&pool)
        .await
        .unwrap();
    assert!(mdm_db::migrate(&pool).await.is_err());
}
