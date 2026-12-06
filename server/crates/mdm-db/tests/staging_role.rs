// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The staging login role mdm-api provisions (MDM_STAGING_DB_PASSWORD): created, password
//! changed on a later start, and limited to staging's grants.

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn provisioned_staging_role_connects_with_limited_rights(pool: PgPool) {
    const ROLE: &str = "mdm_staging_prov_test";
    let connect = |pw: &'static str| {
        let opts = mdm_db::roles::staging_connect_options(
            "postgres://ignored@localhost/x",
            None,
            Some(pw),
        )
        .unwrap();
        // Same server and database as the test pool, as ROLE.
        let base = (*pool.connect_options()).clone();
        assert_eq!(opts.get_username(), mdm_db::roles::STAGING_ROLE);
        let opts = base.username(ROLE).password(pw);
        async move {
            PgPoolOptions::new()
                .max_connections(1)
                .connect_with(opts)
                .await
        }
    };
    mdm_db::roles::provision_staging(&pool, ROLE, "first-password-0123456789")
        .await
        .unwrap();
    let staging = connect("first-password-0123456789").await.unwrap();
    assert!(mdm_db::roles::schema_ready(&staging).await.unwrap());
    sqlx::query("SELECT count(*) FROM app_feeds")
        .execute(&staging)
        .await
        .unwrap();
    let e = sqlx::query("SELECT count(*) FROM signing_keys")
        .execute(&staging)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("permission denied"), "{e}");
    staging.close().await;
    // A later start with another password changes it; the old one stops working.
    mdm_db::roles::provision_staging(&pool, ROLE, "second-password-0123456789")
        .await
        .unwrap();
    assert!(connect("first-password-0123456789").await.is_err());
    connect("second-password-0123456789").await.unwrap();
    // A role name that isn't a plain identifier is refused.
    assert!(mdm_db::roles::staging_grants("x; DROP TABLE devices").is_err());
}
