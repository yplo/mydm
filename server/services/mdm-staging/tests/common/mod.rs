// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Shared test helpers.

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

/// A pool connected as a login role that has only the grants `mdm-staging --db-grants` prints,
/// so the tests prove staging works as the restricted role (staging hardening, 30 Nov 2026).
pub async fn staging_role_pool(owner: &PgPool) -> PgPool {
    const ROLE: &str = "mdm_staging_test";
    // Roles are cluster-wide; parallel tests may race to create it.
    sqlx::query(&format!(
        "DO $$ BEGIN CREATE ROLE {ROLE} LOGIN PASSWORD 'staging-test-only';
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$"
    ))
    .execute(owner)
    .await
    .unwrap();
    for stmt in mdm_db::roles::staging_grants(ROLE).unwrap() {
        sqlx::query(&stmt).execute(owner).await.unwrap();
    }
    let opts = (*owner.connect_options())
        .clone()
        .username(ROLE)
        .password("staging-test-only");
    PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
        .unwrap()
}
