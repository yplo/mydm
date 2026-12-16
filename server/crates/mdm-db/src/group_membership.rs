// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The counter of signed group lists (`group_membership@1`, docs/contracts/v1.md §7).
use sqlx::PgConnection;
use uuid::Uuid;

/// The next counter for a tenant's group lists: larger than every one before it (the row lock
/// orders concurrent callers), and at least the server's clock in microseconds, so a database
/// restored from a backup doesn't hand out counters devices have already seen.
pub async fn next_counter(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "INSERT INTO group_membership_counters AS c (tenant_id, counter)
         VALUES ($1, (extract(epoch FROM clock_timestamp()) * 1000000)::bigint)
         ON CONFLICT (tenant_id) DO UPDATE
            SET counter = GREATEST(c.counter + 1, EXCLUDED.counter)
         RETURNING counter",
    )
    .bind(tenant_id)
    .fetch_one(conn)
    .await
}
