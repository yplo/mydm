// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the content store held and what its volume had free, one row a day (`storage_daily`), for
//! the projection of when pruning starts (docs/design/storage-limits-and-logging-controls.md,
//! "Projection"). The day's row follows the last check of that day; rows older than
//! [`KEEP_DAYS`] go with the next one written.

use chrono::{Days, NaiveDate};
use mdm_core::storage::{DayUse, Usage};
use sqlx::PgPool;
use uuid::Uuid;

/// Days the projection looks back over.
pub const WINDOW_DAYS: u64 = 30;
/// Days kept.
pub const KEEP_DAYS: u64 = 400;

/// Write today's measurement, over an earlier one of the same day.
pub async fn record(
    pool: &PgPool,
    tenant_id: Uuid,
    today: NaiveDate,
    usage: Usage,
) -> sqlx::Result<()> {
    let bytes = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    sqlx::query(
        "INSERT INTO storage_daily (tenant_id, day, content_bytes, free_bytes)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, day) DO UPDATE
            SET content_bytes = EXCLUDED.content_bytes, free_bytes = EXCLUDED.free_bytes",
    )
    .bind(tenant_id)
    .bind(today)
    .bind(bytes(usage.own_bytes))
    .bind(bytes(usage.free_bytes))
    .execute(pool)
    .await?;
    sqlx::query("DELETE FROM storage_daily WHERE tenant_id = $1 AND day < $2")
        .bind(tenant_id)
        .bind(today - Days::new(KEEP_DAYS))
        .execute(pool)
        .await?;
    Ok(())
}

/// The measurements of the last [`WINDOW_DAYS`] days, oldest first.
pub async fn days(pool: &PgPool, tenant_id: Uuid, today: NaiveDate) -> sqlx::Result<Vec<DayUse>> {
    let rows: Vec<(NaiveDate, i64, i64)> = sqlx::query_as(
        "SELECT day, content_bytes, free_bytes FROM storage_daily
          WHERE tenant_id = $1 AND day > $2 AND day <= $3 ORDER BY day",
    )
    .bind(tenant_id)
    .bind(today - Days::new(WINDOW_DAYS))
    .bind(today)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(day, own, free)| DayUse {
            day: day.signed_duration_since(NaiveDate::default()).num_days(),
            own_bytes: own.max(0) as u64,
            free_bytes: free.max(0) as u64,
        })
        .collect())
}
