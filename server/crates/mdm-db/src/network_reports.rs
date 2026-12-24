// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Network troubleshooter reports (docs/design/network-troubleshooter.md): insert-only, one per
//! device and start time, pruned by the nightly history cleanup.

use chrono::{DateTime, Utc};
use mdm_core::netcheck::Report;
use serde::Serialize;
use sqlx::{types::Json, FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Row {
    pub device_id: Uuid,
    pub started_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub trigger: String,
    pub recovered_by: Option<String>,
    pub relaxed: bool,
    pub report: Json<Report>,
}

fn word<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}

/// Stores a report; `false` when the device sent it before.
pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    r: &Report,
) -> sqlx::Result<bool> {
    let started = DateTime::<Utc>::from_timestamp(r.started_at, 0).unwrap_or_else(Utc::now);
    let relaxed = r.steps.iter().any(|s| s.ran && !s.settings.is_empty());
    Ok(sqlx::query(
        "INSERT INTO device_network_reports (tenant_id, device_id, started_at, trigger, recovered_by, relaxed, report)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (device_id, started_at) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(started)
    .bind(word(&r.trigger))
    .bind(r.recovered_by.as_ref().map(word))
    .bind(relaxed)
    .bind(Json(r))
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// A device's newest reports.
pub async fn for_device(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<Row>> {
    sqlx::query_as(
        "SELECT device_id, started_at, received_at, trigger, recovered_by, relaxed, report
           FROM device_network_reports WHERE tenant_id = $1 AND device_id = $2
          ORDER BY started_at DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}
