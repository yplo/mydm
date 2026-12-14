// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ransomware incidents (docs/contracts/v1.md §47): stored once per device and ID, then `open`
//! until an admin resolves them ([`resolve`]) and again after [`reopen`].

use chrono::{DateTime, Utc};
use mdm_core::ransomware::Incident;
use serde::Serialize;
use sqlx::{types::Json, FromRow, PgConnection, PgPool};
use uuid::Uuid;

pub const RESOLUTIONS: &[&str] = &["malicious", "false_alarm", "test"];

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Row {
    pub id: Uuid,
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    /// What the device reported.
    pub incident: Json<Incident>,
    /// `open` or `resolved`.
    pub status: String,
    /// `malicious`, `false_alarm` or `test`.
    pub resolution: Option<String>,
    pub note: Option<String>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolved_by: Option<String>,
}

/// Stores a report; `false` when it was there already.
pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    i: &Incident,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "INSERT INTO ransomware_incidents (id, tenant_id, device_id, at, verdict, action, program_sha256, data)
         VALUES ($1, $2, $3, $4, $5, $6, lower($7), $8)
         ON CONFLICT (device_id, id) DO NOTHING",
    )
    .bind(i.id)
    .bind(tenant_id)
    .bind(device_id)
    .bind(i.at)
    .bind(i.verdict.as_str())
    .bind(i.action.as_str())
    .bind(&i.program.sha256)
    .bind(Json(i))
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// What to list; `groups` is the caller's scope.
#[derive(Debug, Default)]
pub struct Filter<'a> {
    pub status: Option<&'a str>,
    pub device_id: Option<Uuid>,
    pub groups: Option<&'a [Uuid]>,
    /// Only older than this (paging).
    pub before: Option<DateTime<Utc>>,
    pub limit: i64,
}

const SELECT: &str = "SELECT r.id, r.device_id, d.hostname, d.platform, r.at, r.received_at,
            r.data AS incident, r.status, r.resolution, r.note, r.resolved_at, r.resolved_by
       FROM ransomware_incidents r JOIN devices d ON d.id = r.device_id";

pub async fn list(pool: &PgPool, tenant_id: Uuid, f: &Filter<'_>) -> sqlx::Result<Vec<Row>> {
    sqlx::query_as(&format!(
        "{SELECT}
          WHERE r.tenant_id = $1
            AND ($2::text IS NULL OR r.status = $2)
            AND ($3::uuid IS NULL OR r.device_id = $3)
            AND ($4::uuid[] IS NULL OR d.device_group_id = ANY($4))
            AND ($5::timestamptz IS NULL OR r.at < $5)
          ORDER BY r.at DESC LIMIT $6"
    ))
    .bind(tenant_id)
    .bind(f.status)
    .bind(f.device_id)
    .bind(f.groups)
    .bind(f.before)
    .bind(f.limit)
    .fetch_all(pool)
    .await
}

/// Open incidents, for the warning on every console page.
pub async fn open(pool: &PgPool, tenant_id: Uuid, groups: Option<&[Uuid]>) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM ransomware_incidents r JOIN devices d ON d.id = r.device_id
          WHERE r.tenant_id = $1 AND r.status = 'open'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))",
    )
    .bind(tenant_id)
    .bind(groups)
    .fetch_one(pool)
    .await
}

/// One incident, locked until the transaction ends.
pub async fn get(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Row>> {
    sqlx::query_as(&format!(
        "{SELECT} WHERE r.tenant_id = $1 AND r.device_id = $2 AND r.id = $3 FOR UPDATE OF r"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn resolve(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    id: Uuid,
    resolution: &str,
    note: Option<&str>,
    by: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE ransomware_incidents
            SET status = 'resolved', resolution = $4, note = $5, resolved_at = now(), resolved_by = $6
          WHERE tenant_id = $1 AND device_id = $2 AND id = $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(id)
    .bind(resolution)
    .bind(note)
    .bind(by)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn reopen(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE ransomware_incidents
            SET status = 'open', resolution = NULL, note = NULL, resolved_at = NULL, resolved_by = NULL
          WHERE tenant_id = $1 AND device_id = $2 AND id = $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Deletes resolved incidents received before `cutoff`; open ones stay until someone looked.
pub async fn prune(pool: &PgPool, tenant_id: Uuid, cutoff: DateTime<Utc>) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM ransomware_incidents
          WHERE tenant_id = $1 AND received_at < $2 AND status = 'resolved'",
    )
    .bind(tenant_id)
    .bind(cutoff)
    .execute(pool)
    .await?
    .rows_affected())
}
