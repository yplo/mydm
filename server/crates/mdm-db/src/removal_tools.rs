// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal tools of antivirus makers (table `removal_tools`; docs/design/remove-installed-apps.md,
//! part 3): asked for by `mdm-api`, downloaded by `mdm-staging` or uploaded by an admin. A copy
//! that is there stays in use while a newer one is fetched.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Stored {
    pub tool: String,
    pub status: String,
    pub sha256: Option<String>,
    pub size: Option<i64>,
    pub stored_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
    pub requested_by: String,
    pub updated_at: DateTime<Utc>,
}

const COLS: &str = "tool, status, sha256, size, stored_at, error, requested_by, updated_at";

/// A download left `downloading` this long belongs to a staging that stopped.
const STALE: &str = "interval '1 hour'";

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Stored>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM removal_tools WHERE tenant_id = $1 ORDER BY tool"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Ask staging for a tool. False when it is being fetched already.
pub async fn request(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    tool: &str,
    by: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(&format!(
        "INSERT INTO removal_tools (tenant_id, tool, requested_by) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, tool) DO UPDATE
            SET status = 'queued', error = NULL, requested_by = $3, updated_at = now()
          WHERE removal_tools.status IN ('stored', 'failed')
             OR removal_tools.status = 'downloading' AND removal_tools.updated_at < now() - {STALE}"
    ))
    .bind(tenant_id)
    .bind(tool)
    .bind(by)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Takes a waiting tool for staging: its id.
pub async fn claim(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(&format!(
        "UPDATE removal_tools SET status = 'downloading', updated_at = now()
          WHERE tenant_id = $1 AND tool = (
            SELECT tool FROM removal_tools
             WHERE tenant_id = $1
               AND (status = 'queued' OR status = 'downloading' AND updated_at < now() - {STALE})
             ORDER BY updated_at LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING tool"
    ))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

pub async fn set_failed(
    pool: &PgPool,
    tenant_id: Uuid,
    tool: &str,
    error: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE removal_tools SET status = 'failed', error = $3, updated_at = now()
          WHERE tenant_id = $1 AND tool = $2",
    )
    .bind(tenant_id)
    .bind(tool)
    .bind(error.chars().take(500).collect::<String>())
    .execute(pool)
    .await?;
    Ok(())
}

/// The file of a tool, from staging or an upload.
pub async fn set_stored(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    tool: &str,
    sha256: &str,
    size: i64,
    by: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO removal_tools (tenant_id, tool, status, sha256, size, stored_at, requested_by)
         VALUES ($1, $2, 'stored', $3, $4, now(), $5)
         ON CONFLICT (tenant_id, tool) DO UPDATE
            SET status = 'stored', sha256 = $3, size = $4, stored_at = now(), error = NULL,
                updated_at = now()",
    )
    .bind(tenant_id)
    .bind(tool)
    .bind(sha256)
    .bind(size)
    .bind(by)
    .execute(conn)
    .await?;
    Ok(())
}
