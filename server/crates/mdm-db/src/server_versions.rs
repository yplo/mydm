// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The server versions a tenant has run (docs/design/key-setup-and-upgrade-wizards.md, "Part 2:
//! the upgrade wizard"): recorded at each start of `mdm-api`, read by the upgrade wizard.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ServerVersion {
    pub version: String,
    pub first_started_at: DateTime<Utc>,
    pub last_started_at: DateTime<Utc>,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub acknowledged_by: Option<String>,
}

const COLS: &str = "version, first_started_at, last_started_at, acknowledged_at, acknowledged_by";

/// Records that `version` started now.
pub async fn started(pool: &PgPool, tenant_id: Uuid, version: &str) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO server_versions (tenant_id, version) VALUES ($1, $2)
         ON CONFLICT (tenant_id, version) DO UPDATE SET last_started_at = now()",
    )
    .bind(tenant_id)
    .bind(version)
    .execute(pool)
    .await?;
    Ok(())
}

/// Every version this tenant ran, the most recently started first.
pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<ServerVersion>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM server_versions WHERE tenant_id = $1 ORDER BY last_started_at DESC, version"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Marks the upgrade notes of `version` as read. `false` when the version never started.
pub async fn acknowledge(
    conn: &mut sqlx::PgConnection,
    tenant_id: Uuid,
    version: &str,
    actor: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE server_versions SET acknowledged_at = now(), acknowledged_by = $3
          WHERE tenant_id = $1 AND version = $2",
    )
    .bind(tenant_id)
    .bind(version)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}
