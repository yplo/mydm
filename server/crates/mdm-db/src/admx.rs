// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Imported Administrative Templates (docs/contracts/v1.md §16). One row per file and tenant,
//! replaced when the same file is imported again.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct TemplateInfo {
    pub file_name: String,
    pub namespace: String,
    pub revision: String,
    pub languages: Vec<String>,
    pub sha256: String,
    pub policy_count: i32,
    pub imported_by: String,
    pub imported_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow)]
pub struct TemplateRow {
    pub file_name: String,
    pub admx: String,
    pub adml: Value,
}

pub struct NewTemplate<'a> {
    pub file_name: &'a str,
    pub namespace: &'a str,
    pub revision: &'a str,
    pub admx: &'a str,
    pub adml: &'a Value,
    pub sha256: &'a str,
    pub policy_count: i32,
    pub imported_by: &'a str,
}

pub async fn upsert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    t: &NewTemplate<'_>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO admx_templates (tenant_id, file_name, namespace, revision, admx, adml, sha256, policy_count, imported_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (tenant_id, file_name) DO UPDATE SET namespace = EXCLUDED.namespace,
           revision = EXCLUDED.revision, admx = EXCLUDED.admx, adml = EXCLUDED.adml, sha256 = EXCLUDED.sha256,
           policy_count = EXCLUDED.policy_count, imported_by = EXCLUDED.imported_by, imported_at = now()",
    )
    .bind(tenant_id)
    .bind(t.file_name)
    .bind(t.namespace)
    .bind(t.revision)
    .bind(t.admx)
    .bind(t.adml)
    .bind(t.sha256)
    .bind(t.policy_count)
    .bind(t.imported_by)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<TemplateInfo>> {
    sqlx::query_as(
        "SELECT file_name, namespace, revision,
                ARRAY(SELECT jsonb_object_keys(adml) ORDER BY 1) AS languages,
                sha256, policy_count, imported_by, imported_at
         FROM admx_templates WHERE tenant_id = $1 ORDER BY file_name",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// (file name, sha256) of every template: what the parsed catalog cache is keyed on.
pub async fn fingerprint(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<(String, String)>> {
    sqlx::query_as(
        "SELECT file_name, sha256 FROM admx_templates WHERE tenant_id = $1 ORDER BY file_name",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn all(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<TemplateRow>> {
    sqlx::query_as(
        "SELECT file_name, admx, adml FROM admx_templates WHERE tenant_id = $1 ORDER BY file_name",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn delete(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    file_name: &str,
) -> sqlx::Result<u64> {
    Ok(
        sqlx::query("DELETE FROM admx_templates WHERE tenant_id = $1 AND file_name = $2")
            .bind(tenant_id)
            .bind(file_name)
            .execute(conn)
            .await?
            .rows_affected(),
    )
}
