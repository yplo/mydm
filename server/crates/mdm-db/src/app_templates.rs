// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Application templates applied to device groups (PLAN.md, "Application templates (pre-approved
//! app bundles)"): the tracked apps a template put on a group, waiting for their first approved
//! version and then offered through the template's policy, plus the lookups applying needs.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Item {
    pub group_id: Uuid,
    pub source_id: Uuid,
    pub policy_id: Uuid,
    pub template_id: String,
    pub app_key: String,
    pub status: String,
    pub detail: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub offered_at: Option<DateTime<Utc>>,
}

const COLS: &str =
    "group_id, source_id, policy_id, template_id, app_key, status, detail, created_by, created_at, offered_at";

/// Whether the feed's index (or catalogue) lists this package, ignoring case.
pub async fn feed_has(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Uuid,
    package_id: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM feed_packages WHERE tenant_id = $1 AND feed_id = $2
                           AND package_id = mdm_feed_package_named($1, $2, $3))",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(package_id)
    .fetch_one(pool)
    .await
}

/// Apps the group's live devices of this platform report: (app key, name, publisher), one row
/// per key.
pub async fn installed_in_group(
    pool: &PgPool,
    tenant_id: Uuid,
    group_id: Uuid,
    platform: &str,
) -> sqlx::Result<Vec<(String, String, Option<String>)>> {
    sqlx::query_as(
        "SELECT a.app_key, max(a.name), max(a.publisher)
           FROM device_apps a JOIN devices d ON d.id = a.device_id
          WHERE d.tenant_id = $1 AND d.device_group_id = $2 AND d.platform = $3
            AND d.status <> 'retired'
          GROUP BY a.app_key
          ORDER BY a.app_key",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(platform)
    .fetch_all(pool)
    .await
}

/// The policy a template already uses on this group (applying again reuses it).
pub async fn policy_for(
    pool: &PgPool,
    tenant_id: Uuid,
    group_id: Uuid,
    template_id: &str,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "SELECT i.policy_id FROM app_template_items i JOIN policies p ON p.id = i.policy_id
          WHERE i.tenant_id = $1 AND i.group_id = $2 AND i.template_id = $3 AND p.deleted_at IS NULL
          LIMIT 1",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(template_id)
    .fetch_optional(pool)
    .await
}

/// Record a tracked app for the group (once per group and tracked app; applying again keeps the
/// first record). Returns whether a row was added.
#[allow(clippy::too_many_arguments)]
pub async fn record(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    source_id: Uuid,
    policy_id: Uuid,
    template_id: &str,
    app_key: &str,
    actor: &str,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "INSERT INTO app_template_items (tenant_id, group_id, source_id, policy_id, template_id, app_key, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (tenant_id, group_id, source_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(source_id)
    .bind(policy_id)
    .bind(template_id)
    .bind(app_key)
    .bind(actor)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Every item still waiting for its first approved version, oldest first.
pub async fn waiting(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Item>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM app_template_items WHERE tenant_id = $1 AND status = 'waiting'
          ORDER BY created_at, source_id"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// The items of a group, for the console and `mydmctl` (newest first).
pub async fn for_group(pool: &PgPool, tenant_id: Uuid, group_id: Uuid) -> sqlx::Result<Vec<Item>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM app_template_items WHERE tenant_id = $1 AND group_id = $2
          ORDER BY created_at DESC, app_key"
    ))
    .bind(tenant_id)
    .bind(group_id)
    .fetch_all(pool)
    .await
}

/// `offered` (with the time) or `failed` (with why).
pub async fn mark(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    source_id: Uuid,
    status: &str,
    detail: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_template_items
            SET status = $4, detail = $5, offered_at = CASE WHEN $4 = 'offered' THEN now() ELSE offered_at END
          WHERE tenant_id = $1 AND group_id = $2 AND source_id = $3",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(source_id)
    .bind(status)
    .bind(detail)
    .execute(conn)
    .await?;
    Ok(())
}
