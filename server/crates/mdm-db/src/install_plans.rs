// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Install plans (docs/contracts/v1.md §38): the lookups the plan check makes per item, all by
//! index, and the latest plan of each device (`device_install_plans`, one row per device).

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// An app version found by its installer's hash.
#[derive(Debug, Clone, FromRow)]
pub struct AppVersion {
    pub source_id: Uuid,
    pub version: String,
    pub status: String,
    /// The tracked app's rollout is halted (`app_sources.halted_at`).
    pub halted: bool,
}

/// The tracked app version whose installer has this hash, preferring an approved one. `None`
/// when the file was uploaded by hand (no approval record to check).
pub async fn app_version(
    pool: &PgPool,
    tenant_id: Uuid,
    sha256: &str,
) -> sqlx::Result<Option<AppVersion>> {
    sqlx::query_as(
        "SELECT v.source_id, v.version, v.status, s.halted_at IS NOT NULL AS halted
           FROM app_upstream_versions v
           JOIN app_sources s ON s.tenant_id = v.tenant_id AND s.id = v.source_id
          WHERE v.tenant_id = $1 AND v.sha256 = $2
          ORDER BY (v.status = 'approved') DESC, v.first_seen_at DESC
          LIMIT 1",
    )
    .bind(tenant_id)
    .bind(sha256)
    .fetch_optional(pool)
    .await
}

/// Approvals of an update or driver for a group (or for every group): `(action, revoked)`.
pub async fn approvals(
    pool: &PgPool,
    tenant_id: Uuid,
    item_kind: &str,
    item_id: &str,
    group_id: Option<Uuid>,
) -> sqlx::Result<Vec<(String, bool)>> {
    sqlx::query_as(
        "SELECT action, revoked_at IS NOT NULL
           FROM update_approvals
          WHERE tenant_id = $1 AND item_kind = $2 AND lower(item_id) = lower($3)
            AND (group_id IS NULL OR group_id = $4)
          ORDER BY approved_at DESC
          LIMIT 20",
    )
    .bind(tenant_id)
    .bind(item_kind)
    .bind(item_id)
    .bind(group_id)
    .fetch_all(pool)
    .await
}

/// A device's latest plan and the answer.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct LatestPlan {
    pub device_id: Uuid,
    pub merged_policy_sha256: String,
    pub items: Value,
    pub approved: Value,
    pub held: Value,
    pub asked_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Keep the device's latest plan (replaces the previous one).
#[allow(clippy::too_many_arguments)]
pub async fn record(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    merged_policy_sha256: &str,
    items: &Value,
    approved: &Value,
    held: &Value,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO device_install_plans
             (tenant_id, device_id, merged_policy_sha256, items, approved, held, asked_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, now(), $7)
         ON CONFLICT (tenant_id, device_id) DO UPDATE SET
             merged_policy_sha256 = EXCLUDED.merged_policy_sha256, items = EXCLUDED.items,
             approved = EXCLUDED.approved, held = EXCLUDED.held, asked_at = now(),
             expires_at = EXCLUDED.expires_at",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(merged_policy_sha256)
    .bind(items)
    .bind(approved)
    .bind(held)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// The device's latest plan, if it ever asked.
pub async fn latest(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<LatestPlan>> {
    sqlx::query_as(
        "SELECT device_id, merged_policy_sha256, items, approved, held, asked_at, expires_at
           FROM device_install_plans WHERE tenant_id = $1 AND device_id = $2",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await
}
