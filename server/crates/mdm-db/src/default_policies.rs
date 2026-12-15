// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Built-in default policy per platform (docs/design/default-agent-policies.md): which policy
//! and which default group belong to each platform. Devices enrolled with no group join their
//! platform's default group (`group_for`); the policy and group are ordinary ones otherwise.
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct DefaultPolicy {
    pub platform: String,
    pub policy_id: Uuid,
    pub device_group_id: Uuid,
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<DefaultPolicy>> {
    sqlx::query_as(
        "SELECT platform, policy_id, device_group_id FROM default_policies
         WHERE tenant_id = $1 ORDER BY platform",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    platform: &str,
) -> sqlx::Result<Option<DefaultPolicy>> {
    sqlx::query_as(
        "SELECT platform, policy_id, device_group_id FROM default_policies
         WHERE tenant_id = $1 AND platform = $2",
    )
    .bind(tenant_id)
    .bind(platform)
    .fetch_optional(conn)
    .await
}

pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    platform: &str,
    policy_id: Uuid,
    device_group_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO default_policies (tenant_id, platform, policy_id, device_group_id)
         VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, platform) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(platform)
    .bind(policy_id)
    .bind(device_group_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// The group a device enrolled without a group joins: its platform's default group, while that
/// group is not deleted. `None` before the defaults exist (no signing keys yet) and for
/// platforms without a default, which keeps the old behaviour (no group, no policy).
pub async fn group_for(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    platform: &str,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "SELECT d.device_group_id FROM default_policies d
         JOIN device_groups g ON g.id = d.device_group_id AND g.deleted_at IS NULL
         WHERE d.tenant_id = $1 AND d.platform = $2",
    )
    .bind(tenant_id)
    .bind(platform)
    .fetch_optional(conn)
    .await
}

/// Whether this policy is a platform's default policy (it can be edited but not deleted).
pub async fn is_default_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM default_policies WHERE tenant_id = $1 AND policy_id = $2)",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_one(conn)
    .await
}

/// Whether this group is a platform's default group (it can't be deleted).
pub async fn is_default_group(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM default_policies WHERE tenant_id = $1 AND device_group_id = $2)",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_one(conn)
    .await
}
