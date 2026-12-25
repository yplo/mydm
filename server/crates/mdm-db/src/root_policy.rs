// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! MyDM's roots on every device (docs/design/default-agent-policies.md): the tenant's policy
//! with the trust store settings for MyDM's root CAs, assigned by the server to every device
//! group, and the group whose manifest devices without a group are sent.
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// Priority of the roots policy in every group: below anything an admin assigns.
pub const PRIORITY: i32 = -1000;

#[derive(Debug, Clone, Copy, Serialize, FromRow, PartialEq, Eq)]
pub struct RootPolicy {
    pub policy_id: Uuid,
    pub ungrouped_group_id: Uuid,
}

pub async fn get(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Option<RootPolicy>> {
    sqlx::query_as("SELECT policy_id, ungrouped_group_id FROM root_policies WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_optional(conn)
        .await
}

pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    ungrouped_group_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO root_policies (tenant_id, policy_id, ungrouped_group_id) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(ungrouped_group_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// The group whose policies a device gets: its own, or for a device without one the group kept
/// for devices without a group (only MyDM's roots, unless admins assign more), once it exists.
pub async fn policy_group(
    pool: &PgPool,
    tenant_id: Uuid,
    device_group_id: Option<Uuid>,
) -> sqlx::Result<Option<Uuid>> {
    if device_group_id.is_some() {
        return Ok(device_group_id);
    }
    sqlx::query_scalar(
        "SELECT r.ungrouped_group_id FROM root_policies r
         JOIN device_groups g ON g.id = r.ungrouped_group_id AND g.deleted_at IS NULL
         WHERE r.tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

/// Whether this is the roots policy (kept by the server: not edited or deleted by hand).
pub async fn is_root_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM root_policies WHERE tenant_id = $1 AND policy_id = $2)",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_one(conn)
    .await
}

/// Whether this is the group for devices without a group (it can't be deleted).
pub async fn is_ungrouped_group(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM root_policies WHERE tenant_id = $1 AND ungrouped_group_id = $2)",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_one(conn)
    .await
}

/// Live device groups (not deleted) of the tenant: each carries the roots policy. User groups
/// don't: their devices have it through their own group.
pub async fn live_groups(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM device_groups WHERE tenant_id = $1 AND kind = 'device' AND deleted_at IS NULL ORDER BY id",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}

/// Priority of the policy "MyDM connection" in every group: above anything an admin assigns, so
/// no policy can take the device's way to MyDM away (docs/design/server-access-policy.md).
pub const CONNECTION_PRIORITY: i32 = 1_000_000;

/// The policy "MyDM connection", once made.
pub async fn connection_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Option<Uuid>> {
    Ok(sqlx::query_scalar::<_, Option<Uuid>>(
        "SELECT connection_policy_id FROM root_policies WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(conn)
    .await?
    .flatten())
}

pub async fn set_connection_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE root_policies SET connection_policy_id = $2 WHERE tenant_id = $1 AND connection_policy_id IS NULL")
        .bind(tenant_id)
        .bind(policy_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Whether this is the policy "MyDM connection" (kept by the server).
pub async fn is_connection_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM root_policies WHERE tenant_id = $1 AND connection_policy_id = $2)",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_one(conn)
    .await
}
