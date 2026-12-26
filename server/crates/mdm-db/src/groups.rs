// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device groups (PLAN.md, "Groups and targeting"): create, list, check, and `archive`, which
//! deletes a group by marking it deleted and renaming it so its history is kept. `list` and
//! `exists` know device groups only; user groups (`user_groups.rs`) share the table.
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct DeviceGroup {
    pub id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

/// Returns `None` when the name is already taken in this tenant.
pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
) -> sqlx::Result<Option<DeviceGroup>> {
    sqlx::query_as(
        "INSERT INTO device_groups (id, tenant_id, name) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, name) DO NOTHING
         RETURNING id, name, created_at",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(name)
    .fetch_optional(conn)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<DeviceGroup>> {
    sqlx::query_as(
        "SELECT id, name, created_at FROM device_groups WHERE tenant_id = $1 AND kind = 'device' AND deleted_at IS NULL ORDER BY name",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn exists(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_groups WHERE tenant_id = $1 AND id = $2 AND kind = 'device' AND deleted_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_one(conn)
    .await
}

/// The names of every group that isn't deleted, user groups included: for code that starts from
/// what is assigned (policy rollouts), where both kinds turn up.
pub async fn names(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<std::collections::HashMap<Uuid, String>> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, name FROM device_groups WHERE tenant_id = $1 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// How many devices that aren't retired each group has (groups without any are left out).
pub async fn device_counts(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<std::collections::HashMap<Uuid, i64>> {
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT device_group_id, count(*) FROM devices
          WHERE tenant_id = $1 AND status <> 'retired' AND device_group_id IS NOT NULL
          GROUP BY device_group_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// What a group that isn't deleted holds: `device` or `user`.
pub async fn kind(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT kind FROM device_groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// What deleting a group did.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Archived {
    pub name: String,
    pub tokens_revoked: u64,
    pub assignments_removed: u64,
    pub approvals_revoked: u64,
    pub rules_removed: u64,
    pub overrides_removed: u64,
}

/// Why a group can't be deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveRefused {
    NotFound,
    /// Devices that aren't retired are still in it.
    HasDevices(i64),
}

/// Delete (archive) a group: refused while devices that aren't retired are in it. Revokes its
/// enrollment tokens and group approvals, removes its policy assignments, app rollout rules,
/// approval rules and setting overrides, renames it so the name can be used again, and hides it
/// everywhere (`exists` and `list` skip archived groups). History stays.
pub async fn archive(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    actor: &str,
) -> sqlx::Result<Result<Archived, ArchiveRefused>> {
    let name: Option<String> = sqlx::query_scalar(
        "SELECT name FROM device_groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(name) = name else {
        return Ok(Err(ArchiveRefused::NotFound));
    };
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM devices WHERE tenant_id = $1 AND device_group_id = $2 AND status <> 'retired'",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    if active > 0 {
        return Ok(Err(ArchiveRefused::HasDevices(active)));
    }
    let run = |q: &'static str| sqlx::query(q).bind(tenant_id).bind(id);
    let tokens_revoked = run(
        "UPDATE enrollment_tokens SET revoked_at = now() WHERE tenant_id = $1 AND device_group_id = $2 AND revoked_at IS NULL",
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let assignments_removed =
        run("DELETE FROM group_policy_assignments WHERE tenant_id = $1 AND group_id = $2")
            .execute(&mut *conn)
            .await?
            .rows_affected();
    let approvals_revoked = sqlx::query(
        "UPDATE update_approvals SET revoked_by = $3, revoked_at = now()
          WHERE tenant_id = $1 AND group_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(actor)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let mut rules_removed =
        run("DELETE FROM app_update_rules WHERE tenant_id = $1 AND group_id = $2")
            .execute(&mut *conn)
            .await?
            .rows_affected();
    rules_removed += run("DELETE FROM approval_rules WHERE tenant_id = $1 AND group_id = $2")
        .execute(&mut *conn)
        .await?
        .rows_affected();
    let overrides_removed =
        run("DELETE FROM server_setting_overrides WHERE tenant_id = $1 AND device_group_id = $2")
            .execute(&mut *conn)
            .await?
            .rows_affected();
    sqlx::query(
        "UPDATE device_groups SET deleted_at = now(), deleted_by = $3,
                name = left(name, 150) || ' (deleted ' || to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') || ' ' || left(id::text, 8) || ')'
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    Ok(Ok(Archived {
        name,
        tokens_revoked,
        assignments_removed,
        approvals_revoked,
        rules_removed,
        overrides_removed,
    }))
}
