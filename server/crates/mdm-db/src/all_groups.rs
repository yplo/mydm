// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Policies an admin put on every device group (docs/design/policies-on-every-device-group.md):
//! the marks, the groups excepted from them, and the groups that don't have such a policy yet.
//! The groups hold these policies as ordinary assignments (`policies.rs`), so nothing that
//! decides what a device gets reads these tables.
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use uuid::Uuid;

/// A policy on every device group.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Mark {
    pub policy_id: Uuid,
    pub policy_name: String,
    /// The version a group gets that doesn't have the policy yet ([`VERSION`]).
    pub version: i64,
    pub priority: i32,
    pub set_by: String,
    pub set_at: DateTime<Utc>,
}

/// The version for a new group: the one the admin chose while any group is still on it. Rollouts
/// (app updates and the like) move the groups on by themselves, some earlier than others; once
/// the last one left it, the lowest version the groups have, so a new group never starts on one
/// that is still being tried out.
const VERSION: &str = "COALESCE(
    (SELECT a.version FROM group_policy_assignments a
       JOIN device_groups g ON g.id = a.group_id AND g.kind = 'device' AND g.deleted_at IS NULL
      WHERE a.tenant_id = m.tenant_id AND a.policy_id = m.policy_id
        AND NOT EXISTS (SELECT 1 FROM policy_all_groups_exceptions x
                         WHERE x.tenant_id = a.tenant_id AND x.policy_id = a.policy_id AND x.group_id = a.group_id)
      ORDER BY (a.version = m.version) DESC, a.version LIMIT 1),
    m.version)";

pub async fn get(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Option<Mark>> {
    sqlx::query_as(&format!(
        "SELECT m.policy_id, p.name AS policy_name, {VERSION} AS version, m.priority, m.set_by, m.set_at
           FROM policy_all_groups m
           JOIN policies p ON p.tenant_id = m.tenant_id AND p.id = m.policy_id AND p.deleted_at IS NULL
          WHERE m.tenant_id = $1 AND m.policy_id = $2"
    ))
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_optional(conn)
    .await
}

/// The marked policies a device group must have: all of them but those it is excepted from.
pub async fn for_group(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<Vec<Mark>> {
    sqlx::query_as(&format!(
        "SELECT m.policy_id, p.name AS policy_name, {VERSION} AS version, m.priority, m.set_by, m.set_at
           FROM policy_all_groups m
           JOIN policies p ON p.tenant_id = m.tenant_id AND p.id = m.policy_id AND p.deleted_at IS NULL
          WHERE m.tenant_id = $1
            AND NOT EXISTS (SELECT 1 FROM policy_all_groups_exceptions x
                             WHERE x.tenant_id = m.tenant_id AND x.policy_id = m.policy_id AND x.group_id = $2)
          ORDER BY m.policy_id"
    ))
    .bind(tenant_id)
    .bind(group_id)
    .fetch_all(conn)
    .await
}

/// A marked policy as one device group's page shows it.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct OnGroup {
    pub policy_id: Uuid,
    pub policy_name: String,
    pub priority: i32,
    /// The group is an exception: it doesn't get the policy unless it is assigned to it by hand.
    pub excepted: bool,
}

/// Every marked policy and whether this group is excepted from it; none for a user group.
pub async fn of_group(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<Vec<OnGroup>> {
    sqlx::query_as(
        "SELECT m.policy_id, p.name AS policy_name, m.priority,
                EXISTS (SELECT 1 FROM policy_all_groups_exceptions x
                         WHERE x.tenant_id = m.tenant_id AND x.policy_id = m.policy_id AND x.group_id = g.id) AS excepted
           FROM policy_all_groups m
           JOIN policies p ON p.tenant_id = m.tenant_id AND p.id = m.policy_id AND p.deleted_at IS NULL
           JOIN device_groups g ON g.tenant_id = m.tenant_id AND g.id = $2 AND g.kind = 'device'
          WHERE m.tenant_id = $1 ORDER BY p.name",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_all(conn)
    .await
}

/// A device group excepted from a marked policy, and the version it was given by hand, if any.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Exception {
    pub id: Uuid,
    pub name: String,
    pub version: Option<i64>,
}

pub async fn exceptions(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Vec<Exception>> {
    sqlx::query_as(
        "SELECT g.id, g.name, a.version
           FROM policy_all_groups_exceptions x
           JOIN device_groups g ON g.tenant_id = x.tenant_id AND g.id = x.group_id AND g.deleted_at IS NULL
           LEFT JOIN group_policy_assignments a ON a.tenant_id = x.tenant_id AND a.policy_id = x.policy_id AND a.group_id = x.group_id
          WHERE x.tenant_id = $1 AND x.policy_id = $2 ORDER BY g.name",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_all(conn)
    .await
}

/// Mark a policy, or change its version, priority and exceptions.
pub async fn set(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    version: i64,
    priority: i32,
    exceptions: &[Uuid],
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO policy_all_groups (tenant_id, policy_id, version, priority, set_by)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant_id, policy_id) DO UPDATE
            SET version = EXCLUDED.version, priority = EXCLUDED.priority,
                set_by = EXCLUDED.set_by, set_at = now()",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(version)
    .bind(priority)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM policy_all_groups_exceptions
          WHERE tenant_id = $1 AND policy_id = $2 AND NOT (group_id = ANY($3))",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(exceptions)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO policy_all_groups_exceptions (tenant_id, policy_id, group_id, added_by)
         SELECT $1, $2, g, $4 FROM unnest($3::uuid[]) g
         ON CONFLICT (tenant_id, policy_id, group_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(exceptions)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

/// Take the mark away with its exceptions; `false` when there was none. Assignments stay.
pub async fn remove(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<bool> {
    Ok(
        sqlx::query("DELETE FROM policy_all_groups WHERE tenant_id = $1 AND policy_id = $2")
            .bind(tenant_id)
            .bind(policy_id)
            .execute(conn)
            .await?
            .rows_affected()
            > 0,
    )
}

/// Live device groups that lack a marked policy they aren't excepted from, or have it at another
/// priority: groups made outside the API, or changed by an older server.
pub async fn missing(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT DISTINCT g.id
           FROM policy_all_groups m
           JOIN policies p ON p.tenant_id = m.tenant_id AND p.id = m.policy_id AND p.deleted_at IS NULL
           JOIN device_groups g ON g.tenant_id = m.tenant_id AND g.kind = 'device' AND g.deleted_at IS NULL
          WHERE m.tenant_id = $1
            AND NOT EXISTS (SELECT 1 FROM policy_all_groups_exceptions x
                             WHERE x.tenant_id = m.tenant_id AND x.policy_id = m.policy_id AND x.group_id = g.id)
            AND NOT EXISTS (SELECT 1 FROM group_policy_assignments a
                             WHERE a.tenant_id = m.tenant_id AND a.policy_id = m.policy_id
                               AND a.group_id = g.id AND a.priority = m.priority)
          ORDER BY g.id",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}
