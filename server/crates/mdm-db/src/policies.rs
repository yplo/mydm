// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-2.1-only
//! Policies, immutable signed versions, group assignments and group
//! manifests (PLAN.md, "Policy model"; docs/contracts/v1.md §5).

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Policy {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub latest_version: Option<i64>,
    /// Kept by the Settings page for this device group (read-only on the Policies page).
    pub managed_group_id: Option<Uuid>,
}

const POLICY_COLS: &str = "p.id, p.name, p.description, p.created_by, p.created_at,
    (SELECT MAX(version) FROM policy_versions v WHERE v.tenant_id = p.tenant_id AND v.policy_id = p.id) AS latest_version,
    (SELECT m.device_group_id FROM settings_managed_policies m WHERE m.tenant_id = p.tenant_id AND m.policy_id = p.id) AS managed_group_id";

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
    description: Option<&str>,
    actor: &str,
) -> sqlx::Result<Policy> {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO policies (id, tenant_id, name, description, created_by) VALUES ($1, $2, $3, $4, $5)")
        .bind(id)
        .bind(tenant_id)
        .bind(name)
        .bind(description)
        .bind(actor)
        .execute(&mut *conn)
        .await?;
    sqlx::query_as(&format!(
        "SELECT {POLICY_COLS} FROM policies p WHERE p.id = $1"
    ))
    .bind(id)
    .fetch_one(conn)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Policy>> {
    sqlx::query_as(&format!(
        "SELECT {POLICY_COLS} FROM policies p WHERE p.tenant_id = $1 ORDER BY p.name"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Policy>> {
    sqlx::query_as(&format!(
        "SELECT {POLICY_COLS} FROM policies p WHERE p.tenant_id = $1 AND p.id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Lock the policy row and return the next version number.
pub async fn next_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Option<i64>> {
    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM policies WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
            .bind(tenant_id)
            .bind(policy_id)
            .fetch_optional(&mut *conn)
            .await?;
    if exists.is_none() {
        return Ok(None);
    }
    let v: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) + 1 FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_one(conn)
    .await?;
    Ok(Some(v))
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct PolicyVersionRow {
    pub policy_id: Uuid,
    pub version: i64,
    pub payload_sha256: String,
    pub envelope: Value,
    pub kid: String,
    pub published_by: String,
    pub published_at: DateTime<Utc>,
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    version: i64,
    payload_sha256: &str,
    envelope: &Value,
    kid: &str,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO policy_versions (tenant_id, policy_id, version, payload_sha256, envelope, kid, published_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(version)
    .bind(payload_sha256)
    .bind(envelope)
    .bind(kid)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn versions(
    pool: &PgPool,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Vec<PolicyVersionRow>> {
    sqlx::query_as(
        "SELECT policy_id, version, payload_sha256, envelope, kid, published_by, published_at
           FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2 ORDER BY version DESC",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_all(pool)
    .await
}

pub async fn version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    version: i64,
) -> sqlx::Result<Option<PolicyVersionRow>> {
    sqlx::query_as(
        "SELECT policy_id, version, payload_sha256, envelope, kid, published_by, published_at
           FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2 AND version = $3",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(version)
    .fetch_optional(conn)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Assignment {
    pub policy_id: Uuid,
    pub version: i64,
    pub priority: i32,
    pub payload_sha256: String,
}

/// Replace a group's assignments and return the next manifest revision.
/// Locks the group so concurrent edits serialise.
pub async fn replace_assignments(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    items: &[(Uuid, i64, i32)],
) -> sqlx::Result<i64> {
    sqlx::query("SELECT id FROM device_groups WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant_id)
        .bind(group_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM group_policy_assignments WHERE tenant_id = $1 AND group_id = $2")
        .bind(tenant_id)
        .bind(group_id)
        .execute(&mut *conn)
        .await?;
    for (policy_id, version, priority) in items {
        sqlx::query(
            "INSERT INTO group_policy_assignments (tenant_id, group_id, policy_id, version, priority) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant_id)
        .bind(group_id)
        .bind(policy_id)
        .bind(version)
        .bind(priority)
        .execute(&mut *conn)
        .await?;
    }
    let rev: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(revision), 0) + 1 FROM group_manifests WHERE tenant_id = $1 AND group_id = $2",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_one(conn)
    .await?;
    Ok(rev)
}

pub async fn assignments(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<Vec<Assignment>> {
    sqlx::query_as(
        "SELECT a.policy_id, a.version, a.priority, v.payload_sha256
           FROM group_policy_assignments a
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id AND v.version = a.version
          WHERE a.tenant_id = $1 AND a.group_id = $2
          ORDER BY a.priority DESC, a.policy_id",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_all(conn)
    .await
}

pub async fn insert_group_manifest(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    revision: i64,
    envelope: &Value,
    kid: &str,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO group_manifests (tenant_id, group_id, revision, envelope, kid, created_by) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(revision)
    .bind(envelope)
    .bind(kid)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, FromRow)]
pub struct GroupManifestRow {
    pub group_id: Uuid,
    pub revision: i64,
    pub envelope: Value,
}

/// Latest manifest of a group.
pub async fn latest_group_manifest(
    pool: &PgPool,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<Option<GroupManifestRow>> {
    sqlx::query_as(
        "SELECT group_id, revision, envelope FROM group_manifests
          WHERE tenant_id = $1 AND group_id = $2 ORDER BY revision DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_optional(pool)
    .await
}

/// Envelopes of every policy version a group's current assignments reference.
pub async fn assigned_envelopes(
    pool: &PgPool,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<Vec<Value>> {
    sqlx::query_scalar(
        "SELECT v.envelope FROM group_policy_assignments a
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id AND v.version = a.version
          WHERE a.tenant_id = $1 AND a.group_id = $2 ORDER BY a.policy_id",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_all(pool)
    .await
}

/// Rename a policy or change its description (versions are untouched).
pub async fn update_info(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: Option<&str>,
    description: Option<&str>,
) -> sqlx::Result<u64> {
    Ok(sqlx::query("UPDATE policies SET name = COALESCE($3, name), description = COALESCE($4, description) WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(name)
        .bind(description)
        .execute(conn)
        .await?
        .rows_affected())
}
