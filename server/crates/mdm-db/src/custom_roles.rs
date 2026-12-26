// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Custom console roles and their insert-only history
//! (docs/design/role-based-access-control-for-admins.md, "Build spec: custom roles"). Not to be
//! confused with `roles`, the restricted PostgreSQL roles.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct CustomRole {
    #[serde(skip)]
    pub id: Uuid,
    #[serde(skip)]
    pub tenant_id: Uuid,
    /// `custom:<slug>`: what accounts, tokens and mappings store.
    pub key: String,
    pub name: String,
    pub description: String,
    pub permissions: Vec<String>,
    pub based_on: Option<String>,
    pub version: i32,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

const COLS: &str = "id, tenant_id, key, name, description, permissions, based_on, version, created_by, created_at, updated_by, updated_at";

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct RoleVersion {
    pub version: i32,
    pub action: String,
    pub name: String,
    pub description: String,
    pub permissions: Vec<String>,
    pub changed_by: String,
    pub changed_at: DateTime<Utc>,
}

/// Who holds a role: accounts (disabled ones too, they can be enabled again), live API tokens and
/// identity-provider groups.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RoleUse {
    pub accounts: Vec<String>,
    pub api_tokens: Vec<String>,
    pub idp_groups: Vec<String>,
}

impl RoleUse {
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.api_tokens.is_empty() && self.idp_groups.is_empty()
    }
}

pub async fn list(ex: impl sqlx::PgExecutor<'_>, tenant_id: Uuid) -> sqlx::Result<Vec<CustomRole>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM custom_roles WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY lower(name)"
    ))
    .bind(tenant_id)
    .fetch_all(ex)
    .await
}

/// A role that isn't deleted, by key.
pub async fn get(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    key: &str,
) -> sqlx::Result<Option<CustomRole>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM custom_roles WHERE tenant_id = $1 AND key = $2 AND deleted_at IS NULL"
    ))
    .bind(tenant_id)
    .bind(key)
    .fetch_optional(ex)
    .await
}

/// The role, locked until the transaction ends so it can be changed or deleted.
pub async fn get_for_update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    key: &str,
) -> sqlx::Result<Option<CustomRole>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM custom_roles WHERE tenant_id = $1 AND key = $2 AND deleted_at IS NULL FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(key)
    .fetch_optional(conn)
    .await
}

/// Whether the role exists, holding it until the transaction ends: a role can't be deleted while
/// it is being given to someone.
pub async fn hold(conn: &mut PgConnection, tenant_id: Uuid, key: &str) -> sqlx::Result<bool> {
    Ok(sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM custom_roles WHERE tenant_id = $1 AND key = $2 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(tenant_id)
    .bind(key)
    .fetch_optional(conn)
    .await?
    .is_some())
}

/// Whether a key was ever used (deleted roles count: keys are never reused).
pub async fn key_taken(conn: &mut PgConnection, tenant_id: Uuid, key: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM custom_roles WHERE tenant_id = $1 AND key = $2)",
    )
    .bind(tenant_id)
    .bind(key)
    .fetch_one(conn)
    .await
}

pub struct NewRole<'a> {
    pub key: &'a str,
    pub name: &'a str,
    pub description: &'a str,
    pub permissions: &'a [String],
    pub based_on: Option<&'a str>,
}

pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewRole<'_>,
    actor: &str,
) -> sqlx::Result<CustomRole> {
    let row: CustomRole = sqlx::query_as(&format!(
        "INSERT INTO custom_roles (id, tenant_id, key, name, description, permissions, based_on, created_by, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8) RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(r.key)
    .bind(r.name)
    .bind(r.description)
    .bind(r.permissions)
    .bind(r.based_on)
    .bind(actor)
    .fetch_one(&mut *conn)
    .await?;
    record(conn, &row, "create").await?;
    Ok(row)
}

pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    name: &str,
    description: &str,
    permissions: &[String],
    actor: &str,
) -> sqlx::Result<CustomRole> {
    let row: CustomRole = sqlx::query_as(&format!(
        "UPDATE custom_roles SET name = $2, description = $3, permissions = $4, version = version + 1,
                updated_by = $5, updated_at = now()
          WHERE id = $1 AND deleted_at IS NULL RETURNING {COLS}"
    ))
    .bind(id)
    .bind(name)
    .bind(description)
    .bind(permissions)
    .bind(actor)
    .fetch_one(&mut *conn)
    .await?;
    record(conn, &row, "update").await?;
    Ok(row)
}

/// Delete a role: the row stays for its history and so its key is never used again.
pub async fn delete(conn: &mut PgConnection, id: Uuid, actor: &str) -> sqlx::Result<()> {
    let row: CustomRole = sqlx::query_as(&format!(
        "UPDATE custom_roles SET deleted_at = now(), version = version + 1, updated_by = $2, updated_at = now()
          WHERE id = $1 AND deleted_at IS NULL RETURNING {COLS}"
    ))
    .bind(id)
    .bind(actor)
    .fetch_one(&mut *conn)
    .await?;
    record(conn, &row, "delete").await
}

async fn record(conn: &mut PgConnection, r: &CustomRole, action: &str) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO custom_role_versions (role_id, tenant_id, version, action, name, description, permissions, changed_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(r.id)
    .bind(r.tenant_id)
    .bind(r.version)
    .bind(action)
    .bind(&r.name)
    .bind(&r.description)
    .bind(&r.permissions)
    .bind(&r.updated_by)
    .execute(conn)
    .await?;
    Ok(())
}

/// Every change of a role, newest first; a deleted role's history stays readable.
pub async fn history(pool: &PgPool, tenant_id: Uuid, key: &str) -> sqlx::Result<Vec<RoleVersion>> {
    sqlx::query_as(
        "SELECT v.version, v.action, v.name, v.description, v.permissions, v.changed_by, v.changed_at
           FROM custom_role_versions v JOIN custom_roles r ON r.id = v.role_id
          WHERE r.tenant_id = $1 AND r.key = $2 ORDER BY v.version DESC",
    )
    .bind(tenant_id)
    .bind(key)
    .fetch_all(pool)
    .await
}

/// Who holds a role, built-in or custom.
pub async fn used_by(conn: &mut PgConnection, tenant_id: Uuid, key: &str) -> sqlx::Result<RoleUse> {
    let accounts = sqlx::query_scalar(
        "SELECT username FROM admin_users
          WHERE tenant_id = $1 AND role = $2 AND deleted_at IS NULL ORDER BY username",
    )
    .bind(tenant_id)
    .bind(key)
    .fetch_all(&mut *conn)
    .await?;
    let api_tokens = sqlx::query_scalar(
        "SELECT name FROM api_tokens WHERE tenant_id = $1 AND role = $2
            AND revoked_at IS NULL AND expires_at > now() ORDER BY name",
    )
    .bind(tenant_id)
    .bind(key)
    .fetch_all(&mut *conn)
    .await?;
    let maps: Vec<Value> =
        sqlx::query_scalar("SELECT role_mappings FROM identity_providers WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_all(&mut *conn)
            .await?;
    let idp_groups = maps
        .iter()
        .filter_map(Value::as_array)
        .flatten()
        .filter(|m| m["role"] == key)
        .filter_map(|m| m["group"].as_str().map(String::from))
        .collect();
    Ok(RoleUse {
        accounts,
        api_tokens,
        idp_groups,
    })
}

/// End every console session opened with this role, local and single sign-on.
pub async fn end_sessions(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    key: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now()
          WHERE tenant_id = $1 AND role = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(key)
    .execute(conn)
    .await?
    .rows_affected())
}
