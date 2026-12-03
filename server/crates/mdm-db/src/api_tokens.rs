// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! API tokens with a role and scope (PLAN.md, "Role-based access control for admins").

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ApiToken {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub role: String,
    pub device_group_ids: Option<Vec<Uuid>>,
    pub expires_at: DateTime<Utc>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

const COLS: &str = "id, tenant_id, name, role, device_group_ids, expires_at, created_by, created_at, last_used_at, revoked_at";

#[allow(clippy::too_many_arguments)]
pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
    token_hash: &str,
    role: &str,
    device_group_ids: Option<&[Uuid]>,
    expires_at: DateTime<Utc>,
    actor: &str,
) -> sqlx::Result<ApiToken> {
    sqlx::query_as(&format!(
        "INSERT INTO api_tokens (id, tenant_id, name, token_hash, role, device_group_ids, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(name)
    .bind(token_hash)
    .bind(role)
    .bind(device_group_ids)
    .bind(expires_at)
    .bind(actor)
    .fetch_one(conn)
    .await
}

/// A live (not expired, not revoked) token by any of its candidate hashes; marks it used.
pub async fn find_live(pool: &PgPool, hashes: &[String]) -> sqlx::Result<Option<ApiToken>> {
    sqlx::query_as(&format!(
        "UPDATE api_tokens SET last_used_at = now()
          WHERE token_hash = ANY($1) AND revoked_at IS NULL AND expires_at > now()
          RETURNING {COLS}"
    ))
    .bind(hashes)
    .fetch_optional(pool)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<ApiToken>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM api_tokens WHERE tenant_id = $1 ORDER BY created_at DESC"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn revoke(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<ApiToken>> {
    sqlx::query_as(&format!(
        "UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, now())
          WHERE tenant_id = $1 AND id = $2 RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}
