// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Changes of roles and accounts waiting for a second admin, and what became of them
//! (docs/design/role-based-access-control-for-admins.md, "Build spec: a second admin for roles").
//! The rules are in `mdm-api/src/role_approval.rs`.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct RoleRequest {
    pub id: Uuid,
    /// What will be done, e.g. `update_role` or `create_account`.
    pub operation: String,
    /// The role, account, token or provider, as the audit log names it.
    pub target: String,
    /// Exactly what will be done, without secrets.
    pub body: Value,
    /// Hashes and sealed secrets that belong to it: never sent anywhere.
    #[serde(skip)]
    pub held: Option<Value>,
    /// SHA-256 over what will be done; an approval names it.
    pub digest: String,
    #[serde(skip)]
    pub state: Value,
    /// The same in words: `[{name, value}]`.
    pub summary: Value,
    pub requested_by: String,
    #[serde(skip)]
    pub requested_subject: Option<String>,
    pub requested_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// `pending`, `done`, `failed`, `stale`, `denied`, `withdrawn`, `expired`, or `emergency` (done
    /// at once with the emergency account).
    pub status: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    /// Why it failed or went stale.
    pub result: Option<String>,
}

const COLS: &str =
    "id, operation, target, body, held, digest, state, summary, requested_by, requested_subject,
    requested_at, expires_at,
    CASE WHEN status = 'pending' AND expires_at <= now() THEN 'expired' ELSE status END AS status,
    decided_by, decided_at, result";

pub struct NewRoleRequest<'a> {
    pub operation: &'a str,
    pub target: &'a str,
    pub body: &'a Value,
    pub held: Option<&'a Value>,
    pub digest: &'a str,
    pub state: &'a Value,
    pub summary: &'a Value,
    pub requested_by: &'a str,
    pub requested_subject: Option<&'a str>,
    pub expires_at: DateTime<Utc>,
    /// Done already, with the emergency account; `held` is then not stored.
    pub emergency: bool,
}

/// Store a request. `None` when the same change waits already.
pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewRoleRequest<'_>,
) -> sqlx::Result<Option<RoleRequest>> {
    sqlx::query_as(&format!(
        "INSERT INTO role_requests (id, tenant_id, operation, target, body, held, digest, state,
                summary, requested_by, requested_subject, expires_at, status, decided_by, decided_at)
         VALUES ($1, $2, $3, $4, $5, CASE WHEN $13::boolean THEN NULL ELSE $6::jsonb END, $7, $8, $9,
                 $10::text, $11, $12,
                 CASE WHEN $13::boolean THEN 'emergency' ELSE 'pending' END,
                 CASE WHEN $13::boolean THEN $10::text END, CASE WHEN $13::boolean THEN now() END)
         ON CONFLICT (tenant_id, digest) WHERE status = 'pending' DO NOTHING
         RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(r.operation)
    .bind(r.target)
    .bind(r.body)
    .bind(r.held)
    .bind(r.digest)
    .bind(r.state)
    .bind(r.summary)
    .bind(r.requested_by)
    .bind(r.requested_subject)
    .bind(r.expires_at)
    .bind(r.emergency)
    .fetch_optional(conn)
    .await
}

/// The same change that still waits: by digest, or for one with a password or secret of its own
/// (whose digest is new each time) by what it does to what.
pub async fn waiting(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    digest: &str,
    same: Option<(&str, &str)>,
) -> sqlx::Result<Option<RoleRequest>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM role_requests
          WHERE tenant_id = $1 AND status = 'pending' AND expires_at > now()
            AND (digest = $2 OR (operation = $3 AND target = $4))
          ORDER BY (digest = $2) DESC LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(digest)
    .bind(same.map(|s| s.0))
    .bind(same.map(|s| s.1))
    .fetch_optional(conn)
    .await
}

pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    open_only: bool,
    limit: i64,
) -> sqlx::Result<Vec<RoleRequest>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM role_requests
          WHERE tenant_id = $1 AND (NOT $2 OR (status = 'pending' AND expires_at > now()))
          ORDER BY requested_at DESC LIMIT $3"
    ))
    .bind(tenant_id)
    .bind(open_only)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// The request, locked for a decision.
pub async fn for_update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<RoleRequest>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM role_requests WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Close a waiting request and forget its hashes; false when it was closed already.
pub async fn decide(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    status: &str,
    actor: &str,
    result: Option<&str>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE role_requests SET status = $3, decided_by = $4, decided_at = now(), result = $5,
                held = NULL
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(status)
    .bind(actor)
    .bind(result)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// Close the requests nobody decided in time and forget their hashes.
pub async fn expire(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Vec<RoleRequest>> {
    sqlx::query_as(&format!(
        "UPDATE role_requests SET status = 'expired', decided_at = expires_at, held = NULL
          WHERE tenant_id = $1 AND status = 'pending' AND expires_at <= now()
          RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}

/// How many people other than `except` could approve: enabled local Owner accounts (never the
/// emergency account), and people who were signed in as Owner through single sign-on in the last 30
/// days while a provider is still set up.
pub async fn approvers(pool: &PgPool, tenant_id: Uuid, except: Option<&str>) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM (
            SELECT 'local:' || id::text AS subject FROM admin_users
             WHERE tenant_id = $1 AND role = 'owner' AND NOT break_glass
               AND disabled_at IS NULL AND deleted_at IS NULL
            UNION
            SELECT subject FROM admin_sessions
             WHERE tenant_id = $1 AND role = 'owner' AND subject NOT LIKE 'local:%'
               AND impersonated_user_id IS NULL AND created_at > now() - interval '30 days'
               AND EXISTS (SELECT 1 FROM identity_providers WHERE tenant_id = $1)
         ) p WHERE $2::text IS NULL OR subject <> $2",
    )
    .bind(tenant_id)
    .bind(except)
    .fetch_one(pool)
    .await
}
