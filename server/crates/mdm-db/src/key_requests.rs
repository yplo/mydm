// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Key operations waiting for a second admin, and what became of them
//! (docs/design/key-inventory-and-rotation.md, "Build spec: two admins for key operations"). The
//! rules are in `mdm-api/src/key_approval.rs`; a row never holds a private key or a secret.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct KeyRequest {
    pub id: Uuid,
    /// What will be done, e.g. `activate_key` or `retire_root`.
    pub operation: String,
    /// The key or CA, as the audit log names it.
    pub target: String,
    /// Exactly what will be done. Public material only.
    pub body: Value,
    /// SHA-256 of the canonical JSON of `{operation, body}`; an approval names it.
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
    /// at once by one admin).
    pub status: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    /// Why it failed or went stale.
    pub result: Option<String>,
}

const COLS: &str =
    "id, operation, target, body, digest, state, summary, requested_by, requested_subject,
    requested_at, expires_at,
    CASE WHEN status = 'pending' AND expires_at <= now() THEN 'expired' ELSE status END AS status,
    decided_by, decided_at, result";

pub struct NewKeyRequest<'a> {
    pub operation: &'a str,
    pub target: &'a str,
    pub body: &'a Value,
    pub digest: &'a str,
    pub state: &'a Value,
    pub summary: &'a Value,
    pub requested_by: &'a str,
    pub requested_subject: Option<&'a str>,
    pub expires_at: DateTime<Utc>,
    /// Done already, by one admin.
    pub emergency: bool,
}

/// Store a request. `None` when the same operation waits already.
pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewKeyRequest<'_>,
) -> sqlx::Result<Option<KeyRequest>> {
    // An expired one that nobody decided no longer waits: it makes room for the new one.
    sqlx::query(
        "UPDATE key_requests SET status = 'expired', decided_at = expires_at
          WHERE tenant_id = $1 AND digest = $2 AND status = 'pending' AND expires_at <= now()",
    )
    .bind(tenant_id)
    .bind(r.digest)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "INSERT INTO key_requests (id, tenant_id, operation, target, body, digest, state, summary,
                requested_by, requested_subject, expires_at, status, decided_by, decided_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::text, $10, $11,
                 CASE WHEN $12::boolean THEN 'emergency' ELSE 'pending' END,
                 CASE WHEN $12::boolean THEN $9::text END, CASE WHEN $12::boolean THEN now() END)
         ON CONFLICT (tenant_id, digest) WHERE status = 'pending' DO NOTHING
         RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(r.operation)
    .bind(r.target)
    .bind(r.body)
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

/// The request for the same operation that still waits.
pub async fn waiting(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    digest: &str,
) -> sqlx::Result<Option<KeyRequest>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM key_requests
          WHERE tenant_id = $1 AND digest = $2 AND status = 'pending' AND expires_at > now()"
    ))
    .bind(tenant_id)
    .bind(digest)
    .fetch_optional(conn)
    .await
}

pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    open_only: bool,
    limit: i64,
) -> sqlx::Result<Vec<KeyRequest>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM key_requests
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
) -> sqlx::Result<Option<KeyRequest>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM key_requests WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Close a waiting request; false when it was closed already.
pub async fn decide(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    status: &str,
    actor: &str,
    result: Option<&str>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE key_requests SET status = $3, decided_by = $4, decided_at = now(), result = $5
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
