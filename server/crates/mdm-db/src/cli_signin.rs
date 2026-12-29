// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Requests of the command line to be signed in from the browser
//! (docs/design/role-based-access-control-for-admins.md, "Build spec: signing in the command line").
//! `pending` → `approved` → `collected`, or `pending` → `denied`; past `expires_at` nothing moves.

use crate::oidc::Session;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// Requests that may be open at once from one address, and from all of them.
const MAX_OPEN_PER_ADDRESS: i64 = 10;
const MAX_OPEN: i64 = 1000;
/// How long an approved request waits for the command line to collect its session (seconds).
const COLLECT_SECS: f64 = 120.0;

/// A request as the approval page shows it.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Request {
    pub id: Uuid,
    pub code: String,
    pub hostname: Option<String>,
    pub system: Option<String>,
    pub version: Option<String>,
    pub address: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

const REQUEST: &str = "id, code, hostname, system, version, address, created_at, expires_at";

pub struct NewRequest<'a> {
    pub verifier_hash: &'a str,
    pub hostname: Option<&'a str>,
    pub system: Option<&'a str>,
    pub version: Option<&'a str>,
    pub address: Option<&'a str>,
    pub minutes: i64,
}

/// Open a request with a new code. `None` when too many are open.
pub async fn start(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    n: &NewRequest<'_>,
) -> sqlx::Result<Option<Request>> {
    sqlx::query(
        "DELETE FROM cli_sign_ins r
          WHERE r.tenant_id = $1 AND r.expires_at < now() - interval '1 day'
            AND NOT EXISTS (SELECT 1 FROM admin_sessions s
                             WHERE s.id = r.session_id AND s.revoked_at IS NULL AND s.expires_at > now())",
    )
    .bind(tenant_id)
    .execute(&mut *conn)
    .await?;
    let (all, mine): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE address IS NOT DISTINCT FROM $2)
           FROM cli_sign_ins WHERE tenant_id = $1 AND status = 'pending' AND expires_at > now()",
    )
    .bind(tenant_id)
    .bind(n.address)
    .fetch_one(&mut *conn)
    .await?;
    if all >= MAX_OPEN || mine >= MAX_OPEN_PER_ADDRESS {
        return Ok(None);
    }
    // A code in use already (one in 8.5e11) is skipped; the next one is as good.
    for _ in 0..5 {
        let r: Option<Request> = sqlx::query_as(&format!(
            "INSERT INTO cli_sign_ins (id, tenant_id, code, verifier_hash, hostname, system, version,
                                       address, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(mins => $9::int))
             ON CONFLICT (tenant_id, code) DO NOTHING
             RETURNING {REQUEST}"
        ))
        .bind(Uuid::new_v4())
        .bind(tenant_id)
        .bind(mdm_core::signin::new_code())
        .bind(n.verifier_hash)
        .bind(n.hostname)
        .bind(n.system)
        .bind(n.version)
        .bind(n.address)
        .bind(n.minutes)
        .fetch_optional(&mut *conn)
        .await?;
        if r.is_some() {
            return Ok(r);
        }
    }
    Ok(None)
}

/// The request with this code (normalised) that waits for a decision.
pub async fn pending(pool: &PgPool, tenant_id: Uuid, code: &str) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(&format!(
        "SELECT {REQUEST} FROM cli_sign_ins
          WHERE tenant_id = $1 AND code = $2 AND status = 'pending' AND expires_at > now()"
    ))
    .bind(tenant_id)
    .bind(code)
    .fetch_optional(pool)
    .await
}

/// Approve (as session `by`) or deny a waiting request. `None` when it isn't waiting any more.
pub async fn decide(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    code: &str,
    by: Uuid,
    approve: bool,
) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(&format!(
        "UPDATE cli_sign_ins
            SET status = CASE WHEN $4 THEN 'approved' ELSE 'denied' END,
                approved_by = CASE WHEN $4 THEN $3 END,
                decided_at = now(),
                expires_at = now() + make_interval(secs => $5)
          WHERE tenant_id = $1 AND code = $2 AND status = 'pending' AND expires_at > now()
          RETURNING {REQUEST}"
    ))
    .bind(tenant_id)
    .bind(code)
    .bind(by)
    .bind(approve)
    .bind(COLLECT_SECS)
    .fetch_optional(conn)
    .await
}

/// A request found by its ID and verifier, locked until the transaction ends.
#[derive(Debug, FromRow)]
pub struct Held {
    pub status: String,
    pub expired: bool,
    pub approved_by: Option<Uuid>,
    pub hostname: Option<String>,
    pub address: Option<String>,
}

/// The request `id`, only for the holder of the verifier.
pub async fn held(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    verifier_hash: &str,
) -> sqlx::Result<Option<Held>> {
    sqlx::query_as(
        "SELECT status, expires_at <= now() AS expired, approved_by, hostname, address
           FROM cli_sign_ins WHERE tenant_id = $1 AND id = $2 AND verifier_hash = $3 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(verifier_hash)
    .fetch_optional(conn)
    .await
}

/// Open the command line's session for request `id`, with the person, role and device groups of the
/// session `by` that approved it, and mark the request collected. `None` when that session is over by
/// now (signed out, account disabled, role changed): then the approval is worth nothing either.
pub async fn collect(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    by: Uuid,
    token_hash: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<Option<Session>> {
    // Hold a local account still, so a change of it either counts here or ends the new session too.
    sqlx::query(
        "SELECT u.id FROM admin_users u
          WHERE u.tenant_id = $1
            AND 'local:' || u.id::text = (SELECT subject FROM admin_sessions WHERE id = $2)
            FOR SHARE",
    )
    .bind(tenant_id)
    .bind(by)
    .execute(&mut *conn)
    .await?;
    let s: Option<Session> = sqlx::query_as(
        "INSERT INTO admin_sessions (id, tenant_id, token_hash, subject, display, role,
                                     device_group_ids, expires_at)
         SELECT $1, $2, $3, s.subject, s.display, s.role, s.device_group_ids, $5
           FROM (SELECT subject, display, role, device_group_ids FROM admin_sessions
                  WHERE tenant_id = $2 AND id = $4 AND own_session_id IS NULL
                    AND revoked_at IS NULL AND expires_at > now() FOR SHARE) s
          WHERE NOT EXISTS (SELECT 1 FROM admin_users u
                             WHERE u.tenant_id = $2 AND 'local:' || u.id::text = s.subject
                               AND (u.break_glass OR u.disabled_at IS NOT NULL OR u.deleted_at IS NOT NULL))
         RETURNING id, tenant_id, subject, display, role, device_group_ids, expires_at",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(token_hash)
    .bind(by)
    .bind(expires_at)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(s) = &s {
        sqlx::query(
            "UPDATE cli_sign_ins SET status = 'collected', session_id = $3
              WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(s.id)
        .execute(conn)
        .await?;
    }
    Ok(s)
}

/// Whether session `id` is itself one of a command line. Such a session approves no other, or one
/// sign-in could be stretched for ever.
pub async fn is_cli_session(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM cli_sign_ins WHERE tenant_id = $1 AND session_id = $2)",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_one(pool)
    .await
}

/// A command line that is signed in.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct CliSession {
    /// The session's ID.
    pub id: Uuid,
    pub hostname: Option<String>,
    pub system: Option<String>,
    pub address: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}

/// The live command-line sessions of the person `subject`, newest first.
pub async fn sessions(
    pool: &PgPool,
    tenant_id: Uuid,
    subject: &str,
) -> sqlx::Result<Vec<CliSession>> {
    sqlx::query_as(
        "SELECT s.id, r.hostname, r.system, r.address, s.created_at, s.last_seen_at, s.expires_at
           FROM cli_sign_ins r JOIN admin_sessions s ON s.id = r.session_id
          WHERE r.tenant_id = $1 AND s.tenant_id = $1 AND s.subject = $2
            AND s.revoked_at IS NULL AND s.expires_at > now()
          ORDER BY s.created_at DESC",
    )
    .bind(tenant_id)
    .bind(subject)
    .fetch_all(pool)
    .await
}

/// End one of `subject`'s command-line sessions; false when there is no such live one.
pub async fn end(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    subject: &str,
    id: Uuid,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE admin_sessions s SET revoked_at = now()
          WHERE s.tenant_id = $1 AND s.id = $2 AND s.subject = $3 AND s.revoked_at IS NULL
            AND EXISTS (SELECT 1 FROM cli_sign_ins r WHERE r.tenant_id = $1 AND r.session_id = s.id)",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(subject)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}
