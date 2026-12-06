// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Sign-in requests of the sign-in broker (docs/design/identity-sso-and-sign-in-security.md,
//! "One web sign-in for every device flow (the sign-in broker)"): a device asks, the person signs
//! in on `/s/<code>` and approves or denies, the device collects a one-time ticket. Statuses move
//! `pending` → `authenticated` → `approved` | `denied`, `approved` → `used`, and an open request
//! past its expiry → `expired`. Every move is a guarded `UPDATE`, so two browsers or two devices
//! can't both win.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Request {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub code: String,
    pub purpose: String,
    pub device_id: Option<Uuid>,
    pub enrollment_token_id: Option<Uuid>,
    pub platform: String,
    pub hostname: Option<String>,
    pub os_version: Option<String>,
    pub serial: Option<String>,
    #[serde(skip)]
    pub poll_hash: String,
    pub redirect_uri: Option<String>,
    pub status: String,
    #[serde(skip)]
    pub browser_hash: Option<String>,
    pub idp_subject: Option<String>,
    pub display_name: Option<String>,
    pub upn: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
    #[serde(skip)]
    pub ticket_hash: Option<String>,
    pub ticket_expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub used_at: Option<DateTime<Utc>>,
}

pub struct NewRequest<'a> {
    pub tenant_id: Uuid,
    pub code: &'a str,
    pub purpose: &'a str,
    pub device_id: Option<Uuid>,
    pub enrollment_token_id: Option<Uuid>,
    pub platform: &'a str,
    pub hostname: Option<&'a str>,
    pub os_version: Option<&'a str>,
    pub serial: Option<&'a str>,
    pub poll_hash: &'a str,
    pub redirect_uri: Option<&'a str>,
    pub expires_at: DateTime<Utc>,
}

/// Insert a request. `None` when the code is already in use by an open request (pick another).
pub async fn create(conn: &mut PgConnection, r: &NewRequest<'_>) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(
        "INSERT INTO signin_requests (id, tenant_id, code, purpose, device_id, enrollment_token_id,
                platform, hostname, os_version, serial, poll_hash, redirect_uri, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (code) WHERE status IN ('pending', 'authenticated') DO NOTHING
         RETURNING *",
    )
    .bind(Uuid::now_v7())
    .bind(r.tenant_id)
    .bind(r.code)
    .bind(r.purpose)
    .bind(r.device_id)
    .bind(r.enrollment_token_id)
    .bind(r.platform)
    .bind(r.hostname)
    .bind(r.os_version)
    .bind(r.serial)
    .bind(r.poll_hash)
    .bind(r.redirect_uri)
    .bind(r.expires_at)
    .fetch_optional(conn)
    .await
}

/// Open requests (pending or signed in, not yet decided) made by this device or with this
/// enrollment token: the device side caps them.
pub async fn count_open(
    pool: &PgPool,
    device_id: Option<Uuid>,
    token_id: Option<Uuid>,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM signin_requests
          WHERE status IN ('pending', 'authenticated') AND expires_at > now()
            AND (device_id = $1 OR enrollment_token_id = $2)",
    )
    .bind(device_id)
    .bind(token_id)
    .fetch_one(pool)
    .await
}

pub async fn get(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<Request>> {
    sqlx::query_as("SELECT * FROM signin_requests WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
}

/// The open request with this code (any tenant: the page doesn't know the tenant yet).
pub async fn open_by_code(pool: &PgPool, code: &str) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(
        "SELECT * FROM signin_requests
          WHERE code = $1 AND status IN ('pending', 'authenticated') AND expires_at > now()",
    )
    .bind(code)
    .fetch_optional(pool)
    .await
}

/// Mark requests past their time `expired`: open ones past `expires_at`, approved ones whose
/// ticket was never collected before `expires_at`, and collected tickets past their 2 minutes.
/// Returns `(id, tenant)` of each, for the audit.
pub async fn expire_due(conn: &mut PgConnection) -> sqlx::Result<Vec<(Uuid, Uuid)>> {
    sqlx::query_as(
        "UPDATE signin_requests SET status = 'expired'
          WHERE (status IN ('pending', 'authenticated') AND expires_at <= now())
             OR (status = 'approved' AND ticket_hash IS NULL AND expires_at <= now())
             OR (status = 'approved' AND ticket_expires_at <= now())
          RETURNING id, tenant_id",
    )
    .fetch_all(conn)
    .await
}

/// Expire what is due and audit each as `signin_request.expired`.
pub async fn sweep(pool: &PgPool) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    for (id, tenant) in expire_due(&mut tx).await? {
        crate::audit::append(
            &mut tx,
            tenant,
            "system",
            "signin_request.expired",
            &format!("signin_request:{id}"),
            serde_json::json!({}),
        )
        .await?;
    }
    tx.commit().await
}

/// The person the identity provider signed in.
pub struct Person<'a> {
    pub subject: &'a str,
    pub display_name: &'a str,
    pub upn: Option<&'a str>,
    pub email: Option<&'a str>,
    pub groups: &'a [String],
}

/// The identity provider signed the person in from the browser holding `browser_hash`.
/// Only a pending request moves; returns whether it did.
pub async fn authenticated(
    conn: &mut PgConnection,
    id: Uuid,
    browser_hash: &str,
    p: &Person<'_>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE signin_requests SET status = 'authenticated', browser_hash = $2, idp_subject = $3,
                display_name = $4, upn = $5, email = $6, groups = $7
          WHERE id = $1 AND status = 'pending' AND expires_at > now()",
    )
    .bind(id)
    .bind(browser_hash)
    .bind(p.subject)
    .bind(p.display_name)
    .bind(p.upn)
    .bind(p.email)
    .bind(p.groups)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Approve or deny, from the browser that signed in. Returns the request when it moved.
pub async fn decide(
    conn: &mut PgConnection,
    id: Uuid,
    browser_hashes: &[String],
    approve: bool,
) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(
        "UPDATE signin_requests
            SET status = CASE WHEN $3 THEN 'approved' ELSE 'denied' END, decided_at = now()
          WHERE id = $1 AND status = 'authenticated' AND browser_hash = ANY($2) AND expires_at > now()
          RETURNING *",
    )
    .bind(id)
    .bind(browser_hashes)
    .bind(approve)
    .fetch_optional(conn)
    .await
}

/// Hand out the ticket of an approved request, once: its hash and expiry are stored and the
/// device gets the secret in that one answer. `None` when it was handed out already.
pub async fn issue_ticket(
    conn: &mut PgConnection,
    id: Uuid,
    ticket_hash: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(
        "UPDATE signin_requests SET ticket_hash = $2, ticket_expires_at = $3
          WHERE id = $1 AND status = 'approved' AND ticket_hash IS NULL AND expires_at > now()
          RETURNING *",
    )
    .bind(id)
    .bind(ticket_hash)
    .bind(expires_at)
    .fetch_optional(conn)
    .await
}

/// Use a ticket once: an approved request whose ticket hasn't expired moves to `used`.
pub async fn take_ticket(
    conn: &mut PgConnection,
    ticket_hashes: &[String],
) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(
        "UPDATE signin_requests SET status = 'used', used_at = now()
          WHERE ticket_hash = ANY($1) AND status = 'approved' AND ticket_expires_at > now()
          RETURNING *",
    )
    .bind(ticket_hashes)
    .fetch_optional(conn)
    .await
}

/// The request a ticket belongs to, whatever its state (to tell a reused ticket apart).
pub async fn by_ticket(pool: &PgPool, ticket_hashes: &[String]) -> sqlx::Result<Option<Request>> {
    sqlx::query_as("SELECT * FROM signin_requests WHERE ticket_hash = ANY($1)")
        .bind(ticket_hashes)
        .fetch_optional(pool)
        .await
}
