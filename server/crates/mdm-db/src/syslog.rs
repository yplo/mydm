// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How far the audit log has been handed to a syslog server
//! (docs/design/syslog-and-siem-forwarding.md). `audit::append` holds one lock until its
//! transaction commits, so entry numbers appear in commit order and "after the last one sent"
//! never skips an entry.

use crate::audit::AuditEntry;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// How long a process keeps sending without renewing, before another may take over.
const LEASE_SECS: f64 = 60.0;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Forwarding {
    pub last_id: i64,
    pub started_at: Option<DateTime<Utc>>,
    pub sent_total: i64,
    pub last_sent_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub error_since: Option<DateTime<Utc>>,
}

pub async fn get(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<Forwarding>> {
    sqlx::query_as(
        "SELECT last_id, started_at, sent_total, last_sent_at, last_error, error_since
           FROM syslog_forwarding WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

/// Take or renew the right to send, so several API processes send each entry once; `None` while
/// another process holds it.
pub async fn lease(
    pool: &PgPool,
    tenant_id: Uuid,
    holder: Uuid,
) -> sqlx::Result<Option<Forwarding>> {
    sqlx::query_as(
        "INSERT INTO syslog_forwarding AS f (tenant_id, holder, lease_until)
         VALUES ($1, $2, now() + make_interval(secs => $3))
         ON CONFLICT (tenant_id) DO UPDATE
            SET holder = excluded.holder, lease_until = excluded.lease_until
          WHERE f.holder = excluded.holder OR f.holder IS NULL OR f.lease_until < now()
         RETURNING last_id, started_at, sent_total, last_sent_at, last_error, error_since",
    )
    .bind(tenant_id)
    .bind(holder)
    .bind(LEASE_SECS)
    .fetch_optional(pool)
    .await
}

/// Forwarding was turned on: begin with the audit entry that says so (a number, since the clocks
/// of the database and the API may differ), or with the next entry where there is none.
pub async fn start(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE syslog_forwarding SET started_at = now(), last_error = NULL, error_since = NULL,
                last_id = coalesce(
                    (SELECT id - 1 FROM audit_log
                      WHERE tenant_id = $1 AND action = 'setting.changed'
                        AND detail->>'key' = 'syslog.enabled' ORDER BY id DESC LIMIT 1),
                    (SELECT max(id) FROM audit_log WHERE tenant_id = $1), 0)
          WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Forwarding is off.
pub async fn stop(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE syslog_forwarding SET started_at = NULL, last_error = NULL, error_since = NULL,
                holder = NULL, lease_until = NULL
          WHERE tenant_id = $1 AND started_at IS NOT NULL",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// The number of the last entry older than `at` (0: none).
async fn before(conn: &mut PgConnection, tenant_id: Uuid, at: DateTime<Utc>) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT coalesce(max(id), 0) FROM audit_log WHERE tenant_id = $1 AND at < $2",
    )
    .bind(tenant_id)
    .bind(at)
    .fetch_one(conn)
    .await
}

/// Send the entries from `since` on (again). Returns how many that is; `None` while forwarding
/// has not started.
pub async fn resend(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    since: DateTime<Utc>,
) -> sqlx::Result<Option<i64>> {
    let last = before(&mut *conn, tenant_id, since).await?;
    let done = sqlx::query(
        "UPDATE syslog_forwarding SET last_id = $2
          WHERE tenant_id = $1 AND started_at IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(last)
    .execute(&mut *conn)
    .await?;
    if done.rows_affected() == 0 {
        return Ok(None);
    }
    Ok(Some(waiting(conn, tenant_id, last).await?))
}

/// How many entries come after `last`.
pub async fn waiting(conn: &mut PgConnection, tenant_id: Uuid, last: i64) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND id > $2")
        .bind(tenant_id)
        .bind(last)
        .fetch_one(conn)
        .await
}

/// The next entries after `last`, oldest first.
pub async fn next(
    pool: &PgPool,
    tenant_id: Uuid,
    last: i64,
    limit: i64,
) -> sqlx::Result<Vec<AuditEntry>> {
    sqlx::query_as("SELECT * FROM audit_log WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3")
        .bind(tenant_id)
        .bind(last)
        .bind(limit)
        .fetch_all(pool)
        .await
}

/// Entries after `from` up to `to` went out. False when an admin asked for a resend in the
/// meantime: that starting point stays.
pub async fn sent(
    pool: &PgPool,
    tenant_id: Uuid,
    from: i64,
    to: i64,
    entries: i64,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE syslog_forwarding SET last_id = $3, sent_total = sent_total + $4,
                last_sent_at = now(), last_error = NULL, error_since = NULL
          WHERE tenant_id = $1 AND last_id = $2",
    )
    .bind(tenant_id)
    .bind(from)
    .bind(to)
    .bind(entries)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() > 0)
}

/// Sending failed: note why and since when, and go back to `rewind` where the connection may
/// have lost entries it had already taken.
pub async fn failed(
    pool: &PgPool,
    tenant_id: Uuid,
    error: &str,
    rewind: Option<i64>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE syslog_forwarding SET last_error = $2, error_since = coalesce(error_since, now()),
                last_id = least(last_id, coalesce($3, last_id))
          WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .bind(error)
    .bind(rewind)
    .execute(pool)
    .await?;
    Ok(())
}

/// Nothing waits and the connection stands: an earlier error is over.
pub async fn recovered(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE syslog_forwarding SET last_error = NULL, error_since = NULL
          WHERE tenant_id = $1 AND last_error IS NOT NULL",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?;
    Ok(())
}
