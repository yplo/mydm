// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ingest queue: device reports waiting to be applied
//! (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: ingest
//! queue"). What an entry means and how it is applied is `mdm-device`'s `ingest` module.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// Minutes until the next try after each error; the error after the last one fails the entry.
pub const RETRY_MINUTES: [i32; 4] = [1, 5, 15, 60];
/// Days a failed entry is kept for Retry.
pub const KEEP_FAILED_DAYS: i32 = 7;

/// What a queued entry holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Inventory,
    Report,
    ComplianceResults,
    /// Command results a device sent over MQTT, written by `mdm-broker` ([`push_acks`]).
    Acks,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Inventory => "inventory",
            Kind::Report => "report",
            Kind::ComplianceResults => "compliance_results",
            Kind::Acks => "acks",
        }
    }
    pub fn parse(s: &str) -> Option<Kind> {
        [
            Kind::Inventory,
            Kind::Report,
            Kind::ComplianceResults,
            Kind::Acks,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct Entry {
    pub id: i64,
    pub kind: String,
    pub payload: Value,
    pub received_at: DateTime<Utc>,
    pub attempts: i32,
    pub overtaken: bool,
}

/// Take a report for later. Returns the entry's number.
pub async fn push(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    kind: Kind,
    payload: &Value,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "INSERT INTO ingest_queue (tenant_id, device_id, kind, payload)
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(kind.as_str())
    .bind(payload)
    .fetch_one(conn)
    .await
}

/// [`push`] for `mdm-broker`, whose login may add entries but not read any (so no `RETURNING`).
pub async fn push_acks(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    payload: &Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO ingest_queue (tenant_id, device_id, kind, payload) VALUES ($1, $2, $3, $4)",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(Kind::Acks.as_str())
    .bind(payload)
    .execute(pool)
    .await?;
    Ok(())
}

/// A tenant's entries that have not failed for good.
pub async fn waiting(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM ingest_queue WHERE tenant_id = $1 AND failed_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
}

/// A device's entries: those never tried (a new report must not pass them), and all of them.
pub async fn of_device(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<(i64, i64)> {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE attempts = 0 AND failed_at IS NULL), count(*)
           FROM ingest_queue WHERE device_id = $1",
    )
    .bind(device_id)
    .fetch_one(conn)
    .await
}

/// Tenants with entries due now.
pub async fn tenants_due(pool: &PgPool) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT t.id FROM tenants t
          WHERE EXISTS (SELECT 1 FROM ingest_queue q
                         WHERE q.tenant_id = t.id AND q.failed_at IS NULL AND q.next_try_at <= now())
          ORDER BY t.id",
    )
    .fetch_all(pool)
    .await
}

/// Lock the device with the tenant's oldest entry due that no one else is working on.
/// Returns the device and its status.
pub async fn claim(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Option<(Uuid, String)>> {
    sqlx::query_as(
        "SELECT d.id, d.status FROM ingest_queue q JOIN devices d ON d.id = q.device_id
          WHERE q.tenant_id = $1 AND q.failed_at IS NULL AND q.next_try_at <= now()
          ORDER BY q.id LIMIT 1
            FOR UPDATE OF d SKIP LOCKED",
    )
    .bind(tenant_id)
    .fetch_optional(conn)
    .await
}

/// A locked device's next entries in the order they arrived: those due now, or (`untried`) only
/// those that were never tried.
pub async fn next(
    conn: &mut PgConnection,
    device_id: Uuid,
    untried: bool,
    limit: i64,
) -> sqlx::Result<Vec<Entry>> {
    sqlx::query_as(
        "SELECT id, kind, payload, received_at, attempts, overtaken FROM ingest_queue
          WHERE device_id = $1 AND failed_at IS NULL
            AND CASE WHEN $2 THEN attempts = 0 ELSE next_try_at <= now() END
          ORDER BY id LIMIT $3",
    )
    .bind(device_id)
    .bind(untried)
    .bind(limit)
    .fetch_all(conn)
    .await
}

/// The entry was applied.
pub async fn done(conn: &mut PgConnection, id: i64) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM ingest_queue WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// A newer report of the same kind was applied (`before`: its entry's number, `None` when it came
/// straight from a request), so older entries that had errors must not replace what it wrote:
/// older inventory and compliance results are dropped (for compliance results those of the same
/// `setting_id`), an older report keeps only its history line.
pub async fn overtake(
    conn: &mut PgConnection,
    device_id: Uuid,
    kind: Kind,
    before: Option<i64>,
    setting_id: Option<&str>,
) -> sqlx::Result<()> {
    let sql = if kind == Kind::Report {
        "UPDATE ingest_queue SET overtaken = true
          WHERE device_id = $1 AND kind = $2 AND id < $3 AND $4::text IS NULL"
    } else {
        "DELETE FROM ingest_queue
          WHERE device_id = $1 AND kind = $2 AND id < $3
            AND ($4::text IS NULL OR payload->>'setting_id' = $4)"
    };
    sqlx::query(sql)
        .bind(device_id)
        .bind(kind.as_str())
        .bind(before.unwrap_or(i64::MAX))
        .bind(setting_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Applying the entry failed: try again later, or give up after the last try. Returns whether it
/// failed for good.
pub async fn failed(
    conn: &mut PgConnection,
    id: i64,
    attempts: i32,
    error: &str,
) -> sqlx::Result<bool> {
    let wait = usize::try_from(attempts)
        .ok()
        .and_then(|a| RETRY_MINUTES.get(a))
        .copied();
    let error: String = error
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(500)
        .collect();
    sqlx::query(
        "UPDATE ingest_queue
            SET attempts = attempts + 1, error = $2,
                next_try_at = clock_timestamp() + make_interval(mins => COALESCE($3::int, 0)),
                failed_at = CASE WHEN $3::int IS NULL THEN clock_timestamp() END
          WHERE id = $1",
    )
    .bind(id)
    .bind(error)
    .bind(wait)
    .execute(conn)
    .await?;
    Ok(wait.is_none())
}

/// Drop everything a retired device still has in the queue.
pub async fn drop_device(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query("DELETE FROM ingest_queue WHERE device_id = $1")
        .bind(device_id)
        .execute(conn)
        .await?
        .rows_affected())
}

/// Delete entries that failed more than [`KEEP_FAILED_DAYS`] ago.
pub async fn purge(pool: &PgPool) -> sqlx::Result<u64> {
    Ok(
        sqlx::query("DELETE FROM ingest_queue WHERE failed_at < now() - make_interval(days => $1)")
            .bind(KEEP_FAILED_DAYS)
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

/// A failed entry as the console lists it. Never the payload.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Failed {
    pub id: i64,
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub serial: Option<String>,
    /// `inventory`, `report`, `compliance_results` or `acks`.
    pub kind: String,
    pub received_at: DateTime<Utc>,
    pub failed_at: DateTime<Utc>,
    pub error: Option<String>,
}

/// The queue's totals.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Totals {
    /// Entries to apply, those to be tried again included.
    pub waiting: i64,
    /// When the oldest of them arrived.
    pub oldest: Option<DateTime<Utc>>,
    /// Waiting entries whose last try ended in an error.
    pub retrying: i64,
    /// Entries given up after the fifth error.
    pub failed: i64,
}

/// Totals over a tenant's devices, `groups` limiting them to a scoped admin's device groups.
pub async fn totals(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Totals> {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE q.failed_at IS NULL) AS waiting,
                min(q.received_at) FILTER (WHERE q.failed_at IS NULL) AS oldest,
                count(*) FILTER (WHERE q.failed_at IS NULL AND q.attempts > 0) AS retrying,
                count(*) FILTER (WHERE q.failed_at IS NOT NULL) AS failed
           FROM ingest_queue q JOIN devices d ON d.id = q.device_id
          WHERE q.tenant_id = $1 AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))",
    )
    .bind(tenant_id)
    .bind(groups)
    .fetch_one(pool)
    .await
}

/// The newest failed entries.
pub async fn list_failed(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    limit: i64,
) -> sqlx::Result<Vec<Failed>> {
    sqlx::query_as(
        "SELECT q.id, q.device_id, d.hostname, d.serial, q.kind, q.received_at, q.failed_at, q.error
           FROM ingest_queue q JOIN devices d ON d.id = q.device_id
          WHERE q.tenant_id = $1 AND q.failed_at IS NOT NULL
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
          ORDER BY q.failed_at DESC, q.id DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(groups)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Put a failed entry back in the queue. Returns its device and kind, or `None` when there is no
/// such failed entry.
pub async fn retry(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: i64,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Option<(Uuid, String)>> {
    sqlx::query_as(
        "UPDATE ingest_queue q
            SET failed_at = NULL, attempts = 0, next_try_at = now(), error = NULL
           FROM devices d
          WHERE q.id = $2 AND q.tenant_id = $1 AND q.failed_at IS NOT NULL AND d.id = q.device_id
            AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))
      RETURNING q.device_id, q.kind",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(groups)
    .fetch_optional(conn)
    .await
}

/// How many of a device's reports wait to be applied.
pub async fn waiting_of_device(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM ingest_queue
          WHERE tenant_id = $1 AND device_id = $2 AND failed_at IS NULL",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_one(pool)
    .await
}
