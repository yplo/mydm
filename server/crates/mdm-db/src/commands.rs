// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Per-device command outbox and compliance reports (docs/contracts/v1.md
//! §6-7; ARCHITECTURE.md §9.3).
//!
//! A command is signed when created and stays pending until the device
//! acknowledges it with a final status or it expires, so a lost sync
//! response never loses a command and a duplicate never runs twice (the
//! agent de-duplicates by command ID).

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct DeviceCommand {
    pub id: Uuid,
    pub device_id: Uuid,
    #[serde(rename = "type")]
    #[sqlx(rename = "type")]
    pub command_type: String,
    pub params: Value,
    pub envelope: Value,
    pub kid: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub created_by: String,
    pub status: String,
    pub result_detail: Option<String>,
    pub result_at: Option<DateTime<Utc>>,
    pub acked_at: Option<DateTime<Utc>>,
}

const COLS: &str = "id, device_id, type, params, envelope, kid, issued_at, expires_at, created_by, status, result_detail, result_at, acked_at";

pub struct NewCommand<'a> {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub command_type: &'a str,
    pub params: &'a Value,
    pub envelope: &'a Value,
    pub kid: &'a str,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub created_by: &'a str,
}

pub async fn insert(conn: &mut PgConnection, c: &NewCommand<'_>) -> sqlx::Result<DeviceCommand> {
    sqlx::query_as(&format!(
        "INSERT INTO device_commands (id, tenant_id, device_id, type, params, envelope, kid, issued_at, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {COLS}"
    ))
    .bind(c.id)
    .bind(c.tenant_id)
    .bind(c.device_id)
    .bind(c.command_type)
    .bind(c.params)
    .bind(c.envelope)
    .bind(c.kid)
    .bind(c.issued_at)
    .bind(c.expires_at)
    .bind(c.created_by)
    .fetch_one(conn)
    .await
}

/// Commands still waiting for a final result, oldest first. Expired ones
/// are marked `expired` on the way.
pub async fn pending(
    conn: &mut PgConnection,
    device_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<DeviceCommand>> {
    sqlx::query(
        "UPDATE device_commands SET status = 'expired', result_at = now()
          WHERE device_id = $1 AND status IN ('queued', 'pending') AND expires_at <= now()",
    )
    .bind(device_id)
    .execute(&mut *conn)
    .await?;
    // Script runs whose command expired undelivered (docs/design/remote-commands-and-scripts.md).
    sqlx::query(
        "UPDATE script_runs SET state = 'expired', finished_at = now()
          WHERE device_id = $1 AND state IN ('queued', 'held')
            AND command_id IN (SELECT id FROM device_commands WHERE device_id = $1 AND status = 'expired')",
    )
    .bind(device_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM device_commands
          WHERE device_id = $1 AND status IN ('queued', 'pending')
          ORDER BY issued_at, id LIMIT $2"
    ))
    .bind(device_id)
    .bind(limit)
    .fetch_all(conn)
    .await
}

pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<DeviceCommand>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM device_commands WHERE tenant_id = $1 AND device_id = $2
          ORDER BY issued_at DESC, id DESC LIMIT $3"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Which of these commands a result from the device can still change something for: its own open
/// ones, and those an admin cancelled, which the device may have run before that.
pub async fn awaiting_result(
    pool: &PgPool,
    device_id: Uuid,
    ids: &[Uuid],
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM device_commands
          WHERE device_id = $1 AND id = ANY($2)
            AND (status IN ('queued', 'pending')
                 OR (status = 'expired' AND result_detail = 'cancelled'))",
    )
    .bind(device_id)
    .bind(ids)
    .fetch_all(pool)
    .await
}

/// Record a device's result. Only the device's own commands are touched, a
/// final status is never overwritten, and repeating an ack is harmless.
/// Returns whether a row changed.
pub async fn record_result(
    conn: &mut PgConnection,
    device_id: Uuid,
    command_id: Uuid,
    status: &str,
    detail: Option<&str>,
    at: DateTime<Utc>,
) -> sqlx::Result<bool> {
    let n = sqlx::query(
        "UPDATE device_commands SET status = $3, result_detail = $4, result_at = $5, acked_at = now()
          WHERE id = $1 AND device_id = $2 AND status IN ('queued', 'pending')",
    )
    .bind(command_id)
    .bind(device_id)
    .bind(status)
    .bind(detail)
    .bind(at)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Until when a `network_boot_once` that was not taken back may still make this device start from
/// the network: the agent takes the entry out itself then.
pub async fn network_start_until(
    conn: &mut PgConnection,
    device_id: Uuid,
) -> sqlx::Result<Option<DateTime<Utc>>> {
    sqlx::query_scalar(
        "SELECT max(c.expires_at) FROM device_commands c
          WHERE c.device_id = $1 AND c.type = 'network_boot_once' AND c.params->>'action' = 'set'
            AND c.status IN ('queued', 'pending', 'done') AND c.expires_at > now()
            AND NOT EXISTS (SELECT 1 FROM device_commands x
                             WHERE x.device_id = $1 AND x.type = 'network_boot_once'
                               AND x.params->>'action' = 'clear' AND x.issued_at >= c.issued_at
                               AND x.id > c.id)",
    )
    .bind(device_id)
    .fetch_one(conn)
    .await
}

/// The reinstall a waiting `network_boot_once` was sent for is over: a device that hasn't fetched
/// the command doesn't get it any more.
pub async fn withdraw_network_start(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE device_commands SET status = 'expired', result_detail = 'cancelled', result_at = now()
          WHERE device_id = $1 AND type = 'network_boot_once' AND params->>'action' = 'set'
            AND status IN ('queued', 'pending')",
    )
    .bind(device_id)
    .execute(conn)
    .await?
    .rows_affected())
}

/// The newest `network_boot_once`, set or clear, for the device page.
pub async fn last_network_start(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<DeviceCommand>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM device_commands
          WHERE tenant_id = $1 AND device_id = $2 AND type = 'network_boot_once'
          ORDER BY issued_at DESC, id DESC LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Report {
    pub id: i64,
    pub observed_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub merged_policy_sha256: Option<String>,
    pub settings: Value,
    pub events: Value,
}

/// Store a compliance report that arrived at `received_at`. `current`: it is the device's newest,
/// so the device's state follows it; otherwise only the history gets it (a queued report tried
/// again after a newer one was applied).
#[allow(clippy::too_many_arguments)]
pub async fn insert_report(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    observed_at: DateTime<Utc>,
    received_at: DateTime<Utc>,
    current: bool,
    merged_policy_sha256: Option<&str>,
    settings: &Value,
    events: &Value,
    compliance: &str,
) -> sqlx::Result<i64> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO device_reports (tenant_id, device_id, observed_at, received_at, merged_policy_sha256, settings, events)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(observed_at)
    .bind(received_at)
    .bind(merged_policy_sha256)
    .bind(settings)
    .bind(events)
    .fetch_one(&mut *conn)
    .await?;
    if !current {
        return Ok(id);
    }
    sqlx::query(
        "UPDATE devices SET merged_policy_sha256 = COALESCE($2, merged_policy_sha256), compliance = $3, last_report_at = $4
          WHERE id = $1",
    )
    .bind(device_id)
    .bind(merged_policy_sha256)
    .bind(compliance)
    .bind(received_at)
    .execute(conn)
    .await?;
    Ok(id)
}

pub async fn reports(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<Report>> {
    sqlx::query_as(
        "SELECT id, observed_at, received_at, merged_policy_sha256, settings, events FROM device_reports
          WHERE tenant_id = $1 AND device_id = $2 ORDER BY id DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// The type of a device's command (`unenroll`, `wipe`, …).
pub async fn command_type(
    conn: &mut PgConnection,
    device_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT type FROM device_commands WHERE id = $1 AND device_id = $2")
        .bind(id)
        .bind(device_id)
        .fetch_optional(conn)
        .await
}
