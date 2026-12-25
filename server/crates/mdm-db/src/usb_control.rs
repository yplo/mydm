// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! USB control on Windows and Linux (docs/contracts/v1.md §59): what devices report about USB
//! devices (`usb_events`) and users' requests to use a blocked device (`usb_requests`). An
//! approval itself travels as a signed `usb_control_allow` command (`mdm-api/src/usb_control.rs`).

use chrono::{DateTime, Duration, Utc};
use mdm_core::app_control::{RequestDecision, RequestState};
use mdm_core::usb_control::{
    DeviceRequest, Event, UsbDevice, ALLOW_MAX_MINUTES, MAX_NOTE, MAX_SERIAL,
};
use serde::Serialize;
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// `vvvv:pppp` in lowercase hex: how the console groups the same model across devices.
pub fn usb_id(d: &UsbDevice) -> String {
    format!(
        "{}:{}",
        d.vendor_id.to_ascii_lowercase(),
        d.product_id.to_ascii_lowercase()
    )
}

fn serial(d: &UsbDevice) -> Option<String> {
    d.serial
        .as_deref()
        .map(|s| s.chars().take(MAX_SERIAL).collect())
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// Stores events; a repeated id (a resent batch) is ignored. Returns the newly stored ones.
pub async fn add_events(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    events: &[Event],
    now: DateTime<Utc>,
) -> sqlx::Result<Vec<Event>> {
    let mut stored = vec![];
    for e in events {
        let r = sqlx::query(
            "INSERT INTO usb_events
                (id, tenant_id, device_id, at, kind, usb_id, serial, usb_device, user_name, rule,
                 reason, mechanism, count)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(e.id)
        .bind(tenant_id)
        .bind(device_id)
        .bind(e.at.min(now))
        .bind(e.kind.as_str())
        .bind(usb_id(&e.device))
        .bind(serial(&e.device))
        .bind(Json(&e.device))
        .bind(e.user.as_deref())
        .bind(e.rule.as_deref())
        .bind(e.reason.as_ref().map(Json))
        .bind(e.mechanism.as_deref())
        .bind(e.count.max(1) as i32)
        .execute(&mut *conn)
        .await?;
        if r.rows_affected() == 1 {
            stored.push(e.clone());
        }
    }
    Ok(stored)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct EventRow {
    pub id: Uuid,
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub device_group_id: Option<Uuid>,
    pub at: DateTime<Utc>,
    pub kind: String,
    pub usb_id: String,
    pub serial: Option<String>,
    pub usb_device: Json<UsbDevice>,
    pub user_name: Option<String>,
    pub rule: Option<String>,
    pub reason: Option<Json<Value>>,
    pub mechanism: Option<String>,
    pub count: i32,
}

#[derive(Debug, Default)]
pub struct EventFilter<'a> {
    pub device_id: Option<Uuid>,
    pub kind: Option<&'a str>,
    pub usb_id: Option<&'a str>,
    pub since: Option<DateTime<Utc>>,
    pub groups: Option<&'a [Uuid]>,
}

/// Newest first, with the total for the console's pager.
pub async fn events(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &EventFilter<'_>,
    limit: i64,
    offset: i64,
) -> sqlx::Result<(Vec<EventRow>, i64)> {
    const WHERE: &str = "WHERE e.tenant_id = $1 AND ($2::uuid IS NULL OR e.device_id = $2)
            AND ($3::text IS NULL OR e.kind = $3)
            AND ($4::text IS NULL OR e.usb_id = lower($4))
            AND ($5::timestamptz IS NULL OR e.at >= $5)
            AND ($6::uuid[] IS NULL OR d.device_group_id = ANY($6))";
    let rows = sqlx::query_as(&format!(
        "SELECT e.id, e.device_id, d.hostname, d.device_group_id, e.at, e.kind, e.usb_id,
                e.serial, e.usb_device, e.user_name, e.rule, e.reason, e.mechanism, e.count
           FROM usb_events e JOIN devices d ON d.id = e.device_id {WHERE}
          ORDER BY e.at DESC, e.id LIMIT $7 OFFSET $8"
    ))
    .bind(tenant_id)
    .bind(f.device_id)
    .bind(f.kind)
    .bind(f.usb_id)
    .bind(f.since)
    .bind(f.groups)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let total: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM usb_events e JOIN devices d ON d.id = e.device_id {WHERE}"
    ))
    .bind(tenant_id)
    .bind(f.device_id)
    .bind(f.kind)
    .bind(f.usb_id)
    .bind(f.since)
    .bind(f.groups)
    .fetch_one(pool)
    .await?;
    Ok((rows, total))
}

/// One line per USB model seen in the fleet: on how many devices, blocked how often, last seen.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ModelRow {
    pub usb_id: String,
    pub name: Option<String>,
    pub devices: i64,
    pub blocked: i64,
    pub would_block: i64,
    pub last_seen: DateTime<Utc>,
}

pub async fn models(
    pool: &PgPool,
    tenant_id: Uuid,
    since: DateTime<Utc>,
    groups: Option<&[Uuid]>,
    limit: i64,
) -> sqlx::Result<Vec<ModelRow>> {
    sqlx::query_as(
        "SELECT e.usb_id,
                (array_agg(coalesce(e.usb_device->>'product', e.usb_device->>'manufacturer')
                           ORDER BY e.at DESC))[1] AS name,
                count(DISTINCT e.device_id) AS devices,
                coalesce(sum(e.count) FILTER (WHERE e.kind = 'blocked'), 0) AS blocked,
                coalesce(sum(e.count) FILTER (WHERE e.kind = 'would_block'), 0) AS would_block,
                max(e.at) AS last_seen
           FROM usb_events e JOIN devices d ON d.id = e.device_id
          WHERE e.tenant_id = $1 AND e.at >= $2
            AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))
          GROUP BY e.usb_id ORDER BY max(e.at) DESC LIMIT $4",
    )
    .bind(tenant_id)
    .bind(since)
    .bind(groups)
    .bind(limit)
    .fetch_all(pool)
    .await
}

// ---------------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Request {
    pub id: Uuid,
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub device_group_id: Option<Uuid>,
    pub requested_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub usb_id: String,
    pub serial: Option<String>,
    pub usb_device: Json<UsbDevice>,
    pub reason: Option<String>,
    pub minutes: i32,
    pub user_name: Option<String>,
    pub status: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decision_note: Option<String>,
    pub until: Option<DateTime<Utc>>,
    pub command_id: Option<Uuid>,
}

const REQ_COLS: &str = "r.id, r.device_id, d.hostname, d.device_group_id, r.requested_at, \
    r.received_at, r.expires_at, r.usb_id, r.serial, r.usb_device, r.reason, r.minutes, r.user_name, \
    r.status, r.decided_by, r.decided_at, r.decision_note, r.until, r.command_id";

/// Stores new requests from a device (a repeated id is ignored); returns the new ones.
pub async fn add_requests(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    reqs: &[DeviceRequest],
    expiry: Duration,
    now: DateTime<Utc>,
) -> sqlx::Result<Vec<Uuid>> {
    let mut out = vec![];
    for r in reqs {
        let reason: Option<String> = r
            .reason
            .as_deref()
            .map(|s| s.chars().take(MAX_NOTE).collect());
        let res = sqlx::query(
            "INSERT INTO usb_requests
                (id, tenant_id, device_id, requested_at, expires_at, usb_id, serial, usb_device,
                 reason, minutes, user_name)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(r.id)
        .bind(tenant_id)
        .bind(device_id)
        .bind(r.at.min(now))
        .bind(now + expiry)
        .bind(usb_id(&r.device))
        .bind(serial(&r.device))
        .bind(Json(&r.device))
        .bind(reason)
        .bind(r.minutes.clamp(1, ALLOW_MAX_MINUTES) as i32)
        .bind(r.user.as_deref())
        .execute(&mut *conn)
        .await?;
        if res.rows_affected() == 1 {
            out.push(r.id);
        }
    }
    Ok(out)
}

pub async fn expire_requests(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "UPDATE usb_requests SET status = 'expired'
          WHERE tenant_id = $1 AND status = 'pending' AND expires_at < now() RETURNING id",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| r.0).collect())
}

pub async fn get_request(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(&format!(
        "SELECT {REQ_COLS} FROM usb_requests r JOIN devices d ON d.id = r.device_id
          WHERE r.tenant_id = $1 AND r.id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn requests(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Option<Uuid>,
    open_only: bool,
    groups: Option<&[Uuid]>,
    limit: i64,
) -> sqlx::Result<Vec<Request>> {
    sqlx::query_as(&format!(
        "SELECT {REQ_COLS} FROM usb_requests r JOIN devices d ON d.id = r.device_id
          WHERE r.tenant_id = $1 AND ($2::uuid IS NULL OR r.device_id = $2)
            AND (NOT $3 OR r.status = 'pending')
            AND ($4::uuid[] IS NULL OR d.device_group_id = ANY($4))
          ORDER BY (r.status = 'pending') DESC, r.requested_at DESC LIMIT $5"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(open_only)
    .bind(groups)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Moves a pending request to approved or denied. `None` when it isn't pending any more.
#[allow(clippy::too_many_arguments)]
pub async fn decide_request(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    approved: bool,
    actor: &str,
    note: Option<&str>,
    until: Option<DateTime<Utc>>,
    command_id: Option<Uuid>,
) -> sqlx::Result<Option<Request>> {
    let r = sqlx::query(
        "UPDATE usb_requests SET status = $3, decided_by = $4, decided_at = now(),
                decision_note = $5, until = $6, command_id = $7
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(if approved { "approved" } else { "denied" })
    .bind(actor)
    .bind(note)
    .bind(until)
    .bind(command_id)
    .execute(&mut *conn)
    .await?;
    if r.rows_affected() == 0 {
        return Ok(None);
    }
    get_request(conn, tenant_id, id).await
}

/// Decisions on a device's requests, for the device's next event batch.
pub async fn device_decisions(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Vec<RequestDecision>> {
    type Row = (Uuid, String, Option<DateTime<Utc>>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, status, until, decision_note FROM usb_requests
          WHERE tenant_id = $1 AND device_id = $2
            AND (status = 'pending' OR decided_at > now() - interval '30 days'
                 OR (status = 'expired' AND expires_at > now() - interval '30 days'))
          ORDER BY requested_at DESC LIMIT 100",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, status, until, message)| RequestDecision {
            id,
            state: match status.as_str() {
                "approved" => RequestState::Approved,
                "denied" => RequestState::Denied,
                "expired" => RequestState::Expired,
                "pending" => RequestState::Pending,
                _ => RequestState::Unknown,
            },
            until,
            message,
        })
        .collect())
}
