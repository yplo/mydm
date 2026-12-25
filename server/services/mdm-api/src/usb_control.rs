// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! USB control on Windows and Linux in the admin API (docs/contracts/v1.md §59,
//! docs/design/usb-device-control.md "Build spec: USB control on Windows and Linux").
//!
//! Reading (`usb.view`): `GET /api/v1/usb/events` (devices plugged in, blocks, would-blocks,
//! uses allowed by an exception; paged), `GET /api/v1/usb/models` (each model seen in the fleet
//! with how many devices and blocks), `GET /api/v1/usb/requests`.
//!
//! Acting (`usb.manage`): `POST /api/v1/usb/requests/{rid}/approve` (`minutes`, default what the
//! user asked for) signs `usb_control_allow` for the device that asked; `…/deny`;
//! `POST /api/v1/devices/{id}/usb/allow` allows a device by its IDs for a while without a
//! request; `POST /api/v1/devices/{id}/usb/suspend` turns blocking off on one device for up to
//! 7 days (`minutes` 0 ends it). Every one is audited; the generic commands endpoint refuses
//! both command types, so they only come from here.
//!
//! At publish, [`check_setting`] runs the shared checks of `desktop.usb_control@1`.

use crate::policy::issue_command;
use crate::rbac::{actor, scope};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use mdm_core::policy::CommandType;
use mdm_core::usb_control::{
    self as core, check_match, DeviceMatch, ALLOW_MAX_MINUTES, SUSPEND_MAX_MINUTES,
};
use mdm_db::{audit, devices, usb_control as db};
use mdm_http::{check_len, page_limit, page_offset, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::BadRequest(m.into())
}

async fn device_in_scope(st: &AppState, device_id: Uuid) -> ApiResult<devices::Device> {
    let d = devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = scope() {
        if !d.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    Ok(d)
}

/// Publish check of a `desktop.usb_control@1` value (beside its JSON Schema).
pub fn check_setting(value: &Value) -> Result<(), String> {
    let s: core::Setting =
        serde_json::from_value(value.clone()).map_err(|e| format!("{}: {e}", core::SETTING))?;
    core::check(&s, Utc::now()).map_err(|e| format!("{}: {e}", core::SETTING))
}

async fn expire(st: &AppState) -> ApiResult<()> {
    let mut tx = st.pool.begin().await?;
    for id in db::expire_requests(&mut tx, st.tenant_id).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            "system",
            "usb_control.request_expired",
            &format!("usb_request:{id}"),
            json!({"request_id": id}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

// =============================================================================================
// Reading
// =============================================================================================

#[derive(Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    device_id: Option<Uuid>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    usb_id: Option<String>,
    #[serde(default)]
    since: Option<DateTime<Utc>>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Serialize)]
pub struct EventsPage {
    pub items: Vec<db::EventRow>,
    pub total: i64,
}

pub async fn events(
    State(st): State<AppState>,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Json<EventsPage>> {
    check_len("kind", q.kind.as_deref(), 32)?;
    check_len("usb_id", q.usb_id.as_deref(), 9)?;
    let groups = scope();
    let (items, total) = db::events(
        &st.pool,
        st.tenant_id,
        &db::EventFilter {
            device_id: q.device_id,
            kind: q.kind.as_deref(),
            usb_id: q.usb_id.as_deref(),
            since: q.since,
            groups: groups.as_deref(),
        },
        page_limit(q.limit),
        page_offset(q.offset),
    )
    .await?;
    Ok(Json(EventsPage { items, total }))
}

#[derive(Deserialize)]
pub struct ModelsQuery {
    /// Days back (default 30, at most 3650).
    #[serde(default)]
    days: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
}

pub async fn models(
    State(st): State<AppState>,
    Query(q): Query<ModelsQuery>,
) -> ApiResult<Json<crate::answers::Items<db::ModelRow>>> {
    let days = q.days.unwrap_or(30).clamp(1, 3650);
    let groups = scope();
    let items = db::models(
        &st.pool,
        st.tenant_id,
        Utc::now() - Duration::days(days),
        groups.as_deref(),
        page_limit(q.limit),
    )
    .await?;
    Ok(Json(crate::answers::Items { items }))
}

#[derive(Deserialize)]
pub struct RequestsQuery {
    #[serde(default)]
    device_id: Option<Uuid>,
    /// Pending requests only.
    #[serde(default)]
    open: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
}

pub async fn requests(
    State(st): State<AppState>,
    Query(q): Query<RequestsQuery>,
) -> ApiResult<Json<Vec<db::Request>>> {
    expire(&st).await?;
    let groups = scope();
    Ok(Json(
        db::requests(
            &st.pool,
            st.tenant_id,
            q.device_id,
            q.open.unwrap_or(false),
            groups.as_deref(),
            page_limit(q.limit),
        )
        .await?,
    ))
}

// =============================================================================================
// Requests
// =============================================================================================

#[derive(Deserialize)]
pub struct ApproveBody {
    /// Allow on the device for this long (default: what the user asked for).
    #[serde(default)]
    minutes: Option<u32>,
    /// Allow every device of this model, not only this serial.
    #[serde(default)]
    any_serial: Option<bool>,
    #[serde(default)]
    note: Option<String>,
}

/// The device a request or an allow names, as narrowly as its IDs allow.
fn match_of(d: &core::UsbDevice, any_serial: bool) -> DeviceMatch {
    DeviceMatch {
        vendor_id: d.vendor_id.to_ascii_lowercase(),
        product_id: Some(d.product_id.to_ascii_lowercase()),
        serial: if any_serial { None } else { d.serial.clone() },
    }
}

pub async fn approve_request(
    State(st): State<AppState>,
    Path(rid): Path<Uuid>,
    Json(b): Json<ApproveBody>,
) -> ApiResult<Json<db::Request>> {
    check_len("note", b.note.as_deref(), core::MAX_NOTE)?;
    expire(&st).await?;
    let mut tx = st.pool.begin().await?;
    let r = db::get_request(&mut tx, st.tenant_id, rid)
        .await?
        .ok_or(ApiError::NotFound)?;
    device_in_scope(&st, r.device_id).await?;
    if r.status != "pending" {
        return Err(ApiError::Conflict(format!(
            "the request is {}, not pending",
            r.status
        )));
    }
    let m = match_of(&r.usb_device.0, b.any_serial.unwrap_or(false));
    check_match(&m).map_err(bad)?;
    let minutes = b.minutes.unwrap_or(r.minutes as u32);
    if minutes == 0 || minutes > ALLOW_MAX_MINUTES {
        return Err(bad("`minutes` is 1-129600 (90 days)"));
    }
    let until = Utc::now() + Duration::minutes(minutes as i64);
    let me = actor();
    let cmd = issue_command(
        &st,
        &mut tx,
        r.device_id,
        CommandType::UsbControlAllow,
        &json!({"match": m, "until": until, "request_id": rid}),
        7 * 86400,
    )
    .await?;
    let out = db::decide_request(
        &mut tx,
        st.tenant_id,
        rid,
        true,
        &me,
        b.note.as_deref(),
        Some(until),
        Some(cmd.id),
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("the request is no longer pending".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "usb_control.request_approved",
        &format!("device:{}", r.device_id),
        json!({"request_id": rid, "usb_device": r.usb_device.0.display_name(), "match": m,
               "until": until, "command_id": cmd.id, "note": b.note}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct DenyBody {
    #[serde(default)]
    note: Option<String>,
}

pub async fn deny_request(
    State(st): State<AppState>,
    Path(rid): Path<Uuid>,
    Json(b): Json<DenyBody>,
) -> ApiResult<Json<db::Request>> {
    check_len("note", b.note.as_deref(), core::MAX_NOTE)?;
    expire(&st).await?;
    let mut tx = st.pool.begin().await?;
    let r = db::get_request(&mut tx, st.tenant_id, rid)
        .await?
        .ok_or(ApiError::NotFound)?;
    device_in_scope(&st, r.device_id).await?;
    let me = actor();
    let out = db::decide_request(
        &mut tx,
        st.tenant_id,
        rid,
        false,
        &me,
        b.note.as_deref(),
        None,
        None,
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("the request is no longer pending".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "usb_control.request_denied",
        &format!("device:{}", r.device_id),
        json!({"request_id": rid, "usb_device": r.usb_device.0.display_name(), "note": b.note}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(out))
}

// =============================================================================================
// Per device
// =============================================================================================

#[derive(Deserialize)]
pub struct AllowBody {
    #[serde(rename = "match")]
    matches: DeviceMatch,
    minutes: u32,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Serialize)]
pub struct Issued {
    pub command_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
}

pub async fn allow(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<AllowBody>,
) -> ApiResult<(StatusCode, Json<Issued>)> {
    device_in_scope(&st, id).await?;
    check_len("reason", b.reason.as_deref(), core::MAX_NOTE)?;
    let mut m = b.matches;
    m.vendor_id = m.vendor_id.to_ascii_lowercase();
    m.product_id = m.product_id.map(|p| p.to_ascii_lowercase());
    check_match(&m).map_err(bad)?;
    if m.product_id.is_none() {
        return Err(bad(
            "name the product too: a whole maker is allowed through the policy",
        ));
    }
    if b.minutes == 0 || b.minutes > ALLOW_MAX_MINUTES {
        return Err(bad("`minutes` is 1-129600 (90 days)"));
    }
    let until = Utc::now() + Duration::minutes(b.minutes as i64);
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let cmd = issue_command(
        &st,
        &mut tx,
        id,
        CommandType::UsbControlAllow,
        &json!({"match": m, "until": until}),
        7 * 86400,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "usb_control.allow",
        &format!("device:{id}"),
        json!({"match": m, "until": until, "reason": b.reason, "command_id": cmd.id}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(Issued {
            command_id: cmd.id,
            until: Some(until),
        }),
    ))
}

#[derive(Deserialize)]
pub struct SuspendBody {
    minutes: u32,
    #[serde(default)]
    reason: Option<String>,
}

pub async fn suspend(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<SuspendBody>,
) -> ApiResult<(StatusCode, Json<Issued>)> {
    device_in_scope(&st, id).await?;
    check_len("reason", b.reason.as_deref(), core::MAX_NOTE)?;
    if b.minutes > SUSPEND_MAX_MINUTES {
        return Err(bad("`minutes` is 0-10080 (7 days)"));
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let cmd = issue_command(
        &st,
        &mut tx,
        id,
        CommandType::UsbControlSuspend,
        &json!({"minutes": b.minutes}),
        7 * 86400,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        if b.minutes == 0 {
            "usb_control.suspend_end"
        } else {
            "usb_control.suspend"
        },
        &format!("device:{id}"),
        json!({"minutes": b.minutes, "reason": b.reason, "command_id": cmd.id}),
    )
    .await?;
    tx.commit().await?;
    let until = (b.minutes > 0).then(|| Utc::now() + Duration::minutes(b.minutes as i64));
    Ok((
        StatusCode::CREATED,
        Json(Issued {
            command_id: cmd.id,
            until,
        }),
    ))
}
