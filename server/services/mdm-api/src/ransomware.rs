// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ransomware incidents (docs/contracts/v1.md §47; docs/design/ransomware-protection.md): the
//! list, resolving and reopening, and the signed command `ransomware_action` that releases a
//! program, cuts a device off or reconnects it. Security path: it lets a stopped program run.

use crate::policy::issue_command;
use crate::{rbac, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use mdm_core::policy::CommandType;
use mdm_core::ransomware::{self as core, CommandParams};
use mdm_db::{audit, commands::DeviceCommand, devices, ransomware as db};
use mdm_http::{check_len, page_limit, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// A device that is cut off or switched off may take a while to fetch it.
const TTL_SECS: i64 = 7 * 86400;

#[derive(Deserialize)]
pub struct ListQuery {
    /// `open` or `resolved`; both without it.
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    device_id: Option<Uuid>,
    /// Only incidents before this time, for the next page.
    #[serde(default)]
    before: Option<DateTime<Utc>>,
    #[serde(default)]
    limit: Option<i64>,
}

#[derive(Serialize)]
pub struct Incidents {
    pub items: Vec<db::Row>,
    /// Open incidents on every device the caller may see, whatever the filter.
    pub open: i64,
}

/// Programs that devices stopped or reported for destroying files, newest first.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Incidents>> {
    if q.status
        .as_deref()
        .is_some_and(|s| !matches!(s, "open" | "resolved"))
    {
        return Err(ApiError::BadRequest(
            "`status` must be open or resolved".into(),
        ));
    }
    let scope = rbac::scope();
    let items = db::list(
        &st.pool,
        st.tenant_id,
        &db::Filter {
            status: q.status.as_deref(),
            device_id: q.device_id,
            groups: scope.as_deref(),
            before: q.before,
            limit: page_limit(q.limit),
        },
    )
    .await?;
    let open = db::open(&st.pool, st.tenant_id, scope.as_deref()).await?;
    Ok(Json(Incidents { items, open }))
}

#[derive(Deserialize)]
pub struct Resolve {
    /// `malicious`, `false_alarm` or `test`.
    resolution: String,
    #[serde(default)]
    note: Option<String>,
}

async fn change(
    st: &AppState,
    device_id: Uuid,
    id: Uuid,
    to: Option<Resolve>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    let row = db::get(&mut tx, st.tenant_id, device_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let target = format!("device:{device_id}");
    let detail = match &to {
        Some(r) => {
            let note = r.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
            db::resolve(
                &mut tx,
                st.tenant_id,
                device_id,
                id,
                &r.resolution,
                note,
                &rbac::actor(),
            )
            .await?;
            json!({"incident_id": id, "resolution": r.resolution, "note": note})
        }
        None if row.status == "open" => return Ok(StatusCode::NO_CONTENT),
        None => {
            db::reopen(&mut tx, st.tenant_id, device_id, id).await?;
            json!({"incident_id": id, "was": row.resolution, "note": row.note})
        }
    };
    let action = match to {
        Some(_) => "ransomware.resolved",
        None => "ransomware.reopened",
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        action,
        &target,
        detail,
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Says what an incident was and closes it.
pub async fn resolve(
    State(st): State<AppState>,
    Path((device_id, id)): Path<(Uuid, Uuid)>,
    Json(r): Json<Resolve>,
) -> ApiResult<StatusCode> {
    if !db::RESOLUTIONS.contains(&r.resolution.as_str()) {
        return Err(ApiError::BadRequest(
            "`resolution` must be malicious, false_alarm or test".into(),
        ));
    }
    check_len("note", r.note.as_deref(), 1000)?;
    change(&st, device_id, id, Some(r)).await
}

/// Opens a resolved incident again.
pub async fn reopen(
    State(st): State<AppState>,
    Path((device_id, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    change(&st, device_id, id, None).await
}

/// Who may send `ransomware_action`, with which parameters, to which device. The general
/// commands endpoint asks this too.
pub(crate) async fn check_command(
    st: &AppState,
    ty: CommandType,
    device: &devices::Device,
    params: &Value,
) -> ApiResult<()> {
    if ty != CommandType::RansomwareAction {
        return Ok(());
    }
    if !rbac::grants("ransomware.manage") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "your role does not allow ransomware actions",
        });
    }
    core::check_command(params).map_err(ApiError::BadRequest)?;
    let mdm = mdm_db::inventory::current(&st.pool, device.id)
        .await?
        .into_iter()
        .find(|r| r.section == "mdm")
        .map(|r| r.data)
        .unwrap_or(Value::Null);
    if !mdm_core::api::has_capability(&mdm, core::CAPABILITY) {
        return Err(ApiError::Conflict(
            "this device's agent has no ransomware protection; update the agent first".into(),
        ));
    }
    Ok(())
}

/// Releases a program on a device, cuts the device off the network, or reconnects it.
pub async fn act(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
    Json(params): Json<CommandParams>,
) -> ApiResult<(StatusCode, Json<DeviceCommand>)> {
    let device = devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if device.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    let ty = CommandType::RansomwareAction;
    let params = json!(params);
    check_command(&st, ty, &device, &params).await?;
    let mut tx = st.pool.begin().await?;
    // Audited as `device.command.ransomware_action` with its parameters.
    let cmd = issue_command(&st, &mut tx, device_id, ty, &params, TTL_SECS).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(cmd)))
}
