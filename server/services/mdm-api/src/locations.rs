// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Location and lost mode (docs/contracts/v1.md §42.4): a device's locations and the latest of
//! each device (every read audited as `device.location_viewed`), location sites, and the signed
//! `start_lost_mode`, `stop_lost_mode` and `locate` commands. Security path: personal data and a
//! command that locks the device.

use crate::policy::{issue_command, signer};
use crate::rbac;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use mdm_core::policy::CommandType;
use mdm_db::{audit, devices, locations};
use mdm_http::{page_limit, ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

/// `locate` lives an hour: an old position request is no use.
const LOCATE_TTL_SECS: i64 = 3600;
/// Lost-mode commands live 30 days: a lost phone may be off for a while.
const LOST_MODE_TTL_SECS: i64 = 30 * 86400;

async fn device_in_scope(st: &AppState, id: Uuid) -> ApiResult<devices::Device> {
    let d = devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = rbac::scope() {
        if !d.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    Ok(d)
}

async fn audit_view(st: &AppState, target: &str, detail: Value) -> ApiResult<()> {
    let mut conn = st.pool.acquire().await?;
    audit::append(
        &mut conn,
        st.tenant_id,
        &rbac::actor(),
        "device.location_viewed",
        target,
        detail,
    )
    .await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct DeviceQuery {
    #[serde(default)]
    from: Option<DateTime<Utc>>,
    #[serde(default)]
    to: Option<DateTime<Utc>>,
    #[serde(default)]
    limit: Option<i64>,
}

/// `GET /api/v1/devices/{id}/locations?from=&to=&limit=`: newest first. `reported: false` when the
/// device never sent one (never "unknown location").
pub async fn for_device(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<DeviceQuery>,
) -> ApiResult<Json<Value>> {
    let d = device_in_scope(&st, id).await?;
    let rows = locations::for_device(
        &st.pool,
        st.tenant_id,
        id,
        q.from,
        q.to,
        page_limit(q.limit),
    )
    .await?;
    let mut conn = st.pool.acquire().await?;
    let lost = locations::in_lost_mode(&mut conn, id).await?;
    drop(conn);
    audit_view(
        &st,
        &format!("device:{id}"),
        json!({"from": q.from, "to": q.to, "rows": rows.len()}),
    )
    .await?;
    let allowed = mdm_core::location::reporting_allowed(d.management_mode.as_deref(), lost);
    Ok(Json(json!({
        "reported": !rows.is_empty(),
        "lost_mode": lost,
        "reporting_allowed": allowed,
        "items": rows,
    })))
}

#[derive(Deserialize)]
pub struct LatestQuery {
    #[serde(default)]
    group_id: Option<Uuid>,
}

/// `GET /api/v1/locations/latest?group_id=`: the newest report of each device.
pub async fn latest(
    State(st): State<AppState>,
    Query(q): Query<LatestQuery>,
) -> ApiResult<Json<Value>> {
    let scope = rbac::scope();
    let rows = locations::latest(&st.pool, st.tenant_id, q.group_id, scope.as_deref()).await?;
    audit_view(
        &st,
        "locations:latest",
        json!({"group_id": q.group_id, "rows": rows.len()}),
    )
    .await?;
    Ok(Json(json!({"items": rows})))
}

// ---- sites ------------------------------------------------------------------------------

pub async fn list_sites(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    Ok(Json(
        json!({"items": locations::sites(&st.pool, st.tenant_id).await?}),
    ))
}

fn site_conflict(e: ApiError) -> ApiError {
    match e {
        ApiError::Db(sqlx::Error::Database(d)) if d.is_unique_violation() => {
            ApiError::Conflict("a site with this name exists".into())
        }
        e => e,
    }
}

pub async fn create_site(
    State(st): State<AppState>,
    Json(mut body): Json<locations::SiteInput>,
) -> ApiResult<(StatusCode, Json<locations::Site>)> {
    body.check().map_err(ApiError::BadRequest)?;
    let mut tx = st.pool.begin().await?;
    let site = locations::create_site(&mut tx, st.tenant_id, &body)
        .await
        .map_err(|e| site_conflict(e.into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "location_site.create",
        &format!("location_site:{}", site.id),
        json!({"name": site.name, "bssids": site.bssids.len(), "ssids": site.ssids, "subnets": site.subnets}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(site)))
}

pub async fn update_site(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(mut body): Json<locations::SiteInput>,
) -> ApiResult<Json<locations::Site>> {
    body.check().map_err(ApiError::BadRequest)?;
    let mut tx = st.pool.begin().await?;
    let site = locations::update_site(&mut tx, st.tenant_id, id, &body)
        .await
        .map_err(|e| site_conflict(e.into()))?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "location_site.update",
        &format!("location_site:{id}"),
        json!({"name": site.name, "bssids": site.bssids.len(), "ssids": site.ssids, "subnets": site.subnets}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(site))
}

pub async fn delete_site(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    let site = locations::get_site(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    locations::delete_site(&mut tx, st.tenant_id, id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "location_site.delete",
        &format!("location_site:{id}"),
        json!({"name": site.name}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- lost mode and locate ---------------------------------------------------------------

/// Checks shared by the lost-mode and locate endpoints and the generic commands endpoint:
/// parameters, permissions, and the modes that never get them.
pub(crate) fn check_command(
    ty: CommandType,
    device: &devices::Device,
    params: &Value,
) -> ApiResult<()> {
    match ty {
        CommandType::StartLostMode | CommandType::StopLostMode => {
            if !rbac::grants("device.lost_mode") {
                return Err(ApiError::Forbidden {
                    code: "forbidden",
                    message: "your role does not allow lost mode",
                });
            }
            if mdm_core::android_privacy::is_personal(device.management_mode.as_deref()) {
                return Err(ApiError::Conflict(
                    "a personal phone has no lost mode".into(),
                ));
            }
            if ty == CommandType::StartLostMode {
                mdm_core::location::check_lost_mode_params(params).map_err(ApiError::BadRequest)?;
                if params["wipe_after_hours"].as_i64().unwrap_or(0) > 0
                    && !rbac::grants("device.wipe")
                {
                    return Err(ApiError::Forbidden {
                        code: "forbidden",
                        message: "your role does not allow wiping devices",
                    });
                }
            }
        }
        CommandType::Locate => {
            if !rbac::grants("device.locate") {
                return Err(ApiError::Forbidden {
                    code: "forbidden",
                    message: "your role does not allow locating devices",
                });
            }
            if mdm_core::android_privacy::is_personal(device.management_mode.as_deref()) {
                return Err(ApiError::Conflict(
                    "a personal phone never reports its location".into(),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

async fn send(
    st: &AppState,
    device: &devices::Device,
    ty: CommandType,
    params: Value,
    ttl: i64,
    action: &str,
) -> ApiResult<(StatusCode, Json<Value>)> {
    signer(st)?;
    if device.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    check_command(ty, device, &params)?;
    let mut tx = st.pool.begin().await?;
    let cmd = issue_command(st, &mut tx, device.id, ty, &params, ttl).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        action,
        &format!("device:{}", device.id),
        json!({"command_id": cmd.id, "params": params}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!(cmd))))
}

/// `POST /api/v1/devices/{id}/lost-mode` `{message, phone?, footnote?, play_sound?, wipe_after_hours?}`
pub async fn start_lost_mode(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(params): Json<Value>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let d = device_in_scope(&st, id).await?;
    if !params.is_object() {
        return Err(ApiError::BadRequest("the body must be an object".into()));
    }
    send(
        &st,
        &d,
        CommandType::StartLostMode,
        params,
        LOST_MODE_TTL_SECS,
        "device.lost_mode_started",
    )
    .await
}

/// `DELETE /api/v1/devices/{id}/lost-mode`
pub async fn stop_lost_mode(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let d = device_in_scope(&st, id).await?;
    send(
        &st,
        &d,
        CommandType::StopLostMode,
        json!({}),
        LOST_MODE_TTL_SECS,
        "device.lost_mode_stopped",
    )
    .await
}

/// `POST /api/v1/devices/{id}/locate`: one location report now.
pub async fn locate(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let d = device_in_scope(&st, id).await?;
    send(
        &st,
        &d,
        CommandType::Locate,
        json!({}),
        LOCATE_TTL_SECS,
        "device.locate",
    )
    .await
}
