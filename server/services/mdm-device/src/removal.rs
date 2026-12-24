// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal requests from devices (docs/design/removal-requests.md; `mdm_core::removal`):
//!
//! - `GET /device/v1/removal-request`: whether people may ask, and the newest request.
//! - `POST /device/v1/removal-request` `{reason, user?}`: asks, or answers the open request.
//! - `DELETE /device/v1/removal-request`: takes a pending request back.
//!
//! Only where the device's merged policy has `mdm.removal_request@1` with `allow`. An admin
//! decides in the console; personal phones whose policy says so are approved by mdm-api.

use crate::{AppState, AuthedDevice};
use axum::extract::State;
use axum::Json;
use chrono::{Duration, Utc};
use mdm_core::removal::{
    clean, NewRemovalRequest, RemovalAnswer, RemovalRequest, RemovalSetting, RequestState,
    ASK_AGAIN_HOURS, MAX_REASON,
};
use mdm_core::Platform;
use mdm_db::devices::{self, Device, DeviceIdentity};
use mdm_db::{audit, removal_requests as db};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;

/// The device, and its merged policy's setting when that lets people ask.
async fn setting(
    st: &AppState,
    dev: &DeviceIdentity,
) -> ApiResult<(Device, Option<RemovalSetting>)> {
    let device = devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let platform: Platform = device.platform.parse().unwrap_or(Platform::Unknown);
    let merged =
        crate::install_plans::merged_for(st, dev.tenant_id, device.device_group_id, platform)
            .await?;
    let s = RemovalSetting::allowed(&merged.settings);
    Ok((device, s))
}

fn answer(allowed: bool, r: Option<db::Request>) -> RemovalAnswer {
    let ask_again_at = r
        .as_ref()
        .filter(|r| r.state == "declined")
        .and_then(|r| r.decided_at)
        .map(|at| at + Duration::hours(ASK_AGAIN_HOURS))
        .filter(|at| *at > Utc::now());
    RemovalAnswer {
        allowed,
        request: r.map(|r| RemovalRequest {
            id: r.id,
            state: RequestState::parse(&r.state),
            requested_at: r.requested_at,
            decided_at: r.decided_at,
            note: r.note,
        }),
        ask_again_at,
    }
}

/// Whether people on this device may ask for its removal, and the newest request.
pub async fn get(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
) -> ApiResult<Json<RemovalAnswer>> {
    let (_, s) = setting(&st, &dev).await?;
    let mut conn = st.pool.acquire().await?;
    let r = db::latest(&mut conn, dev.tenant_id, dev.id).await?;
    Ok(Json(answer(s.is_some(), r)))
}

/// Ask for the device's removal from management.
pub async fn request(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(b): Json<NewRemovalRequest>,
) -> ApiResult<Json<RemovalAnswer>> {
    let (device, s) = setting(&st, &dev).await?;
    let Some(s) = s else {
        return Err(ApiError::Forbidden {
            code: "not_allowed",
            message: "removal requests aren't allowed for this device",
        });
    };
    let reason = clean(&b.reason, MAX_REASON)
        .ok_or_else(|| ApiError::BadRequest("a reason is needed".into()))?;
    let user = b.user.as_deref().and_then(|u| clean(u, 100));
    let mut tx = st.pool.begin().await?;
    let last = db::latest(&mut tx, dev.tenant_id, dev.id).await?;
    if let Some(at) = answer(true, last).ask_again_at {
        return Err(ApiError::Conflict(format!(
            "the last request was declined; ask again after {}",
            at.format("%Y-%m-%d %H:%M UTC")
        )));
    }
    let automatic = s.automatic(device.management_mode.as_deref());
    let id = db::insert(
        &mut tx,
        dev.tenant_id,
        &db::New {
            device_id: dev.id,
            user_name: user.as_deref(),
            reason: &reason,
            automatic,
            notice_secs: s.notice_secs() as i32,
        },
    )
    .await?;
    if let Some(id) = id {
        audit::append(
            &mut tx,
            dev.tenant_id,
            &format!("device:{}", dev.id),
            "device.removal_requested",
            &format!("device:{}", dev.id),
            json!({"request_id": id, "user": user, "reason": reason, "automatic": automatic}),
        )
        .await?;
    }
    let r = db::latest(&mut tx, dev.tenant_id, dev.id).await?;
    tx.commit().await?;
    Ok(Json(answer(true, r)))
}

/// Take back the device's pending request.
pub async fn withdraw(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
) -> ApiResult<Json<RemovalAnswer>> {
    let (_, s) = setting(&st, &dev).await?;
    let mut tx = st.pool.begin().await?;
    let Some(id) = db::withdraw(&mut tx, dev.tenant_id, dev.id).await? else {
        return Err(ApiError::Conflict("no request is waiting".into()));
    };
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "device.removal_withdrawn",
        &format!("device:{}", dev.id),
        json!({"request_id": id}),
    )
    .await?;
    let r = db::latest(&mut tx, dev.tenant_id, dev.id).await?;
    tx.commit().await?;
    Ok(Json(answer(s.is_some(), r)))
}
