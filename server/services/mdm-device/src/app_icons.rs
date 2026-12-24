// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons of installed apps (docs/contracts/v1.md, "Icons of installed apps"): which ones the server
//! wants from a device, and the route that takes them. A picture is only looked at from outside
//! here; `mdm-api` reads it in a process of its own.

use crate::{AppState, AuthedDevice};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use mdm_core::{api::IconsWanted, app_icon};
use mdm_db::reported_icons;
use mdm_http::{ApiError, ApiResult};
use sqlx::PgConnection;
use uuid::Uuid;

/// What to ask the device for now; nothing while `inventory.app_icons` is off.
pub(crate) async fn wanted(
    st: &AppState,
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> ApiResult<Vec<String>> {
    let on = st
        .settings
        .get(&st.pool, tenant_id)
        .await?
        .bool("inventory.app_icons");
    if !on {
        return Ok(vec![]);
    }
    Ok(reported_icons::wanted(conn, tenant_id, device_id).await?)
}

/// `GET /device/v1/app-icons`: what the server still wants from this device.
pub(crate) async fn list(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
) -> ApiResult<Json<IconsWanted>> {
    let mut tx = st.pool.begin().await?;
    let icons_wanted = wanted(&st, &mut tx, dev.tenant_id, dev.id).await?;
    tx.commit().await?;
    Ok(Json(IconsWanted { icons_wanted }))
}

/// `PUT /device/v1/app-icons/{sha256}`: the picture itself, a PNG. Taken only from the device that
/// was asked for it.
pub(crate) async fn put(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Path(sha256): Path<String>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    if !app_icon::is_hash(&sha256) {
        return Err(ApiError::NotFound);
    }
    let mut conn = st.pool.acquire().await?;
    if !reported_icons::is_asked(&mut conn, dev.tenant_id, dev.id, &sha256).await? {
        return Err(ApiError::NotFound);
    }
    if mdm_core::secrets::sha256_hex(&body) != sha256 {
        return Err(ApiError::BadRequest(
            "the picture doesn't match its hash".into(),
        ));
    }
    // This is the picture the hash names, so one that can't be used never will be.
    let usable = app_icon::looks_right(&body);
    let picture = usable.then_some(&body[..]);
    reported_icons::receive(&mut conn, dev.tenant_id, dev.id, &sha256, picture).await?;
    if usable {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::BadRequest("not a PNG of 16 to 128 pixels".into()))
    }
}
