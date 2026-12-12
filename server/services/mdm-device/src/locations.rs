// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `POST /device/v1/locations` (docs/contracts/v1.md §42.3): a device's location reports,
//! idempotent per (device, at, trigger). A company-owned work profile may report only in lost
//! mode and a personal phone never (`403 not_allowed`). Security path: personal data.

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use mdm_core::location::{check_request, reporting_allowed, LocationsRequest, LocationsResponse};
use mdm_db::{devices, locations};
use mdm_http::{ApiError, ApiResult};

pub async fn report(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(req): Json<LocationsRequest>,
) -> ApiResult<Json<LocationsResponse>> {
    check_request(&req, chrono::Utc::now()).map_err(ApiError::BadRequest)?;
    let mut tx = st.pool.begin().await?;
    let mode = devices::management_mode(&mut tx, dev.id).await?;
    let lost = locations::in_lost_mode(&mut tx, dev.id).await?;
    if !reporting_allowed(mode.as_deref(), lost) {
        return Err(ApiError::Forbidden {
            code: "not_allowed",
            message: "this device's management mode doesn't allow location reports now",
        });
    }
    let accepted = locations::insert(&mut tx, dev.tenant_id, dev.id, &req.locations).await?;
    tx.commit().await?;
    Ok(Json(LocationsResponse { accepted }))
}
