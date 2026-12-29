// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removing driver packages a Windows device no longer needs (docs/contracts/v1.md §76,
//! docs/design/driver-cleanup.md; security path: devices delete drivers):
//! `POST /api/v1/devices/{id}/driver-cleanup` (`app.update.approve`, device-group scope) sends the
//! signed command `driver_cleanup` for packages the device itself reported as removable. The agent
//! decides again right before each one, so neither this endpoint nor the command can make it
//! remove a package that is needed.

use crate::policy::issue_command;
use crate::{rbac, AppState};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use mdm_core::driver_store::{self, CommandParams, PackageRef, Verdict, MAX_PER_RUN, SECTION};
use mdm_core::policy::CommandType;
use mdm_db::{audit, devices};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// How long a device has to pick the command up: what it reported gets old.
const TTL_SECS: i64 = 24 * 3600;

#[derive(Deserialize)]
pub struct CleanupRequest {
    /// Packages of the device's `driver_store` section with the verdict `removable`.
    packages: Vec<PackageRef>,
}

#[derive(Serialize)]
pub struct CleanupSent {
    pub command_id: Uuid,
    pub packages: Vec<PackageRef>,
}

/// `POST /api/v1/devices/{id}/driver-cleanup`: remove driver packages the device doesn't need.
pub async fn remove(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<CleanupRequest>,
) -> ApiResult<(StatusCode, Json<CleanupSent>)> {
    let d = devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = rbac::scope() {
        if !d.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    if d.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    let mut packages = req.packages;
    packages.sort();
    packages.dedup();
    if packages.is_empty() || packages.len() > MAX_PER_RUN {
        return Err(ApiError::BadRequest(format!(
            "`packages` needs 1 to {MAX_PER_RUN} driver packages"
        )));
    }
    let data: Option<Value> = sqlx::query_scalar(
        "SELECT i.data FROM device_inventory i JOIN devices d ON d.id = i.device_id
          WHERE d.tenant_id = $1 AND i.device_id = $2 AND i.section = $3",
    )
    .bind(st.tenant_id)
    .bind(id)
    .bind(SECTION)
    .fetch_optional(&st.pool)
    .await?;
    let store = data
        .and_then(|v| driver_store::parse(&v).ok())
        .ok_or_else(|| {
            ApiError::Conflict("this device doesn't report its driver packages".into())
        })?;
    for p in &packages {
        let known = store.packages.iter().find(|x| p.names(x));
        if !known.is_some_and(|x| x.verdict == Verdict::Removable) {
            // Only what the device reported goes into the answer.
            return Err(ApiError::Conflict(match known {
                Some(x) => format!(
                    "{} {} stays: {}",
                    x.original_name,
                    x.version.as_deref().unwrap_or_default(),
                    x.why.text()
                ),
                None => "`packages` names one the device didn't report: load the list again".into(),
            }));
        }
    }

    let params = serde_json::to_value(CommandParams {
        packages: packages.clone(),
    })
    .map_err(|e| ApiError::Internal(e.into()))?;
    let mut tx = st.pool.begin().await?;
    let cmd = issue_command(
        &st,
        &mut tx,
        id,
        CommandType::DriverCleanup,
        &params,
        TTL_SECS,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "device.driver_cleanup",
        &format!("device:{id}"),
        json!({"command_id": cmd.id, "packages": packages}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(CleanupSent {
            command_id: cmd.id,
            packages,
        }),
    ))
}
