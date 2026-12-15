// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Approving automatic setup on a device (docs/contracts/v1.md §48,
//! docs/design/dependency-checks-and-automatic-setup.md "Build spec, step 2"; security path):
//! `POST /api/v1/devices/{id}/setup` (`device.setup`, device-group scope) sends the signed command
//! `device_setup` for recipes the device's own policy allows. The agent checks the same again, so
//! neither this endpoint nor the command can widen the policy or name a package.

use crate::policy::issue_command;
use crate::{effective, rbac, readiness, AppState};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use mdm_core::device_setup::{recipe, SetupReport, State as Rs, SECTION};
use mdm_core::platform::Platform;
use mdm_core::policy::CommandType;
use mdm_db::{audit, devices};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// How long a device has to pick the approval up.
const TTL_SECS: i64 = 7 * 24 * 3600;

#[derive(Deserialize, Default)]
pub struct SetupRequest {
    /// Recipe IDs; empty = everything the device says waits for an approval.
    #[serde(default)]
    recipes: Vec<String>,
}

#[derive(Serialize)]
pub struct SetupSent {
    pub command_id: Uuid,
    pub recipes: Vec<String>,
}

/// `POST /api/v1/devices/{id}/setup`: approve setting up missing dependencies once.
pub async fn approve(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<SetupRequest>,
) -> ApiResult<(StatusCode, Json<SetupSent>)> {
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
    let data: Option<Value> = sqlx::query_scalar(
        "SELECT i.data FROM device_inventory i JOIN devices d ON d.id = i.device_id
          WHERE d.tenant_id = $1 AND i.device_id = $2 AND i.section = $3",
    )
    .bind(st.tenant_id)
    .bind(id)
    .bind(SECTION)
    .fetch_optional(&st.pool)
    .await?;
    let report = data
        .map(|v| SetupReport::from_value(&v))
        .ok_or_else(|| ApiError::Conflict("this device's agent can't set up packages".into()))?;
    let platform: Platform = d.platform.parse().unwrap_or(Platform::Unknown);
    let settings = effective::group_settings(&st, d.device_group_id, platform).await?;
    let setup = readiness::setup_of(&settings);

    let mut ids = req.recipes;
    if ids.is_empty() {
        ids = report
            .recipes
            .iter()
            .filter(|r| r.state == Rs::WaitingApproval)
            .filter(|r| recipe(&r.id).is_some_and(|x| setup.allows(x)))
            .map(|r| r.id.clone())
            .collect();
        if ids.is_empty() {
            return Err(ApiError::Conflict(
                "nothing on this device waits for an approval".into(),
            ));
        }
    }
    ids.sort();
    ids.dedup();
    for i in &ids {
        let known = recipe(i).ok_or_else(|| {
            ApiError::BadRequest("`recipes` names something MyDM can't set up".into())
        })?;
        if !setup.allows(known) {
            return Err(ApiError::Conflict(format!(
                "the device's policy doesn't allow setting up {i}: change {}",
                if known
                    .serves
                    .contains(&mdm_core::virtualization::TOOLS_SETTING)
                {
                    "Virtual machine guest tools"
                } else {
                    "Automatic setup of what settings need"
                }
            )));
        }
    }

    let params = json!({ "recipes": ids });
    let mut tx = st.pool.begin().await?;
    let cmd = issue_command(
        &st,
        &mut tx,
        id,
        CommandType::DeviceSetup,
        &params,
        TTL_SECS,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "device.setup_approved",
        &format!("device:{id}"),
        json!({"command_id": cmd.id, "recipes": ids}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(SetupSent {
            command_id: cmd.id,
            recipes: ids,
        }),
    ))
}
