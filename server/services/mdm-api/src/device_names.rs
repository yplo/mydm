// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Renaming a device (docs/design/device-names.md, docs/contracts/v1.md §65):
//! `POST /api/v1/devices/{id}/rename` (`device.command`, device-group scope) sets the name shown in
//! MyDM and, when asked, sends the signed command `set_hostname` that changes the computer's own
//! host name. Both happen in one transaction, or neither.

use crate::policy::issue_command;
use crate::{rbac, AppState};
use axum::extract::{Path, State};
use axum::Json;
use mdm_core::device_name::{self, SetHostname};
use mdm_core::platform::Platform;
use mdm_core::policy::CommandType;
use mdm_db::{audit, devices};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct RenameRequest {
    /// The name to show; `null` or empty shows the host name the device reports again.
    #[serde(default)]
    name: Option<String>,
    /// Windows, Linux and FreeBSD: make the name the computer's own host name too.
    #[serde(default)]
    change_hostname: bool,
    /// Windows, with `change_hostname`: restart when the device's update schedule allows it.
    #[serde(default)]
    restart: bool,
}

#[derive(Serialize)]
pub struct Renamed {
    pub device: devices::Device,
    /// The command that changes the host name, when that was asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_id: Option<Uuid>,
}

/// `POST /api/v1/devices/{id}/rename`: rename a device in MyDM and, if asked, on the device.
pub async fn rename(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<RenameRequest>,
) -> ApiResult<Json<Renamed>> {
    let before = devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = rbac::scope() {
        if !before.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    check_len("name", b.name.as_deref(), 1024)?;
    let name = device_name::clean(b.name.as_deref().unwrap_or(""))
        .map_err(|e| ApiError::BadRequest(e.into()))?;
    let host = match (&name, b.change_hostname) {
        (Some(n), true) => {
            check_host_change(&st, &before, n).await?;
            Some(n.clone())
        }
        (None, true) => {
            return Err(ApiError::BadRequest(
                "`change_hostname` needs a `name`".into(),
            ))
        }
        (_, false) => None,
    };

    let mut tx = st.pool.begin().await?;
    let mut command_id = None;
    if let Some(hostname) = &host {
        if devices::host_name_taken(&mut tx, st.tenant_id, id, hostname).await? {
            return Err(ApiError::Conflict(
                "another device already uses this host name".into(),
            ));
        }
        let ttl = crate::settings::values(&st)
            .await?
            .int("commands.expiry_days")
            * 86400;
        let params = json!(SetHostname {
            hostname: hostname.clone(),
            restart: b.restart,
        });
        let cmd = issue_command(&st, &mut tx, id, CommandType::SetHostname, &params, ttl).await?;
        command_id = Some(cmd.id);
    }
    let device = devices::set_name(&mut tx, st.tenant_id, id, name.as_deref())
        .await?
        .ok_or(ApiError::NotFound)?;
    mdm_db::naming::admin_named(&mut tx, st.tenant_id, id, name.is_some()).await?;
    if before.custom_name != name || command_id.is_some() {
        audit::append(
            &mut tx,
            st.tenant_id,
            &rbac::actor(),
            "device.rename",
            &format!("device:{id}"),
            json!({
                "name": name,
                "previous": before.hostname,
                "reported": before.reported_hostname,
                "change_hostname": host.is_some(),
                "command_id": command_id,
            }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(Renamed { device, command_id }))
}

/// Whether this device can take `name` as its own host name now. What only the computer knows
/// (domain membership, Kubernetes) its agent checks.
async fn check_host_change(st: &AppState, d: &devices::Device, name: &str) -> ApiResult<()> {
    if d.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    let platform: Platform = d.platform.parse().unwrap_or(Platform::Unknown);
    device_name::check_host(platform, name).map_err(|e| ApiError::BadRequest(e.into()))?;
    let mdm = mdm_db::inventory::current(&st.pool, d.id)
        .await?
        .into_iter()
        .find(|r| r.section == "mdm")
        .map(|r| r.data)
        .unwrap_or_default();
    if !mdm_core::api::has_capability(&mdm, device_name::CAPABILITY) {
        return Err(ApiError::Conflict(
            "this device's agent can't change the host name; update the agent first, or rename the device in MyDM only".into(),
        ));
    }
    Ok(())
}
