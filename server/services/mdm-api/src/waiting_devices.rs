// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Waiting devices and their pairing codes (docs/design/waiting-devices-and-pairing-codes.md):
//! list, add, new code, delete. A code is a one-use enrollment token in a short form, shown once.
//! Enrollment hands the name and user over (mdm-device `take_waiting`). Security path: enrollment.

use crate::answers::Items;
use crate::apps::{self as apps_api, AndroidQr};
use crate::handlers::{issue_token_as, CreateToken, TokenForm};
use crate::rbac;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use mdm_core::Platform;
use mdm_db::waiting_devices::{self, NewWaitingDevice, WaitingDevice};
use mdm_db::{audit, end_users, groups, tokens};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// Longest lifetime of a code (the setting's upper limit).
const MAX_HOURS: i64 = 24 * 30;

#[derive(Deserialize)]
pub struct ListQuery {
    /// Also those that a device has taken over (default false).
    #[serde(default)]
    paired: bool,
}

#[derive(Deserialize)]
pub struct NewWaiting {
    /// Becomes the device's asset tag.
    name: String,
    platform: Platform,
    #[serde(default)]
    device_group_id: Option<Uuid>,
    /// Device user the device will belong to (needs `user.manage`).
    #[serde(default)]
    primary_user_id: Option<Uuid>,
    /// Android: `fully_managed` (default) or `cope_work_profile`.
    #[serde(default)]
    management_mode: Option<String>,
}

/// A waiting device with its new code. The code is in this answer only.
#[derive(Serialize)]
pub struct WithCode {
    waiting_device: WaitingDevice,
    /// As shown to people: `ABCD-EFGH-JKMN`.
    code: String,
    /// Android: the provisioning QR code with the code in it, once an agent release is there.
    #[serde(skip_serializing_if = "Option::is_none")]
    qr_svg: Option<String>,
    /// The other platforms: the one-line commands with the code in them.
    #[serde(skip_serializing_if = "Option::is_none")]
    commands: Option<mdm_core::install::InstallCommands>,
    #[serde(skip_serializing_if = "Option::is_none")]
    windows_agent: Option<crate::windows_agent::WindowsAgent>,
}

/// Whether the caller's device-group scope covers this group.
fn in_scope(group: Option<Uuid>) -> bool {
    rbac::scope().is_none_or(|gs| group.is_some_and(|g| gs.contains(&g)))
}

async fn load(st: &AppState, id: Uuid) -> ApiResult<WaitingDevice> {
    let mut conn = st.pool.acquire().await?;
    waiting_devices::get(&mut conn, st.tenant_id, id)
        .await?
        .filter(|w| in_scope(w.device_group_id))
        .ok_or(ApiError::NotFound)
}

/// `GET /api/v1/waiting-devices`: devices prepared in advance that nobody has paired yet.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Items<WaitingDevice>>> {
    let scope = rbac::scope();
    Ok(Json(Items {
        items: waiting_devices::list(&st.pool, st.tenant_id, scope.as_deref(), q.paired).await?,
    }))
}

/// `POST /api/v1/waiting-devices`: prepare a device and make its first pairing code.
pub async fn create(
    State(st): State<AppState>,
    Json(b): Json<NewWaiting>,
) -> ApiResult<(StatusCode, Json<WithCode>)> {
    let name = b.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    // An asset tag's length.
    check_len("name", Some(name), 64)?;
    if b.platform == Platform::Unknown {
        return Err(ApiError::BadRequest(
            "`platform` must be windows, linux, android or freebsd".into(),
        ));
    }
    let mode = match (b.platform, b.management_mode.as_deref()) {
        (Platform::Android, None) => Some("fully_managed"),
        (Platform::Android, Some(m @ ("fully_managed" | "cope_work_profile"))) => Some(m),
        (Platform::Android, Some(_)) => {
            return Err(ApiError::BadRequest(
                "`management_mode` must be fully_managed or cope_work_profile (personal phones enroll from a link)".into(),
            ))
        }
        (_, None) => None,
        (_, Some(_)) => {
            return Err(ApiError::BadRequest(
                "`management_mode` needs `platform: android`".into(),
            ))
        }
    };
    if !in_scope(b.device_group_id) {
        return Err(ApiError::Forbidden {
            code: "scope",
            message: "choose one of the device groups your account is limited to",
        });
    }
    if b.primary_user_id.is_some() && !rbac::grants("user.manage") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "your role does not allow assigning devices to users",
        });
    }
    let mut tx = st.pool.begin().await?;
    if let Some(g) = b.device_group_id {
        if !groups::exists(&mut tx, st.tenant_id, g).await? {
            return Err(ApiError::BadRequest(
                "`device_group_id` does not exist".into(),
            ));
        }
    }
    if let Some(u) = b.primary_user_id {
        if !end_users::exists(&mut tx, st.tenant_id, u).await? {
            return Err(ApiError::BadRequest("no such device user".into()));
        }
        crate::user_groups::check_new_owner(&st, u).await?;
    }
    let id = waiting_devices::create(
        &mut tx,
        st.tenant_id,
        &NewWaitingDevice {
            name,
            platform: b.platform.as_str(),
            management_mode: mode,
            device_group_id: b.device_group_id,
            primary_user_id: b.primary_user_id,
            created_by: &rbac::actor(),
        },
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "waiting_device.create",
        &format!("waiting_device:{id}"),
        json!({"name": name, "platform": b.platform.as_str(), "management_mode": mode,
               "device_group_id": b.device_group_id, "primary_user_id": b.primary_user_id}),
    )
    .await?;
    tx.commit().await?;
    // If no code can be made now, it stays in the list, where a new code tries again.
    let w = load(&st, id).await?;
    Ok((StatusCode::CREATED, Json(give_code(&st, w).await?)))
}

/// `POST /api/v1/waiting-devices/{id}/code`: a new pairing code; the one before stops working.
pub async fn new_code(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<WithCode>)> {
    let w = load(&st, id).await?;
    Ok((StatusCode::CREATED, Json(give_code(&st, w).await?)))
}

/// `DELETE /api/v1/waiting-devices/{id}`: remove it and revoke its code.
pub async fn remove(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let w = load(&st, id).await?;
    let mut tx = st.pool.begin().await?;
    if let Some(t) = w.token_id {
        tokens::revoke(&mut tx, st.tenant_id, t).await?;
    }
    if !waiting_devices::delete(&mut tx, st.tenant_id, id, w.token_id).await? {
        return Err(changed());
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "waiting_device.delete",
        &format!("waiting_device:{id}"),
        json!({"name": w.name}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

fn changed() -> ApiError {
    ApiError::Conflict(
        "this waiting device was paired or changed meanwhile: reload the list".into(),
    )
}

/// Makes a code for `w` and revokes the one it had.
async fn give_code(st: &AppState, w: WaitingDevice) -> ApiResult<WithCode> {
    if w.status == "paired" {
        return Err(changed());
    }
    if w.group_deleted {
        return Err(ApiError::Conflict(
            "its device group was deleted: delete this waiting device and add it again".into(),
        ));
    }
    let hours = crate::settings::values(st)
        .await?
        .int("enrollment.pairing_code_hours");
    let description = format!("Pairing code for {}", w.name);
    let android = w.platform == "android";
    let qr = android
        && st.install.is_some()
        && mdm_db::apps::current_release(&st.pool, st.tenant_id, "android", "offline")
            .await?
            .is_some();
    let (code, qr_svg, token_id) = if qr {
        let body = AndroidQr::for_pairing(
            w.device_group_id,
            description,
            hours,
            w.management_mode.clone(),
        );
        let (_, Json(a)) = apps_api::android_qr(State(st.clone()), Json(body)).await?;
        (a.token, Some(a.qr_svg), a.enrollment_token.id)
    } else {
        let req = CreateToken {
            description: Some(description),
            platform: w.platform.parse::<Platform>().ok(),
            device_group_id: w.device_group_id,
            max_uses: Some(1),
            ttl_hours: Some(hours),
            management_mode: w.management_mode.clone(),
            require_signin: false,
        };
        let (code, row) = issue_token_as(
            st,
            &req,
            None,
            MAX_HOURS,
            json!({"via": "waiting_device", "waiting_device_id": w.id}),
            TokenForm::PairingCode,
        )
        .await?;
        (code, None, row.id)
    };
    // The old code's token first, then the waiting device (see mdm_db::waiting_devices).
    let mut tx = st.pool.begin().await?;
    if let Some(old) = w.token_id {
        tokens::revoke(&mut tx, st.tenant_id, old).await?;
    }
    if !waiting_devices::set_token(&mut tx, st.tenant_id, w.id, w.token_id, token_id).await? {
        // Nobody has seen the new code: take it back and leave the rest as it is.
        tx.rollback().await?;
        let mut tx = st.pool.begin().await?;
        tokens::revoke(&mut tx, st.tenant_id, token_id).await?;
        tx.commit().await?;
        return Err(changed());
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "waiting_device.code",
        &format!("waiting_device:{}", w.id),
        json!({"name": w.name, "enrollment_token_id": token_id, "replaced": w.token_id}),
    )
    .await?;
    tx.commit().await?;
    let mut commands = None;
    let mut windows_agent = None;
    if let (false, Some(cfg)) = (android, &st.install) {
        commands = Some(
            mdm_core::install::install_commands(
                &cfg.bootstrap_url,
                &cfg.server_url,
                &code,
                st.ca_pin().await?.as_deref(),
                &mdm_db::apps::install_scripts(&st.pool, st.tenant_id).await?,
            )
            .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?,
        );
        if w.platform == "windows" {
            windows_agent = Some(crate::windows_agent::check(st).await?);
        }
    }
    Ok(WithCode {
        waiting_device: load(st, w.id).await?,
        code,
        qr_svg,
        commands,
        windows_agent,
    })
}
