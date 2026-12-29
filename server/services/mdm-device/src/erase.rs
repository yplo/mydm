// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A computer about to erase itself (docs/contracts/v1.md §53.3): it says it starts, gets the
//! installer's files, and is noticed when it calls in again afterwards.

use crate::{recover::RecoveringDevice, AppState, AuthedDevice};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::erase::{Reinstall, StartRequest};
use mdm_db::{audit, boot, devices::DeviceIdentity, erases};
use mdm_http::{ApiError, ApiResult};
use mdm_netboot::render::{self, ProfileSettings};
use serde_json::json;
use uuid::Uuid;

/// The installer asks for its answers within a day, as after any start from the boot menu.
const SESSION_HOURS: i64 = 24;

fn reinstall(params: &serde_json::Value) -> ApiResult<Option<Reinstall>> {
    match params.get("reinstall") {
        None => Ok(None),
        Some(v) => serde_json::from_value(v.clone())
            .map(Some)
            .map_err(|e| ApiError::Internal(e.into())),
    }
}

/// `POST /device/v1/erase/start`: every check on the device passed and the erase is next. For
/// Linux this makes the install session of the command's boot profile, with the key only the
/// device knows.
pub async fn start(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(req): Json<StartRequest>,
) -> ApiResult<StatusCode> {
    start_for(&st, &dev, &req).await
}

/// `POST /device/v1/recover/erase/start`: the same for a device whose certificate expired, since
/// computers that were away for long are the ones people erase.
pub async fn recover_start(
    State(st): State<AppState>,
    r: RecoveringDevice,
    Json(req): Json<StartRequest>,
) -> ApiResult<StatusCode> {
    start_for(&st, &r.device, &req).await
}

async fn start_for(
    st: &AppState,
    dev: &DeviceIdentity,
    req: &StartRequest,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    let params = erases::open_wipe(&mut tx, dev.id, req.command_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let how = match reinstall(&params)? {
        None => "windows_reset",
        Some(r) => {
            session(st, &mut tx, dev, &r, req.key_hash.as_deref()).await?;
            "linux_reinstall"
        }
    };
    erases::started(&mut tx, dev.tenant_id, dev.id, req.command_id, how).await?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "device.erase.started",
        &format!("device:{}", dev.id),
        json!({"command_id": req.command_id, "how": how}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn session(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    dev: &DeviceIdentity,
    r: &Reinstall,
    key_hash: Option<&str>,
) -> ApiResult<()> {
    // The stored form of a key made by `secrets::hash_secret`, never the key.
    let key_hash = key_hash
        .filter(|h| h.starts_with("s1$") && h.len() <= 128)
        .ok_or_else(|| ApiError::BadRequest("`key_hash` is missing or not a key's hash".into()))?;
    let gone = || ApiError::Conflict("the boot profile of this erase no longer exists".into());
    let profile = boot::profile(&st.pool, dev.tenant_id, r.profile_id)
        .await?
        .filter(|p| p.retired_at.is_none())
        .ok_or_else(gone)?;
    let image = boot::image(&st.pool, dev.tenant_id, profile.image_id)
        .await?
        .filter(|i| i.retired_at.is_none())
        .ok_or_else(gone)?;
    let host = boot::host_for_device(tx, dev.tenant_id, dev.id)
        .await?
        .ok_or_else(|| ApiError::Conflict("this machine isn't known to network boot".into()))?;
    let settings: ProfileSettings = serde_json::from_value(profile.settings).unwrap_or_default();
    // A spare: the profile's own name rule and group, not the erased device's.
    let hostname = (!settings.hostname.is_empty())
        .then(|| render::expand_hostname(&settings.hostname, host.serial.as_deref().unwrap_or("")))
        .filter(|h| render::valid_hostname(h));
    let s = boot::insert_session(
        tx,
        dev.tenant_id,
        &boot::NewSession {
            host_id: host.id,
            profile_id: profile.id,
            image_id: image.id,
            image_sha256: &image.sha256,
            kind: "install",
            started_via: "erase",
            approved_by: None,
            key_hash,
            client_ip: "",
            hostname: hostname.as_deref(),
            device_group_id: profile.device_group_id,
            replaces_device_id: None,
            expires_at: Utc::now() + Duration::hours(SESSION_HOURS),
        },
    )
    .await?;
    boot::add_event(
        tx,
        s.id,
        "approved",
        Some("install started by erasing the device"),
        Some(&json!({"profile": profile.name, "image": image.name, "device_id": dev.id})),
    )
    .await?;
    audit::append(
        tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "boot.session.started",
        &format!("boot_session:{}", s.id),
        json!({"host_id": host.id, "profile_id": profile.id, "image_sha256": image.sha256, "via": "erase", "hostname": hostname}),
    )
    .await?;
    Ok(())
}

/// `GET /device/v1/erase/{command_id}/{file}`: `kernel` or `initrd` of the installer, for the
/// device whose open command names it.
pub async fn file(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Path((command_id, file)): Path<(Uuid, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    file_for(&st, &dev, command_id, &file, &headers).await
}

/// `GET /device/v1/recover/erase/{command_id}/{file}`: the same with an expired certificate.
pub async fn recover_file(
    State(st): State<AppState>,
    r: RecoveringDevice,
    Path((command_id, file)): Path<(Uuid, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    file_for(&st, &r.device, command_id, &file, &headers).await
}

async fn file_for(
    st: &AppState,
    dev: &DeviceIdentity,
    command_id: Uuid,
    file: &str,
    headers: &HeaderMap,
) -> ApiResult<Response> {
    let mut conn = st.pool.acquire().await?;
    let params = erases::open_wipe(&mut conn, dev.id, command_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    drop(conn);
    let r = reinstall(&params)?.ok_or(ApiError::NotFound)?;
    let image = match boot::profile(&st.pool, dev.tenant_id, r.profile_id).await? {
        Some(p) => boot::image(&st.pool, dev.tenant_id, p.image_id).await?,
        None => None,
    }
    .ok_or(ApiError::NotFound)?;
    let (dk, di) = render::default_boot_files(&image.os_family, image.arch.as_deref())
        .ok_or(ApiError::NotFound)?;
    let path = match file {
        "kernel" => image.kernel_path.clone().unwrap_or_else(|| dk.into()),
        "initrd" => image.initrd_path.clone().unwrap_or_else(|| di.into()),
        _ => return Err(ApiError::NotFound),
    };
    crate::boot::serve_image_file(st, &image.sha256, &path, headers).await
}

/// A revoked certificate of a device that was being erased called in: audited once. The caller
/// still gets the answer of an unknown certificate.
pub async fn notice(st: &AppState, cert_sha256: &str) -> ApiResult<()> {
    if let Some((tenant, id)) = erases::came_back(&st.pool, cert_sha256).await? {
        let mut tx = st.pool.begin().await?;
        audit::append(
            &mut tx,
            tenant,
            &format!("device:{id}"),
            "device.erase.not_finished",
            &format!("device:{id}"),
            json!({"reason": "the device called in after its erase began"}),
        )
        .await?;
        tx.commit().await?;
    }
    Ok(())
}
