// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Replace device (docs/contracts/v1.md §43): start a replacement (a one-use token or QR, or a
//! serial to wait for), preview what carries over, list and cancel them, and the background step
//! that wipes the old hardware when its time comes and closes replacements. Enrollment links the
//! new record (mdm-device `link_replacement`). Security path: enrollment and the retirement of
//! the old hardware.

use crate::apps::{self as apps_api, AndroidQr, Wifi};
use crate::handlers::{issue_token, CreateToken};
use crate::policy::{issue_command, signer};
use crate::rbac;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::policy::CommandType;
use mdm_core::Platform;
use mdm_db::{audit, devices, replacements, tokens};
use mdm_http::{check_len, page_limit, ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

/// How often the background step runs.
const ROUND: std::time::Duration = std::time::Duration::from_secs(300);
/// Wipes and unenrolls live 90 days, like the console's.
const WIPE_TTL_SECS: i64 = 90 * 86400;

#[derive(Deserialize)]
pub struct ReplaceRequest {
    /// `token` (default): a one-use token or QR for the new hardware; `serial`: link the next
    /// enrollment of that platform and serial.
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    serial: Option<String>,
    /// The new hardware's platform when it differs from the old one's (needs
    /// `confirm_platform_change`).
    #[serde(default)]
    platform: Option<Platform>,
    #[serde(default)]
    confirm_platform_change: bool,
    /// `wipe_now`, `wipe_on_contact` (default), `retire` or `overlap`.
    #[serde(default)]
    retire_old: Option<String>,
    /// `overlap`: days the old device stays active after the new one enrolled (default 7, 1-90).
    #[serde(default)]
    overlap_days: Option<i32>,
    /// Not available yet (contract §43.3 step 1); `true` is refused.
    #[serde(default)]
    carry_available_apps: bool,
    /// How long the token or the serial waits (default 72 hours, at most 30 days).
    #[serde(default)]
    expires_in_hours: Option<i64>,
    /// Android QR only: Wi-Fi for provisioning, as for `/enrollment/android-qr`.
    #[serde(default)]
    wifi: Option<Wifi>,
}

/// The old device, if the caller's device-group scope covers it.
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

fn in_scope(group: Option<Uuid>) -> bool {
    match rbac::scope() {
        None => true,
        Some(gs) => group.is_some_and(|g| gs.contains(&g)),
    }
}

fn is_personal(d: &devices::Device) -> bool {
    mdm_core::android_privacy::is_personal(d.management_mode.as_deref())
}

/// `GET /api/v1/devices/{id}/replace/preview`: what a replacement would carry over, and warnings.
pub async fn preview(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let d = device_in_scope(&st, id).await?;
    let mut conn = st.pool.acquire().await?;
    let open = replacements::open_for(&mut conn, st.tenant_id, id).await?;
    let mut warnings = vec![];
    if d.status == "retired" {
        warnings.push(
            json!({"code": "retired", "message": "this device is retired and can't be replaced"}),
        );
    }
    if open.is_some() {
        warnings.push(json!({"code": "open_replacement", "message": "a replacement for this device is already waiting"}));
    }
    if is_personal(&d) {
        warnings.push(json!({"code": "personal", "message": "a personal phone is never wiped: only `retire_old: retire` is offered, and the new phone enrolls from the company portal"}));
    }
    if st.signer.is_none() {
        warnings.push(json!({"code": "no_signing", "message": "signing is not configured: only `retire_old: retire` is offered"}));
    }
    let stale = d
        .last_seen
        .is_none_or(|t| Utc::now() - t > Duration::days(14));
    if stale {
        warnings.push(json!({"code": "not_seen", "message": "the old device hasn't been seen for 14 days: a wipe waits until it connects"}));
    }
    Ok(Json(json!({
        "device_id": d.id,
        "platform": d.platform,
        "hostname": d.hostname,
        "serial": d.serial,
        "carries": {
            "device_group_id": d.device_group_id,
            "primary_user_id": d.primary_user_id,
            "primary_user_name": d.primary_user_name,
            "management_mode": d.management_mode,
        },
        "never_carried": ["certificates", "offline_secret", "vault_entries", "push_credentials"],
        "retire_old": if is_personal(&d) || st.signer.is_none() { json!(["retire"]) } else { json!(replacements::RETIRE_OLD) },
        "open_replacement": open,
        "warnings": warnings,
    })))
}

/// `POST /api/v1/devices/{id}/replace`: start a replacement (contract §43.2).
pub async fn create(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<ReplaceRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let old = device_in_scope(&st, id).await?;
    if old.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    let method = body.method.as_deref().unwrap_or("token");
    if !matches!(method, "token" | "serial") {
        return Err(ApiError::BadRequest(
            "`method` must be token or serial".into(),
        ));
    }
    let retire_old = body.retire_old.as_deref().unwrap_or("wipe_on_contact");
    if !replacements::RETIRE_OLD.contains(&retire_old) {
        return Err(ApiError::BadRequest(
            "`retire_old` must be wipe_now, wipe_on_contact, retire or overlap".into(),
        ));
    }
    if body.carry_available_apps {
        return Err(ApiError::BadRequest(
            "`carry_available_apps` is not available yet".into(),
        ));
    }
    let overlap_days = body.overlap_days.unwrap_or(7);
    if !(1..=90).contains(&overlap_days) {
        return Err(ApiError::BadRequest(
            "`overlap_days` must be between 1 and 90".into(),
        ));
    }
    let hours = body.expires_in_hours.unwrap_or(72);
    if !(1..=24 * 30).contains(&hours) {
        return Err(ApiError::BadRequest(
            "`expires_in_hours` must be between 1 and 720".into(),
        ));
    }
    let wipes = retire_old != "retire";
    if wipes {
        if is_personal(&old) {
            return Err(ApiError::Conflict(
                "a personal phone is never wiped: use `retire_old: retire`".into(),
            ));
        }
        if !rbac::grants("device.wipe") {
            return Err(ApiError::Forbidden {
                code: "forbidden",
                message: "your role does not allow wiping devices; use `retire_old: retire`",
            });
        }
        signer(&st)?;
    }
    let platform = match body.platform {
        None => old.platform.clone(),
        Some(Platform::Unknown) => {
            return Err(ApiError::BadRequest(
                "`platform` must be windows, linux, android or freebsd".into(),
            ))
        }
        Some(p) => p.as_str().to_string(),
    };
    if platform != old.platform && !body.confirm_platform_change {
        return Err(ApiError::Conflict(format!(
            "the new hardware is {platform} and the old device {}: set `confirm_platform_change`",
            old.platform
        )));
    }
    check_len("serial", body.serial.as_deref(), 255)?;
    let serial = body
        .serial
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if method == "serial" {
        match serial {
            Some(s) if devices::meaningful_serial(s) => {}
            _ => {
                return Err(ApiError::BadRequest(
                    "`serial` must be the new hardware's serial number".into(),
                ))
            }
        }
        if platform == "android" && is_personal(&old) {
            return Err(ApiError::Conflict(
                "personal phones report no serial: use `method: token`".into(),
            ));
        }
    }
    {
        let mut conn = st.pool.acquire().await?;
        if replacements::open_for(&mut conn, st.tenant_id, id)
            .await?
            .is_some()
        {
            return Err(ApiError::Conflict(
                "a replacement for this device is already waiting; cancel it first".into(),
            ));
        }
    }

    // The token or QR (method `token`), made the usual way and audited as such.
    let name = old
        .hostname
        .clone()
        .or(old.serial.clone())
        .unwrap_or_else(|| old.id.to_string());
    let description = format!("Replacement for {name}");
    let mut answer = json!({});
    let mut token_id = None;
    if method == "token" {
        let mode = if platform == "android" {
            old.management_mode.clone()
        } else {
            None
        };
        if platform == "android" && st.install.is_some() && !is_personal(&old) {
            let qr = AndroidQr::for_replacement(
                old.device_group_id,
                description,
                hours,
                mode.or(Some("fully_managed".into())),
                body.wifi,
            );
            let (_, Json(out)) = apps_api::android_qr(State(st.clone()), Json(qr)).await?;
            // The QR answer is typed now; this answer passes its JSON on unchanged.
            let v = serde_json::to_value(&out).map_err(|e| ApiError::Internal(e.into()))?;
            token_id = v["enrollment_token"]["id"]
                .as_str()
                .and_then(|s| s.parse().ok());
            answer = v;
        } else {
            let req = CreateToken {
                description: Some(description),
                platform: platform.parse::<Platform>().ok(),
                device_group_id: old.device_group_id,
                max_uses: Some(1),
                ttl_hours: Some(hours),
                management_mode: mode,
                require_signin: false,
            };
            let short = platform == "android";
            let (token, row) = issue_token(
                &st,
                &req,
                None,
                24 * 30,
                json!({"via": "replace", "replaces": old.id}),
                short,
            )
            .await?;
            token_id = Some(row.id);
            answer = json!({"token": token, "enrollment_token": row, "secret": true});
            if platform != "android" {
                if let Some(cfg) = &st.install {
                    let packages =
                        mdm_db::apps::current_desktop_packages(&st.pool, st.tenant_id).await?;
                    if let Ok(c) = mdm_core::install::install_commands(
                        &cfg.bootstrap_url,
                        &cfg.server_url,
                        &token,
                        st.ca_pin().await?.as_deref(),
                        &mdm_core::install::render(&packages),
                    ) {
                        answer["commands"] = json!(c);
                    }
                }
            }
        }
        if token_id.is_none() {
            return Err(ApiError::Internal(anyhow::anyhow!(
                "the replacement token has no id"
            )));
        }
    }

    let made = async {
        let mut tx = st.pool.begin().await?;
        let rid = replacements::create(
            &mut tx,
            st.tenant_id,
            &replacements::NewReplacement {
                old_device_id: id,
                method,
                serial: if method == "serial" { serial } else { None },
                platform: &platform,
                retire_old,
                overlap_days,
                token_id,
                requested_by: &rbac::actor(),
                expires_at: Utc::now() + Duration::hours(hours),
            },
        )
        .await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &rbac::actor(),
            "device.replace",
            &format!("device:{id}"),
            json!({"replacement_id": rid, "method": method, "serial": serial, "platform": platform,
                   "retire_old": retire_old, "overlap_days": overlap_days, "enrollment_token_id": token_id}),
        )
        .await?;
        if retire_old == "wipe_now" {
            let cmd = issue_command(
                &st,
                &mut tx,
                id,
                CommandType::Wipe,
                &json!({}),
                WIPE_TTL_SECS,
            )
            .await?;
            replacements::set_wipe_command(&mut tx, st.tenant_id, rid, cmd.id).await?;
        }
        tx.commit().await?;
        ApiResult::Ok(rid)
    }
    .await;
    let rid = match made {
        Ok(rid) => rid,
        Err(e) => {
            // Nothing waits for the token now: revoke it.
            if let Some(t) = token_id {
                let mut conn = st.pool.acquire().await?;
                tokens::revoke(&mut conn, st.tenant_id, t).await?;
            }
            return Err(match e {
                ApiError::Db(sqlx::Error::Database(d)) if d.is_unique_violation() => {
                    ApiError::Conflict(
                        "a replacement for this device is already waiting; cancel it first".into(),
                    )
                }
                e => e,
            });
        }
    };
    let mut conn = st.pool.acquire().await?;
    let row = replacements::get(&mut conn, st.tenant_id, rid).await?;
    answer["replacement"] = json!(row);
    answer["replacement_id"] = json!(rid);
    Ok((StatusCode::CREATED, Json(answer)))
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

/// `GET /api/v1/replacements?status=`: replacements, newest first.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    if let Some(s) = q.status.as_deref() {
        if !matches!(s, "pending" | "enrolled" | "done" | "cancelled" | "expired") {
            return Err(ApiError::BadRequest(
                "`status` must be pending, enrolled, done, cancelled or expired".into(),
            ));
        }
    }
    let items: Vec<_> = replacements::list(
        &st.pool,
        st.tenant_id,
        q.status.as_deref(),
        page_limit(q.limit),
    )
    .await?
    .into_iter()
    .filter(|r| in_scope(r.old_group_id))
    .collect();
    Ok(Json(json!({"items": items})))
}

/// `DELETE /api/v1/replacements/{id}`: cancel a replacement still waiting for its hardware; its
/// token is revoked. A wipe already sent (`wipe_now`) is not taken back.
pub async fn cancel(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let mut tx = st.pool.begin().await?;
    let r = replacements::get(&mut tx, st.tenant_id, id)
        .await?
        .filter(|r| in_scope(r.old_group_id))
        .ok_or(ApiError::NotFound)?;
    if r.status != "pending" {
        return Err(ApiError::Conflict(format!(
            "the replacement is {}; only a waiting one can be cancelled",
            r.status
        )));
    }
    replacements::finish(&mut tx, st.tenant_id, id, "cancelled").await?;
    if let Some(t) = r.token_id {
        tokens::revoke(&mut tx, st.tenant_id, t).await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "device.replace_cancel",
        &format!("device:{}", r.old_device_id),
        json!({"replacement_id": id, "enrollment_token_id": r.token_id, "wipe_command_id": r.wipe_command_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"cancelled": true, "wipe_command_id": r.wipe_command_id}),
    ))
}

/// What one round of the background step did.
#[derive(Default, Debug, serde::Serialize)]
pub struct Round {
    pub expired: usize,
    pub wipes_sent: usize,
    pub done: usize,
}

/// One round (contract §43.3 step 3): expire waiting replacements, send the wipe for
/// `wipe_on_contact` at once and for `overlap` once its days are over, and close replacements
/// whose old record is retired (the wipe was carried out, or it was retired by hand).
pub async fn run_once(st: &AppState) -> ApiResult<Round> {
    let now = Utc::now();
    let mut round = Round::default();
    for r in replacements::open(&st.pool, st.tenant_id).await? {
        let mut tx = st.pool.begin().await?;
        if r.status == "pending" {
            if r.expires_at <= now
                && replacements::finish(&mut tx, st.tenant_id, r.id, "expired").await?
            {
                if let Some(t) = r.token_id {
                    tokens::revoke(&mut tx, st.tenant_id, t).await?;
                }
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    &rbac::actor(),
                    "device.replace_expired",
                    &format!("device:{}", r.old_device_id),
                    json!({"replacement_id": r.id}),
                )
                .await?;
                round.expired += 1;
            }
        } else if r.old_status.as_deref() == Some("retired") {
            if replacements::finish(&mut tx, st.tenant_id, r.id, "done").await? {
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    &rbac::actor(),
                    "device.replace_done",
                    &format!("device:{}", r.old_device_id),
                    json!({"replacement_id": r.id, "new_device_id": r.new_device_id}),
                )
                .await?;
                round.done += 1;
            }
        } else if r.wipe_command_id.is_none() {
            let due = match r.retire_old.as_str() {
                "wipe_on_contact" => true,
                "overlap" => r
                    .enrolled_at
                    .is_some_and(|t| t + Duration::days(r.overlap_days.into()) <= now),
                _ => false,
            };
            if due {
                if st.signer.is_none() {
                    tracing::warn!(replacement = %r.id, "replacement wipe waits: signing is not configured");
                    continue;
                }
                let cmd = issue_command(
                    st,
                    &mut tx,
                    r.old_device_id,
                    CommandType::Wipe,
                    &json!({}),
                    WIPE_TTL_SECS,
                )
                .await?;
                replacements::set_wipe_command(&mut tx, st.tenant_id, r.id, cmd.id).await?;
                round.wipes_sent += 1;
            }
        }
        tx.commit().await?;
    }
    Ok(round)
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(ROUND);
        loop {
            every.tick().await;
            if let Err(e) = run_once(&st).await {
                tracing::warn!(error = ?e, "replacement round failed");
            }
        }
    });
}
