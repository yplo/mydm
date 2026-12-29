// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Replace device (docs/contracts/v1.md §43): start a replacement (a one-use token or QR, or a
//! serial to wait for), preview what carries over, list and cancel them, and the background step
//! that wipes the old hardware when its time comes and closes replacements. Enrollment links the
//! new record (mdm-device `link_replacement`). Security path: enrollment and the retirement of
//! the old hardware.
//!
//! With the setting `devices.replace_approval` = `required`, starting one only asks: a different
//! admin approves it ([`approve`]), and [`start`] then makes the token or sends the wipe.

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
    /// `wipe_now`, `wipe_on_contact` (default for phones), `retire` (default for computers) or
    /// `overlap`.
    #[serde(default)]
    retire_old: Option<String>,
    /// `overlap`: days the old device stays active after the new one enrolled (default 7, 1-90).
    #[serde(default)]
    overlap_days: Option<i32>,
    /// A Linux computer that is wiped: the boot profile it is reinstalled with (§53).
    #[serde(default)]
    boot_profile_id: Option<Uuid>,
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

/// Whether the caller may replace this device and do `retire_old` to it; asked when a replacement
/// is requested, approved and started, since each may be another person at another time.
///
/// A computer that is wiped must be one MyDM can erase, with the boot profile `profile` where it
/// is reinstalled over the network (docs/contracts/v1.md §53).
async fn may_retire(
    st: &AppState,
    old: &devices::Device,
    retire_old: &str,
    profile: Option<Uuid>,
) -> ApiResult<()> {
    if old.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    if retire_old != "retire" {
        if is_personal(old) {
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
        signer(st)?;
        let how = crate::erase::check(st, old).await?;
        crate::erase::check_profile(st, old, how, profile).await?;
    }
    Ok(())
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
    // What erasing the old one takes (§53): computers that can't be erased are only retired.
    let erase = crate::erase::check(&st, &d).await;
    if let Err(ApiError::Conflict(why)) = &erase {
        warnings.push(json!({"code": "no_erase", "message": format!("{why}. Only `retire_old: retire` is offered, which erases nothing")}));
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
        "needs_boot_profile": matches!(erase, Ok(Some(mdm_core::erase::How::LinuxReinstall))),
        "retire_old": if is_personal(&d) || st.signer.is_none() || erase.is_err() { json!(["retire"]) } else { json!(replacements::RETIRE_OLD) },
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
    let method = body.method.as_deref().unwrap_or("token");
    if !matches!(method, "token" | "serial") {
        return Err(ApiError::BadRequest(
            "`method` must be token or serial".into(),
        ));
    }
    // Computers are erased only when the admin says so; phones are wiped unless they say not to.
    let retire_old = body
        .retire_old
        .as_deref()
        .unwrap_or(if old.platform == "android" {
            "wipe_on_contact"
        } else {
            "retire"
        });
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
    may_retire(&st, &old, retire_old, body.boot_profile_id).await?;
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

    let plan = Plan {
        method,
        serial: serial.filter(|_| method == "serial"),
        platform: &platform,
        retire_old,
        overlap_days,
        hours,
        erase_profile_id: body.boot_profile_id.filter(|_| retire_old != "retire"),
    };
    if crate::settings::values(&st)
        .await?
        .str("devices.replace_approval")
        == "required"
    {
        let rid = ask(&st, id, &plan).await?;
        let mut conn = st.pool.acquire().await?;
        let row = replacements::get(&mut conn, st.tenant_id, rid).await?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({"replacement": row, "replacement_id": rid})),
        ));
    }
    let answer = launch(&st, &old, &plan, None, body.wifi).await?;
    Ok((StatusCode::CREATED, Json(answer)))
}

/// What the admin chose, checked.
struct Plan<'a> {
    method: &'a str,
    /// Only with the `serial` method.
    serial: Option<&'a str>,
    platform: &'a str,
    retire_old: &'a str,
    overlap_days: i32,
    hours: i64,
    /// The boot profile a wiped Linux computer is reinstalled with (§53).
    erase_profile_id: Option<Uuid>,
}

impl Plan<'_> {
    fn row<'a>(
        &'a self,
        old: Uuid,
        token_id: Option<Uuid>,
        by: &'a str,
        status: &'a str,
    ) -> replacements::NewReplacement<'a> {
        replacements::NewReplacement {
            old_device_id: old,
            method: self.method,
            serial: self.serial,
            platform: self.platform,
            retire_old: self.retire_old,
            overlap_days: self.overlap_days,
            token_id,
            requested_by: by,
            expires_at: Utc::now() + Duration::hours(self.hours),
            wait_hours: self.hours as i32,
            status,
            erase_profile_id: self.erase_profile_id,
        }
    }
}

/// A second replacement of the same device, refused by the database, in words.
fn one_at_a_time(e: ApiError) -> ApiError {
    match e {
        ApiError::Db(sqlx::Error::Database(d)) if d.is_unique_violation() => ApiError::Conflict(
            "a replacement for this device is already waiting; cancel it first".into(),
        ),
        e => e,
    }
}

/// Ask for a second admin's approval: nothing is made or wiped yet.
async fn ask(st: &AppState, old: Uuid, plan: &Plan<'_>) -> ApiResult<Uuid> {
    let me = rbac::actor();
    let mut tx = st.pool.begin().await?;
    let rid = replacements::create(
        &mut tx,
        st.tenant_id,
        &plan.row(old, None, &me, "waiting_approval"),
    )
    .await
    .map_err(|e| one_at_a_time(e.into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "device.replace_request",
        &format!("device:{old}"),
        json!({"replacement_id": rid, "method": plan.method, "serial": plan.serial,
               "platform": plan.platform, "retire_old": plan.retire_old,
               "overlap_days": plan.overlap_days}),
    )
    .await?;
    tx.commit().await?;
    Ok(rid)
}

/// Make the token or QR and set the replacement waiting for its hardware: a new one, or the
/// approved request `asked`.
async fn launch(
    st: &AppState,
    old: &devices::Device,
    plan: &Plan<'_>,
    asked: Option<Uuid>,
    wifi: Option<Wifi>,
) -> ApiResult<Value> {
    let Plan {
        method,
        serial,
        platform,
        retire_old,
        overlap_days,
        hours,
        erase_profile_id,
    } = *plan;
    let id = old.id;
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
        if platform == "android" && st.install.is_some() && !is_personal(old) {
            let qr = AndroidQr::for_replacement(
                old.device_group_id,
                description,
                hours,
                mode.or(Some("fully_managed".into())),
                wifi,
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
                st,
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
                    if let Ok(c) = mdm_core::install::install_commands(
                        &cfg.bootstrap_url,
                        &cfg.server_url,
                        &token,
                        st.ca_pin().await?.as_deref(),
                        &mdm_db::apps::install_scripts(&st.pool, st.tenant_id).await?,
                    ) {
                        answer["commands"] = json!(c);
                        answer["windows_agent"] = json!(crate::windows_agent::check(st).await?);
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
        let rid = match asked {
            Some(rid) => {
                if !replacements::start(&mut tx, st.tenant_id, rid, token_id).await? {
                    return Err(ApiError::Conflict(
                        "the replacement was started or cancelled meanwhile".into(),
                    ));
                }
                rid
            }
            None => {
                let me = rbac::actor();
                replacements::create(
                    &mut tx,
                    st.tenant_id,
                    &plan.row(id, token_id, &me, "pending"),
                )
                .await?
            }
        };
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
            let params = crate::erase::params(st, &mut tx, old, erase_profile_id).await?;
            let cmd = issue_command(
                st,
                &mut tx,
                id,
                CommandType::Wipe,
                &params,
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
            return Err(one_at_a_time(e));
        }
    };
    let mut conn = st.pool.acquire().await?;
    let row = replacements::get(&mut conn, st.tenant_id, rid).await?;
    answer["replacement"] = json!(row);
    answer["replacement_id"] = json!(rid);
    Ok(answer)
}

/// The request `id` and its old device, if the caller's device-group scope covers it.
async fn asked_in_scope(
    st: &AppState,
    id: Uuid,
    status: &str,
) -> ApiResult<(replacements::Replacement, devices::Device)> {
    let r = {
        let mut conn = st.pool.acquire().await?;
        replacements::get(&mut conn, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?
    };
    let old = device_in_scope(st, r.old_device_id).await?;
    if r.status != status {
        return Err(ApiError::Conflict(format!(
            "the replacement is {}, not {status}",
            r.status
        )));
    }
    if r.expires_at <= Utc::now() {
        return Err(ApiError::Conflict("the replacement has expired".into()));
    }
    Ok((r, old))
}

/// Allow a replacement a different admin asked for (setting `devices.replace_approval`). It gets
/// its token or QR when somebody starts it.
pub async fn approve(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    decide(st, id, true).await
}

/// Refuse a replacement that waits for approval.
pub async fn deny(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    decide(st, id, false).await
}

async fn decide(st: AppState, id: Uuid, approve: bool) -> ApiResult<Json<Value>> {
    let me = rbac::actor();
    let (r, old) = asked_in_scope(&st, id, "waiting_approval").await?;
    if approve {
        crate::break_glass::refuse_as_second_admin(&st).await?;
        if r.requested_by == me {
            return Err(ApiError::Conflict(
                "you asked for this replacement: a different admin must approve it".into(),
            ));
        }
        may_retire(&st, &old, &r.retire_old, r.erase_profile_id).await?;
    }
    let mut tx = st.pool.begin().await?;
    if !replacements::decide(&mut tx, st.tenant_id, id, approve, &me).await? {
        return Err(ApiError::Conflict(
            "the replacement no longer waits for approval".into(),
        ));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        if approve {
            "device.replace_approve"
        } else {
            "device.replace_deny"
        },
        &format!("device:{}", old.id),
        json!({"replacement_id": id, "requested_by": r.requested_by, "retire_old": r.retire_old}),
    )
    .await?;
    let row = replacements::get(&mut tx, st.tenant_id, id).await?;
    tx.commit().await?;
    Ok(Json(json!({"replacement": row})))
}

#[derive(Deserialize, Default)]
pub struct StartRequest {
    /// Android QR only: Wi-Fi for provisioning, as when a replacement starts without approval.
    #[serde(default)]
    wifi: Option<Wifi>,
}

/// Start an approved replacement: answers with the token or QR like `POST /devices/{id}/replace`.
pub async fn start(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<StartRequest>>,
) -> ApiResult<Json<Value>> {
    let (r, old) = asked_in_scope(&st, id, "approved").await?;
    may_retire(&st, &old, &r.retire_old, r.erase_profile_id).await?;
    let plan = Plan {
        method: &r.method,
        serial: r.serial.as_deref(),
        platform: &r.platform,
        retire_old: &r.retire_old,
        overlap_days: r.overlap_days,
        hours: r.wait_hours.into(),
        erase_profile_id: r.erase_profile_id,
    };
    let wifi = body.and_then(|b| b.0.wifi);
    Ok(Json(launch(&st, &old, &plan, Some(id), wifi).await?))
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
        if !matches!(
            s,
            "waiting_approval"
                | "approved"
                | "denied"
                | "pending"
                | "enrolled"
                | "done"
                | "cancelled"
                | "expired"
        ) {
            return Err(ApiError::BadRequest(
                "`status` must be waiting_approval, approved, denied, pending, enrolled, done, \
                 cancelled or expired"
                    .into(),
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

/// `DELETE /api/v1/replacements/{id}`: cancel a replacement still waiting for approval or hardware; its
/// token is revoked. A wipe already sent (`wipe_now`) is not taken back.
pub async fn cancel(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let mut tx = st.pool.begin().await?;
    let r = replacements::get(&mut tx, st.tenant_id, id)
        .await?
        .filter(|r| in_scope(r.old_group_id))
        .ok_or(ApiError::NotFound)?;
    if !matches!(
        r.status.as_str(),
        "waiting_approval" | "approved" | "pending"
    ) {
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
        if r.status != "enrolled" {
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
                let Some(old) = devices::get(&st.pool, st.tenant_id, r.old_device_id).await? else {
                    continue;
                };
                // One that can't be erased any more (its profile is gone, say) must not hold up
                // the others; it is tried again every round and stays visible as `enrolled`.
                let params = match crate::erase::params(st, &mut tx, &old, r.erase_profile_id).await
                {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!(replacement = %r.id, error = ?e, "replacement wipe waits");
                        continue;
                    }
                };
                let cmd = issue_command(
                    st,
                    &mut tx,
                    r.old_device_id,
                    CommandType::Wipe,
                    &params,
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
