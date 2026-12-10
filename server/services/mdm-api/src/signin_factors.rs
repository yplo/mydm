// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A device user's sign-in factors in the console (contract §35; docs/design/
//! identity-sso-and-sign-in-security.md, "Registering and removing factors", "Admin reset"):
//!
//! - `GET /api/v1/end-users/{id}/signin-factors` (`user.view`): factors (type, label, status, last
//!   use), recovery codes left, and the devices whose local accounts they cover.
//! - `POST /api/v1/end-users/{id}/signin-factors/reset` (`end_user.factors.manage`, with a fresh
//!   second factor of the admin and a reason): removes one factor or all of them with the
//!   recovery codes, starts the person's time to add a new one, and sends a signed
//!   `reset_signin_factors` command to every device that holds them, so each drops them at once
//!   (an offline device at its next sync). Secrets are never shown here.
//! - `GET /api/v1/devices/{id}/signin-factors` (`device.view`): every holder bound to the device's
//!   local accounts, the device user's and those of local accounts no device user is known for.
//! - `POST /api/v1/devices/{id}/signin-factors/reset` (`end_user.factors.manage`, step-up and a
//!   reason, `holder_id` of a holder bound to that device): the same reset for any of them.

use crate::accounts::{check_step_up, SecondFactor};
use crate::rbac::actor;
use crate::AppState;
use axum::{
    extract::{Path, State},
    Json,
};
use mdm_core::policy::CommandType;
use mdm_db::{audit, end_users, signin_factors as db};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// How long a reset command waits for an offline device (it also drops the factors at its next
/// list, so this only bounds the outbox).
const RESET_TTL_SECS: i64 = 30 * 86400;

#[derive(Serialize)]
pub struct FactorsView {
    pub holder_id: Option<Uuid>,
    pub grace_from: Option<chrono::DateTime<chrono::Utc>>,
    pub factors: Vec<db::Factor>,
    pub recovery_codes_left: usize,
    pub devices: Vec<DeviceBinding>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct DeviceBinding {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub account: String,
}

/// `GET /api/v1/end-users/{id}/signin-factors`
pub async fn list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<FactorsView>> {
    end_users::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let Some(h) = db::holder_of_user(&st.pool, st.tenant_id, id).await? else {
        return Ok(Json(FactorsView {
            holder_id: None,
            grace_from: None,
            factors: vec![],
            recovery_codes_left: 0,
            devices: vec![],
        }));
    };
    let mut factors = db::factors_of(&st.pool, &[h.id], true).await?;
    // Pending registrations nobody confirmed say nothing to an admin.
    factors.retain(|f| f.status != "pending");
    let left = db::recovery_of(&st.pool, &[h.id]).await?.len();
    let devices = sqlx::query_as(
        "SELECT b.device_id, d.hostname, d.platform, b.account
         FROM signin_factor_bindings b JOIN devices d ON d.id = b.device_id
         WHERE b.holder_id = $1 ORDER BY b.created_at",
    )
    .bind(h.id)
    .fetch_all(&st.pool)
    .await?;
    Ok(Json(FactorsView {
        holder_id: Some(h.id),
        grace_from: h.grace_from,
        factors,
        recovery_codes_left: left,
        devices,
    }))
}

#[derive(Deserialize)]
pub struct ResetBody {
    /// One factor; absent = every factor and the recovery codes.
    #[serde(default)]
    pub factor_id: Option<Uuid>,
    pub reason: String,
    pub second_factor: SecondFactor,
}

/// The command that takes the factors off one device.
#[derive(Serialize)]
pub struct ResetCommand {
    device_id: Uuid,
    command_id: Uuid,
}

#[derive(Serialize)]
pub struct FactorsReset {
    /// Factors removed.
    removed: usize,
    commands: Vec<ResetCommand>,
}

/// `POST /api/v1/end-users/{id}/signin-factors/reset`
pub async fn reset(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ResetBody>,
) -> ApiResult<Json<FactorsReset>> {
    check_reason(&b.reason)?;
    end_users::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let h = db::holder_of_user(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    reset_holder(&st, &h, &b, &format!("end_user:{id}")).await
}

fn check_reason(reason: &str) -> ApiResult<()> {
    if !(3..=500).contains(&reason.trim().chars().count()) {
        return Err(ApiError::BadRequest(
            "`reason` is required (3-500 characters): a ticket number or why".into(),
        ));
    }
    Ok(())
}

/// One holder on a device page.
#[derive(Serialize)]
pub struct DeviceHolder {
    pub holder_id: Uuid,
    /// The device user, when the holder is a person's (their factors work on every device).
    pub end_user_id: Option<Uuid>,
    /// The local accounts on this device the holder covers.
    pub accounts: Vec<String>,
    pub grace_from: Option<chrono::DateTime<chrono::Utc>>,
    pub factors: Vec<db::Factor>,
    pub recovery_codes_left: usize,
}

#[derive(Serialize)]
pub struct DeviceHolders {
    holders: Vec<DeviceHolder>,
}

/// `GET /api/v1/devices/{id}/signin-factors`
pub async fn device_list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<DeviceHolders>> {
    device_of_tenant(&st, id).await?;
    let bindings = db::bindings_of_device(&st.pool, id).await?;
    let mut ids: Vec<Uuid> = bindings.iter().map(|b| b.holder_id).collect();
    ids.sort();
    ids.dedup();
    let holders = db::holders(&st.pool, &ids).await?;
    let factors = db::factors_of(&st.pool, &ids, true).await?;
    let recovery = db::recovery_of(&st.pool, &ids).await?;
    let holders = holders
        .into_iter()
        .filter(|h| h.tenant_id == st.tenant_id)
        .map(|h| DeviceHolder {
            holder_id: h.id,
            end_user_id: h.end_user_id,
            accounts: bindings
                .iter()
                .filter(|b| b.holder_id == h.id)
                .map(|b| b.account.clone())
                .collect(),
            grace_from: h.grace_from,
            factors: factors
                .iter()
                .filter(|f| f.holder_id == h.id && f.status != "pending")
                .cloned()
                .collect(),
            recovery_codes_left: recovery.iter().filter(|r| r.holder_id == h.id).count(),
        })
        .collect();
    Ok(Json(DeviceHolders { holders }))
}

#[derive(Deserialize)]
pub struct DeviceResetBody {
    pub holder_id: Uuid,
    #[serde(flatten)]
    pub reset: ResetBody,
}

/// `POST /api/v1/devices/{id}/signin-factors/reset`
pub async fn device_reset(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<DeviceResetBody>,
) -> ApiResult<Json<FactorsReset>> {
    check_reason(&b.reset.reason)?;
    device_of_tenant(&st, id).await?;
    let bound = db::bindings_of_device(&st.pool, id)
        .await?
        .iter()
        .any(|x| x.holder_id == b.holder_id);
    let h = db::holders(&st.pool, &[b.holder_id])
        .await?
        .into_iter()
        .find(|h| bound && h.tenant_id == st.tenant_id)
        .ok_or(ApiError::NotFound)?;
    reset_holder(&st, &h, &b.reset, &format!("device:{id}")).await
}

async fn device_of_tenant(st: &AppState, id: Uuid) -> ApiResult<()> {
    let found: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM devices WHERE id = $1 AND tenant_id = $2")
            .bind(id)
            .bind(st.tenant_id)
            .fetch_optional(&st.pool)
            .await?;
    found.map(|_| ()).ok_or(ApiError::NotFound)
}

/// Remove one factor or all of a holder's, and tell every device bound to it.
async fn reset_holder(
    st: &AppState,
    h: &db::Holder,
    b: &ResetBody,
    target: &str,
) -> ApiResult<Json<FactorsReset>> {
    let method = check_step_up(st, &b.second_factor, "end_user.factors.reset").await?;
    let mut tx = st.pool.begin().await?;
    let (removed, commands) = reset_in(
        st,
        &mut tx,
        h,
        b.factor_id,
        b.reason.trim(),
        &method,
        &actor(),
        target,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(FactorsReset { removed, commands }))
}

/// The reset itself, in the caller's transaction after its step-up (`method`); also used by the
/// password reset that covers both (crate::password_resets).
#[allow(clippy::too_many_arguments)]
pub async fn reset_in(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    h: &db::Holder,
    factor_id: Option<Uuid>,
    reason: &str,
    method: &str,
    by: &str,
    target: &str,
) -> ApiResult<(usize, Vec<ResetCommand>)> {
    if let Some(f) = factor_id {
        let mine = db::get(&mut *tx, f)
            .await?
            .is_some_and(|f| f.holder_id == h.id);
        if !mine {
            return Err(ApiError::NotFound);
        }
    }
    let removed = db::reset(&mut *tx, h.id, factor_id, by, reason).await?;
    let factor_ids: Vec<Uuid> = removed.iter().map(|f| f.id).collect();
    let mut devices: Vec<Uuid> = db::bindings_of_holder(&mut *tx, h.id)
        .await?
        .into_iter()
        .map(|b| b.device_id)
        .collect();
    devices.sort();
    devices.dedup();
    let params = json!({"holder_id": h.id, "factor_ids": factor_ids,
                        "all": factor_id.is_none()});
    let mut commands = vec![];
    for d in &devices {
        let c = crate::policy::issue_command(
            st,
            &mut *tx,
            *d,
            CommandType::ResetSigninFactors,
            &params,
            RESET_TTL_SECS,
        )
        .await?;
        commands.push(ResetCommand {
            device_id: *d,
            command_id: c.id,
        });
    }
    audit::append(
        &mut *tx,
        st.tenant_id,
        by,
        "end_user.factors.reset",
        target,
        json!({"holder_id": h.id, "factor_ids": factor_ids, "all": factor_id.is_none(),
               "reason": reason, "step_up": method, "devices": devices}),
    )
    .await?;
    Ok((factor_ids.len(), commands))
}
