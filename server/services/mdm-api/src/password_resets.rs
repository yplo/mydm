// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remote password reset (docs/design/remote-unlock-and-password-reset.md; docs/contracts/v1.md §40):
//!
//! - `GET /api/v1/devices/{id}/password-resets` (`device.view`): the device's local accounts, which
//!   of them can be reset and why not, and the latest resets with their state.
//! - `POST /api/v1/devices/{id}/password-resets` (`device.password_reset`, reason and a fresh second
//!   factor): makes a temporary password, sends it to the device sealed to the device's own key
//!   in a signed `reset_password` command, and returns it **once**. An administrator account first
//!   waits for a second admin (setting `password_reset.admin_approval`). On Android the passcode
//!   is removed instead and there is no password. `reset_factors` also resets the account's
//!   sign-in factors (needs `end_user.factors.manage`).
//! - `POST …/password-resets/{rid}/approve|deny` (`device.password_reset`): the second admin.
//!
//! The password exists in the clear only in this request's memory and its answer: never in the
//! database, a log or the audit trail.

use crate::accounts::{check_step_up, SecondFactor};
use crate::rbac::actor;
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::password_reset::{self as pr, LocalAccount, Refusal, Section};
use mdm_core::policy::CommandType;
use mdm_core::vault;
use mdm_db::{audit, devices, password_resets as db, signin_factors};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

async fn device_of(st: &AppState, id: Uuid) -> ApiResult<devices::Device> {
    devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

/// The device's `local_accounts` section, when its agent sends one, and the names of accounts a
/// directory provider makes (contract §39.4).
async fn accounts_of(st: &AppState, id: Uuid) -> ApiResult<(Option<Section>, Vec<String>)> {
    let rows = mdm_db::inventory::current(&st.pool, id).await?;
    let find = |n: &str| rows.iter().find(|r| r.section == n).map(|r| r.data.clone());
    let section = find(pr::SECTION).and_then(|v| serde_json::from_value::<Section>(v).ok());
    let directory = find(mdm_core::directory_signin::SECTION)
        .and_then(|v| serde_json::from_value::<mdm_core::directory_signin::Section>(v).ok())
        .map(|s| {
            s.accounts
                .into_iter()
                .filter(|a| a.source != "local" && a.source != "mydm")
                .map(|a| a.name)
                .collect()
        })
        .unwrap_or_default();
    Ok((section, directory))
}

#[derive(Serialize)]
struct AccountView {
    #[serde(flatten)]
    account: LocalAccount,
    /// A second admin has to approve first.
    needs_approval: bool,
    /// Why it can't be reset here; `None`: it can.
    refusal: Option<Refusal>,
    refusal_text: Option<&'static str>,
}

#[derive(Serialize)]
pub struct ResetOverview {
    /// The device's agent can reset passwords.
    supported: bool,
    accounts: Vec<AccountView>,
    /// Directory accounts, whose passwords are reset in the directory.
    directory_accounts: Vec<String>,
    /// The latest resets.
    resets: Vec<db::Reset>,
}

/// `GET /api/v1/devices/{id}/password-resets`
pub async fn list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ResetOverview>> {
    let d = device_of(&st, id).await?;
    let (section, directory) = accounts_of(&st, id).await?;
    let approval = crate::settings::values(&st)
        .await?
        .bool("password_reset.admin_approval");
    let supported = match d.platform.as_str() {
        "android" => d.management_mode.as_deref() == Some(mdm_core::android_privacy::FULLY_MANAGED),
        _ => section
            .as_ref()
            .and_then(|s| s.seal_key.as_ref())
            .is_some_and(|k| k.bytes().is_some()),
    };
    let accounts = section
        .map(|s| s.accounts)
        .unwrap_or_default()
        .into_iter()
        .map(|a| {
            let refusal = pr::check(&a, true).err();
            AccountView {
                needs_approval: a.admin && approval && refusal.is_none(),
                refusal,
                refusal_text: refusal.map(Refusal::text),
                account: a,
            }
        })
        .collect();
    let resets = db::list(&st.pool, st.tenant_id, id, 20).await?;
    Ok(Json(ResetOverview {
        supported,
        accounts,
        directory_accounts: directory,
        resets,
    }))
}

#[derive(Deserialize)]
pub struct ResetBody {
    /// The local account; left out on Android.
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    reason: String,
    /// Also reset the account's sign-in factors (contract §35.5).
    #[serde(default)]
    reset_factors: bool,
    /// An approved request of yours to carry out now.
    #[serde(default)]
    request_id: Option<Uuid>,
    /// Needed whenever a reset is sent; not to ask for an approval.
    #[serde(default)]
    second_factor: Option<SecondFactor>,
}

fn conflict(account: &str, r: &str) -> ApiError {
    ApiError::Conflict(format!("`{account}` can't be reset: {r}"))
}

/// What the device has to look like for a reset, checked again right before one is sent.
struct Target {
    account: Option<LocalAccount>,
    key: Option<pr::SealKey>,
}

async fn target(st: &AppState, d: &devices::Device, account: Option<&str>) -> ApiResult<Target> {
    if d.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    if d.platform == "android" {
        if d.management_mode.as_deref() != Some(mdm_core::android_privacy::FULLY_MANAGED) {
            return Err(ApiError::Conflict(
                "the passcode can only be reset on fully managed Android devices".into(),
            ));
        }
        if account.is_some() {
            return Err(ApiError::BadRequest(
                "an Android device has one passcode: leave `account` out".into(),
            ));
        }
        return Ok(Target {
            account: None,
            key: None,
        });
    }
    let name = account
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            ApiError::BadRequest("`account` is required: a local account of the device".into())
        })?;
    let (section, directory) = accounts_of(st, d.id).await?;
    let same = |a: &str| {
        if d.platform == "windows" {
            a.to_lowercase() == name.to_lowercase()
        } else {
            a == name
        }
    };
    if name.contains(['\\', '@']) || directory.iter().any(|a| same(a)) {
        return Err(conflict(
            name,
            "it is a directory account: reset its password at the identity provider",
        ));
    }
    let section = section.ok_or_else(|| {
        ApiError::Conflict(
            "this device's agent hasn't reported its local accounts: update the agent first, or use the vault's administrator password".into(),
        )
    })?;
    let a = section
        .accounts
        .iter()
        .find(|a| same(&a.name))
        .ok_or_else(|| conflict(name, "the device reported no such local account"))?;
    if !pr::valid_name(&a.name) {
        return Err(conflict(name, "MyDM can't handle this account name"));
    }
    pr::check(a, true).map_err(|r| conflict(name, r.text()))?;
    let key = section
        .seal_key
        .filter(|k| k.bytes().is_some())
        .ok_or_else(|| ApiError::Conflict("the device reported no key to seal to".into()))?;
    Ok(Target {
        account: Some(a.clone()),
        key: Some(key),
    })
}

/// `POST /api/v1/devices/{id}/password-resets`
pub async fn create(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ResetBody>,
) -> ApiResult<Response> {
    let d = device_of(&st, id).await?;
    let settings = crate::settings::values(&st).await?;
    let by = actor();
    // What to reset: an approved request, or what the body says.
    let held = match b.request_id {
        Some(rid) => {
            let mut c = st.pool.begin().await?;
            let r = db::lock(&mut c, st.tenant_id, id, rid)
                .await?
                .ok_or(ApiError::NotFound)?;
            if r.requested_by != by {
                return Err(ApiError::Forbidden {
                    code: "not_yours",
                    message: "only the admin who asked for this reset can carry it out",
                });
            }
            if r.status != "approved" {
                return Err(ApiError::Conflict(format!(
                    "this reset is not waiting to be carried out (it is `{}`)",
                    r.status
                )));
            }
            Some(r)
        }
        None => {
            let n = b.reason.trim().chars().count();
            if !(3..=500).contains(&n) {
                return Err(ApiError::BadRequest(
                    "`reason` is required (3-500 characters): a ticket number or why".into(),
                ));
            }
            None
        }
    };
    let wanted = match &held {
        Some(r) => r.account.as_deref(),
        None => b.account.as_deref(),
    };
    let t = target(&st, &d, wanted).await?;
    let reset_factors = held.as_ref().map_or(b.reset_factors, |r| r.reset_factors);
    if reset_factors && !crate::rbac::grants("end_user.factors.manage") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "your role does not allow resetting sign-in factors",
        });
    }
    let is_admin = t.account.as_ref().is_some_and(|a| a.admin);
    let needs_approval = is_admin && settings.bool("password_reset.admin_approval");
    let name = t.account.as_ref().map(|a| a.name.clone());
    let new = |approval_until| db::New {
        id: Uuid::now_v7(),
        tenant_id: st.tenant_id,
        device_id: id,
        account: name.as_deref(),
        is_admin,
        reason: b.reason.trim(),
        reset_factors,
        requested_by: &by,
        approval_until,
    };
    // The account became an administrator after a request that nobody had to approve can't
    // happen (it is sent at once); one approved stays approved.
    if held.is_none() && needs_approval {
        let mut tx = st.pool.begin().await?;
        let until = Utc::now() + Duration::hours(settings.int("vault.request_hours"));
        let r = db::insert(&mut tx, &new(Some(until))).await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &by,
            "device.password_reset.requested",
            &format!("device:{id}"),
            json!({"reset_id": r.id, "account": r.account, "reason": r.reason,
                   "reset_factors": reset_factors}),
        )
        .await?;
        tx.commit().await?;
        return Ok((StatusCode::ACCEPTED, Json(json!({ "reset": r }))).into_response());
    }

    let f = b.second_factor.as_ref().ok_or(ApiError::Forbidden {
        code: "step_up_required",
        message: "resetting a password needs your own fresh second factor",
    })?;
    let method = check_step_up(&st, f, "device.password_reset").await?;
    let mut tx = st.pool.begin().await?;
    let r = match &held {
        // Locked again: two windows can't both send it.
        Some(h) => db::lock(&mut tx, st.tenant_id, id, h.id)
            .await?
            .filter(|r| r.status == "approved")
            .ok_or_else(|| ApiError::Conflict("this reset was carried out already".into()))?,
        None => db::insert(&mut tx, &new(None)).await?,
    };
    let (params, password) = match (&name, &t.key) {
        (Some(account), Some(key)) => {
            let password = vault::generate_password(pr::LENGTH, false);
            let pk = key
                .bytes()
                .ok_or_else(|| ApiError::Conflict("unusable device key".into()))?;
            let sealed = vault::seal(
                &key.kid,
                &pk,
                &pr::aad(st.tenant_id, id, r.id, account),
                password.as_bytes(),
            );
            let p = pr::Params {
                reset_id: r.id,
                account: account.clone(),
                sealed,
                allow_admin: is_admin,
                valid_hours: settings.int("password_reset.valid_hours") as u32,
            };
            (json!(p), Some(password))
        }
        _ => (json!({"reset_id": r.id}), None),
    };
    let c = crate::policy::issue_command(
        &st,
        &mut tx,
        id,
        CommandType::ResetPassword,
        &params,
        pr::TTL_SECS,
    )
    .await?;
    let factors = match (&name, reset_factors) {
        (Some(account), true) => {
            factors(&st, &mut tx, &d, account, &r.reason, &method, &by).await?
        }
        _ => None,
    };
    let r = db::sent(&mut tx, &r, c.id)
        .await?
        .ok_or_else(|| ApiError::Conflict("this reset was carried out already".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "device.password_reset.sent",
        &format!("device:{id}"),
        json!({"reset_id": r.id, "account": r.account, "admin_account": is_admin,
               "reason": r.reason, "step_up": method, "approved_by": r.decided_by,
               "command_id": c.id, "factors_removed": factors}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"reset": r, "password": password, "factors_removed": factors})),
    )
        .into_response())
}

/// Reset the sign-in factors of whoever holds this account; `None` when nobody registered any.
async fn factors(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    d: &devices::Device,
    account: &str,
    reason: &str,
    method: &str,
    by: &str,
) -> ApiResult<Option<usize>> {
    let Some(b) = signin_factors::bindings_of_device(&st.pool, d.id)
        .await?
        .into_iter()
        .find(|b| {
            if d.platform == "windows" {
                // Bindings may carry the computer's name (`PC\alice`).
                b.account
                    .rsplit('\\')
                    .next()
                    .is_some_and(|n| n.to_lowercase() == account.to_lowercase())
            } else {
                b.account == account
            }
        })
    else {
        return Ok(None);
    };
    let Some(h) = signin_factors::holders(&st.pool, &[b.holder_id])
        .await?
        .into_iter()
        .find(|h| h.tenant_id == st.tenant_id)
    else {
        return Ok(None);
    };
    let (removed, _) = crate::signin_factors::reset_in(
        st,
        tx,
        &h,
        None,
        reason,
        method,
        by,
        &format!("device:{}", d.id),
    )
    .await?;
    Ok(Some(removed))
}

#[derive(Deserialize, Default)]
pub struct Decision {
    /// Approving needs the approver's own fresh second factor; denying doesn't.
    #[serde(default)]
    second_factor: Option<SecondFactor>,
}

async fn decide(
    st: AppState,
    id: Uuid,
    rid: Uuid,
    approve: bool,
    b: Decision,
) -> ApiResult<Json<db::Reset>> {
    device_of(&st, id).await?;
    let me = actor();
    {
        let mut c = st.pool.begin().await?;
        let r = db::lock(&mut c, st.tenant_id, id, rid)
            .await?
            .ok_or(ApiError::NotFound)?;
        if approve && r.requested_by == me {
            return Err(ApiError::Forbidden {
                code: "four_eyes",
                message: "a second admin must approve this reset, not the one who asked",
            });
        }
        if r.status != "awaiting_approval" {
            return Err(ApiError::Conflict(
                "this reset is no longer waiting for approval".into(),
            ));
        }
    }
    let method = if approve {
        let f = b.second_factor.as_ref().ok_or(ApiError::Forbidden {
            code: "step_up_required",
            message: "approving needs your own fresh second factor",
        })?;
        Some(check_step_up(&st, f, "device.password_reset.approve").await?)
    } else {
        None
    };
    let valid = Duration::minutes(
        crate::settings::values(&st)
            .await?
            .int("vault.approval_minutes"),
    );
    let mut tx = st.pool.begin().await?;
    let r = db::decide(&mut tx, rid, approve, &me, valid)
        .await?
        .ok_or_else(|| ApiError::Conflict("this reset is no longer waiting for approval".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        if approve {
            "device.password_reset.approved"
        } else {
            "device.password_reset.denied"
        },
        &format!("device:{id}"),
        json!({"reset_id": r.id, "account": r.account, "requested_by": r.requested_by,
               "step_up": method}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(r))
}

/// `POST /api/v1/devices/{id}/password-resets/{rid}/approve`
pub async fn approve(
    State(st): State<AppState>,
    Path((id, rid)): Path<(Uuid, Uuid)>,
    Json(b): Json<Decision>,
) -> ApiResult<Json<db::Reset>> {
    decide(st, id, rid, true, b).await
}

/// `POST /api/v1/devices/{id}/password-resets/{rid}/deny`: also how the admin who asked takes the
/// request back.
pub async fn deny(
    State(st): State<AppState>,
    Path((id, rid)): Path<(Uuid, Uuid)>,
    Json(b): Json<Decision>,
) -> ApiResult<Json<db::Reset>> {
    decide(st, id, rid, false, b).await
}
