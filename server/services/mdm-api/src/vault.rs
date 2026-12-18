// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Admin side of the credential vault (PLAN.md, "Credential vault: rotating device admin
//! accounts"): list managed accounts and their versions (no secrets), view one version with a
//! fresh second factor and a stated reason, and ask for a rotation.
//!
//! Every view is in the hash-chained audit log with who, which device, account and version, and
//! why; a failed second factor is audited too and counts towards the account lockout. Viewing the
//! current version schedules its rotation once the grace period (default 8 hours) has passed.
//!
//! Four-eyes (`MDM_VAULT_APPROVAL=required`): the viewer first files a request with a reason, a
//! different admin approves it with their own fresh second factor, and the approval opens one view
//! within an hour.
//!
//! BitLocker recovery keys (docs/contracts/v1.md §15) are vault accounts `bitlocker:<volume>`:
//! the same list, view, rotate, checkout and four-eyes rules, plus the `secret.view_recovery_key`
//! permission to view one and [`find_keys`] to find a device by the key ID on the recovery screen.

use crate::accounts::{check_step_up, SecondFactor};
use crate::rbac::actor;
use crate::AppState;
use axum::{
    extract::{Path, State},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use mdm_core::vault;
use mdm_db::{audit, devices, vault as db};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

#[derive(Serialize)]
pub struct DeviceVault {
    accounts: Vec<db::Account>,
    /// Stored versions without their secrets, newest first.
    versions: Vec<db::Version>,
}

/// `GET /api/v1/devices/{id}/credentials`
pub async fn list(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
) -> ApiResult<Json<DeviceVault>> {
    devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let accounts = db::accounts(&st.pool, st.tenant_id, device_id).await?;
    let versions = db::device_versions(&st.pool, st.tenant_id, device_id, 500).await?;
    Ok(Json(DeviceVault { accounts, versions }))
}

#[derive(Debug, Deserialize)]
pub struct ViewRequest {
    /// Version to show; default the current one (or, after a rollback, the one the device holds).
    #[serde(default)]
    counter: Option<i64>,
    /// Why (ticket number or a sentence); required, written to the audit log.
    reason: String,
    second_factor: SecondFactor,
    /// With four-eyes on: the approved request this view uses (once).
    #[serde(default)]
    request_id: Option<Uuid>,
    /// Checkout mode: keep the current password for this many minutes (15-1440); it is rotated
    /// when checked in or when the time is up, not after the usual view grace period.
    #[serde(default)]
    checkout_minutes: Option<i64>,
}

/// A password or recovery key, shown to the person who asked. Never `Debug`: it must not be logged.
#[derive(Serialize)]
pub struct ViewedPassword {
    account: String,
    counter: i64,
    status: String,
    set_at: DateTime<Utc>,
    password: String,
    /// When the device replaces it because it was viewed.
    rotate_after: Option<DateTime<Utc>>,
    checked_out_until: Option<DateTime<Utc>>,
}

/// `POST /api/v1/devices/{id}/credentials/{account}/view`
pub async fn view(
    State(st): State<AppState>,
    Path((device_id, account)): Path<(Uuid, String)>,
    Json(b): Json<ViewRequest>,
) -> ApiResult<Json<ViewedPassword>> {
    let reason = b.reason.trim();
    if !(3..=500).contains(&reason.chars().count()) {
        return Err(ApiError::BadRequest(
            "`reason` is required (3-500 characters): a ticket number or why you need it".into(),
        ));
    }
    if b.checkout_minutes
        .is_some_and(|m| !(15..=1440).contains(&m))
    {
        return Err(ApiError::BadRequest(
            "`checkout_minutes` must be 15-1440".into(),
        ));
    }
    if !vault::valid_account(&account) {
        return Err(ApiError::NotFound);
    }
    check_kind(&account)?;
    let signer = st
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("the vault is not configured (MDM_KEK)".into()))?;
    let acc = db::get_account(&st.pool, st.tenant_id, device_id, &account)
        .await?
        .ok_or(ApiError::NotFound)?;
    let counter = b
        .counter
        .or(if acc.state == "rollback" {
            acc.rollback_counter
        } else {
            None
        })
        .or(acc.current_counter)
        .ok_or_else(|| {
            ApiError::Conflict("no password has been escrowed for this account yet".into())
        })?;
    // Four-eyes: an approved, unused request of this caller for this device, account and version.
    // MDM_VAULT_APPROVAL=required (env) or the `vault.approval_required` setting.
    let approval = if st.vault_approval
        || crate::settings::values(&st)
            .await?
            .bool("vault.approval_required")
    {
        let rid = b.request_id.ok_or(ApiError::Forbidden {
            code: "approval_required",
            message: "a second admin must approve this view: request approval first",
        })?;
        let mut conn = st.pool.acquire().await?;
        let r = db::get_request(&mut conn, st.tenant_id, rid)
            .await?
            .ok_or(ApiError::NotFound)?;
        let ok = r.status == "approved"
            && r.expires_at > Utc::now()
            && r.requested_by == actor()
            && r.device_id == device_id
            && r.account == account
            && r.counter.is_none_or(|c| c == counter);
        if !ok {
            return Err(ApiError::Forbidden {
                code: "approval_required",
                message: "that request is not approved for this view (or it expired or was used)",
            });
        }
        Some(r)
    } else {
        None
    };
    // The second factor is checked before anything is decrypted.
    let method = check_step_up(&st, &b.second_factor, "credential.view").await?;
    let (v, sealed) = db::sealed(&st.pool, st.tenant_id, device_id, &account, counter)
        .await?
        .ok_or(ApiError::NotFound)?;
    let sealed: vault::Sealed =
        serde_json::from_value(sealed).map_err(|e| ApiError::Internal(e.into()))?;
    let secret = mdm_signer::vault_secret(&st.pool, &signer.kek, st.tenant_id, &sealed.kid)
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let plain = vault::open(
        &secret,
        &sealed,
        &vault::aad(st.tenant_id, device_id, &account),
    )
    .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let password = String::from_utf8(plain).map_err(|e| ApiError::Internal(e.into()))?;
    let is_current = acc.current_counter == Some(counter);
    if b.checkout_minutes.is_some() && !is_current {
        return Err(ApiError::Conflict(
            "only the current password can be checked out".into(),
        ));
    }
    if let Some(holder) = acc
        .checked_out_by
        .as_ref()
        .filter(|_| acc.checked_out_until.is_some_and(|t| t > Utc::now()))
        .filter(|h| b.checkout_minutes.is_some() && **h != actor())
    {
        return Err(ApiError::Conflict(format!(
            "checked out by {holder} until {}",
            acc.checked_out_until
                .map(|t| t.to_rfc3339())
                .unwrap_or_default()
        )));
    }
    let checkout_until = b
        .checkout_minutes
        .map(|m| Utc::now() + Duration::minutes(m));
    let mut tx = st.pool.begin().await?;
    if let Some(r) = &approval {
        // Lock and re-check, so one approval opens one view even with parallel requests.
        let still = db::get_request(&mut tx, st.tenant_id, r.id).await?;
        if still.is_none_or(|x| x.status != "approved") {
            return Err(ApiError::Forbidden {
                code: "approval_required",
                message: "that approval was already used",
            });
        }
        db::use_request(&mut tx, r.id).await?;
    }
    db::record_view(
        &mut tx,
        st.tenant_id,
        device_id,
        &account,
        &actor(),
        is_current,
    )
    .await?;
    if let Some(until) = checkout_until {
        db::checkout(&mut tx, st.tenant_id, device_id, &account, &actor(), until).await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        if checkout_until.is_some() {
            "credential.checkout"
        } else {
            "credential.view"
        },
        &format!("device:{device_id}"),
        json!({"account": account, "counter": counter, "status": v.status, "reason": reason,
               "second_factor": method, "account_state": acc.state,
               "request_id": approval.as_ref().map(|r| r.id),
               "approved_by": approval.as_ref().and_then(|r| r.decided_by.clone()),
               "checked_out_until": checkout_until}),
    )
    .await?;
    tx.commit().await?;
    let rotate_after = db::get_account(&st.pool, st.tenant_id, device_id, &account)
        .await?
        .and_then(|a| a.rotate_after);
    Ok(Json(ViewedPassword {
        account,
        counter,
        status: v.status,
        set_at: v.applied_at.unwrap_or(v.created_at),
        password,
        rotate_after,
        checked_out_until: checkout_until,
    }))
}

/// Viewing a BitLocker recovery key needs `secret.view_recovery_key` as well.
fn check_kind(account: &str) -> ApiResult<()> {
    // Break-glass codes need `secret.view_breakglass` (contract §27.3).
    if vault::is_breakglass_account(account) && !crate::rbac::grants("secret.view_breakglass") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "viewing break-glass codes needs the secret.view_breakglass permission",
        });
    }
    if vault::is_recovery_key_account(account) && !crate::rbac::grants("secret.view_recovery_key") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message:
                "viewing BitLocker recovery keys needs the secret.view_recovery_key permission",
        });
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct KeyQuery {
    /// The recovery key ID or its first characters (at least 8, as the recovery screen shows them).
    key_id: String,
}

#[derive(Serialize)]
pub struct KeyMatches {
    keys: Vec<db::KeyMatch>,
}

/// `GET /api/v1/recovery-keys?key_id=1A2B3C4D`: which device and version a BitLocker recovery key
/// ID belongs to (no secret), within the caller's device-group scope.
pub async fn find_keys(
    State(st): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<KeyQuery>,
) -> ApiResult<Json<KeyMatches>> {
    let prefix: String = q
        .key_id
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_ascii_uppercase();
    if !(8..=36).contains(&prefix.len())
        || !prefix.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
    {
        return Err(ApiError::BadRequest(
            "`key_id` must be at least the first 8 characters of a recovery key ID".into(),
        ));
    }
    let scope = crate::rbac::scope();
    let keys: Vec<db::KeyMatch> = db::find_keys(&st.pool, st.tenant_id, &prefix, 50)
        .await?
        .into_iter()
        .filter(|k| {
            scope
                .as_ref()
                .is_none_or(|g| k.device_group_id.is_some_and(|d| g.contains(&d)))
        })
        .collect();
    Ok(Json(KeyMatches { keys }))
}

#[derive(Serialize)]
pub struct CheckedIn {
    account: String,
    checked_in: bool,
    /// The device was told to sync now.
    device_nudged: bool,
}

/// `POST /api/v1/devices/{id}/credentials/{account}/checkin`: hand a checked-out password back;
/// the device gets a new one at its next round (nudged at once with a signed `sync` command).
pub async fn checkin(
    State(st): State<AppState>,
    Path((device_id, account)): Path<(Uuid, String)>,
) -> ApiResult<Json<CheckedIn>> {
    if !vault::valid_account(&account) {
        return Err(ApiError::NotFound);
    }
    let mut tx = st.pool.begin().await?;
    let holder = db::checkin(&mut tx, st.tenant_id, device_id, &account, &actor())
        .await?
        .ok_or_else(|| ApiError::Conflict("this password is not checked out".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "credential.checkin",
        &format!("device:{device_id}"),
        json!({"account": account, "checked_out_by": holder}),
    )
    .await?;
    tx.commit().await?;
    let nudged = crate::policy::send_sync(&st, device_id).await.is_ok();
    Ok(Json(CheckedIn {
        account,
        checked_in: true,
        device_nudged: nudged,
    }))
}

#[derive(Serialize)]
pub struct RotationRequested {
    account: String,
    requested: bool,
    /// The device was told to sync now.
    device_nudged: bool,
}

/// `POST /api/v1/devices/{id}/credentials/{account}/rotate`: rotate at the device's next round,
/// which a signed `sync` command starts at once when the device is online.
pub async fn rotate(
    State(st): State<AppState>,
    Path((device_id, account)): Path<(Uuid, String)>,
) -> ApiResult<Json<RotationRequested>> {
    if !vault::valid_account(&account) {
        return Err(ApiError::NotFound);
    }
    let mut tx = st.pool.begin().await?;
    if !db::request_rotation(&mut tx, st.tenant_id, device_id, &account, &actor()).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "credential.rotate_requested",
        &format!("device:{device_id}"),
        json!({"account": account}),
    )
    .await?;
    tx.commit().await?;
    let nudged = crate::policy::send_sync(&st, device_id).await.is_ok();
    Ok(Json(RotationRequested {
        account,
        requested: true,
        device_nudged: nudged,
    }))
}

// ---- four-eyes approval (MDM_VAULT_APPROVAL=required) ----

#[derive(Debug, Deserialize)]
pub struct NewViewRequest {
    #[serde(default)]
    counter: Option<i64>,
    reason: String,
}

/// `POST /api/v1/devices/{id}/credentials/{account}/requests`: ask a second admin to approve a view.
pub async fn request_view(
    State(st): State<AppState>,
    Path((device_id, account)): Path<(Uuid, String)>,
    Json(b): Json<NewViewRequest>,
) -> ApiResult<(axum::http::StatusCode, Json<db::ViewRequest>)> {
    let reason = b.reason.trim();
    if !(3..=500).contains(&reason.chars().count()) {
        return Err(ApiError::BadRequest(
            "`reason` is required (3-500 characters)".into(),
        ));
    }
    if !vault::valid_account(&account) {
        return Err(ApiError::NotFound);
    }
    check_kind(&account)?;
    db::get_account(&st.pool, st.tenant_id, device_id, &account)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut tx = st.pool.begin().await?;
    let r = db::create_request(
        &mut tx,
        st.tenant_id,
        device_id,
        &account,
        b.counter,
        reason,
        &actor(),
        Utc::now()
            + Duration::hours(
                crate::settings::values(&st)
                    .await?
                    .int("vault.request_hours"),
            ),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "credential.view_requested",
        &format!("device:{device_id}"),
        json!({"request_id": r.id, "account": account, "counter": b.counter, "reason": reason}),
    )
    .await?;
    tx.commit().await?;
    Ok((axum::http::StatusCode::CREATED, Json(r)))
}

#[derive(Debug, Deserialize)]
pub struct RequestQuery {
    #[serde(default)]
    device_id: Option<Uuid>,
    #[serde(default)]
    open: Option<bool>,
}

/// A caller limited to device groups only sees and decides requests for devices in them.
async fn in_scope(st: &AppState, device_id: Uuid) -> ApiResult<bool> {
    let Some(groups) = crate::rbac::scope() else {
        return Ok(true);
    };
    Ok(devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .is_some_and(|d| d.device_group_id.is_some_and(|g| groups.contains(&g))))
}

/// `GET /api/v1/credential-requests?device_id=&open=true`
pub async fn list_requests(
    State(st): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<RequestQuery>,
) -> ApiResult<Json<Vec<db::ViewRequest>>> {
    // The query keeps to the caller's device groups, so its limit counts only those requests.
    let scope = crate::rbac::scope();
    Ok(Json(
        db::requests(
            &st.pool,
            st.tenant_id,
            q.device_id,
            q.open.unwrap_or(true),
            scope.as_deref(),
            200,
        )
        .await?,
    ))
}

#[derive(Debug, Deserialize)]
pub struct Decision {
    /// Approving needs the approver's own fresh second factor; denying doesn't.
    #[serde(default)]
    second_factor: Option<SecondFactor>,
}

async fn decide(
    st: AppState,
    rid: Uuid,
    approve: bool,
    b: Decision,
) -> ApiResult<Json<db::ViewRequest>> {
    let me = actor();
    {
        let mut conn = st.pool.acquire().await?;
        let r = db::get_request(&mut conn, st.tenant_id, rid)
            .await?
            .ok_or(ApiError::NotFound)?;
        if !in_scope(&st, r.device_id).await? {
            return Err(ApiError::NotFound);
        }
        if r.requested_by == me {
            return Err(ApiError::Forbidden {
                code: "four_eyes",
                message: "a second admin must decide this request, not the one who asked",
            });
        }
    }
    let method = if approve {
        let f = b.second_factor.as_ref().ok_or(ApiError::Forbidden {
            code: "step_up_required",
            message: "approving needs your own fresh second factor",
        })?;
        Some(check_step_up(&st, f, "credential.approve").await?)
    } else {
        None
    };
    let mut tx = st.pool.begin().await?;
    let r = db::decide(
        &mut tx,
        st.tenant_id,
        rid,
        approve,
        &me,
        Duration::minutes(
            crate::settings::values(&st)
                .await?
                .int("vault.approval_minutes"),
        ),
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("the request is no longer pending".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        if approve {
            "credential.view_approved"
        } else {
            "credential.view_denied"
        },
        &format!("device:{}", r.device_id),
        json!({"request_id": r.id, "account": r.account, "counter": r.counter,
               "requested_by": r.requested_by, "second_factor": method}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(r))
}

/// `POST /api/v1/credential-requests/{rid}/approve`
pub async fn approve(
    State(st): State<AppState>,
    Path(rid): Path<Uuid>,
    Json(b): Json<Decision>,
) -> ApiResult<Json<db::ViewRequest>> {
    decide(st, rid, true, b).await
}

/// `POST /api/v1/credential-requests/{rid}/deny`
pub async fn deny(
    State(st): State<AppState>,
    Path(rid): Path<Uuid>,
    Json(b): Json<Decision>,
) -> ApiResult<Json<db::ViewRequest>> {
    decide(st, rid, false, b).await
}
