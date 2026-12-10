// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Temporary admin rights in the admin API (PLAN.md, "Temporary admin rights";
//! docs/contracts/v1.md §18).
//!
//! - `GET  /api/v1/admin-access?device_id=&open=` lists requests (`device.view`), newest first,
//!   pending ones on top; a caller limited to device groups sees only their devices.
//! - `POST /api/v1/admin-access/{rid}/approve` `{minutes?, note?}` and `…/deny` `{note?}` decide a
//!   pending request (`device.admin_access`). Approving signs a `grant_admin` command in the same
//!   transaction, so an approval is always on its way to the device.
//! - `POST /api/v1/admin-access/{rid}/revoke` ends a grant early with a signed `revoke_admin`.
//! - `POST /api/v1/devices/{id}/admin-access` `{account, minutes, reason?}` grants rights to an
//!   account by name without a request from the device.
//!
//! The device decides when a grant starts and ends; these endpoints only ask it to, and the
//! request's status follows what the device reports.

use crate::rbac::actor;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use mdm_core::admin_access::{clean_reason, valid_account_name, MAX_MINUTES, MIN_MINUTES};
use mdm_core::policy::CommandType;
use mdm_db::{admin_access as db, audit, devices};
use mdm_http::{check_len, page_limit, ApiError, ApiResult};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

/// How long an admin's own grant (no request) waits for an offline device before it lapses.
const GRANT_TTL_SECS: i64 = 24 * 3600;

/// How long an approval waits for the device: as long as the request's own expiry window (the
/// policy's `request_expiry_minutes`; 24 hours for older agents), at least an hour, at most a week.
fn approval_ttl(r: &db::Request) -> i64 {
    let window = r
        .request_expires_at
        .map(|x| (x - r.requested_at).num_seconds())
        .unwrap_or(GRANT_TTL_SECS);
    window.clamp(3600, 7 * 86400)
}
const REVOKE_TTL_SECS: i64 = 7 * 86400;

async fn in_scope(st: &AppState, device_id: Uuid) -> ApiResult<bool> {
    let Some(groups) = crate::rbac::scope() else {
        return Ok(true);
    };
    Ok(devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .is_some_and(|d| d.device_group_id.is_some_and(|g| groups.contains(&g))))
}

/// The device account name without its domain (`LAB\ana`, `ana@lab.example` → `ana`),
/// lower case, for comparing with the approver's own name.
fn bare_name(n: &str) -> String {
    let n = n.trim();
    let n = n.rsplit(['\\', '/']).next().unwrap_or(n);
    let n = n.split('@').next().unwrap_or(n);
    n.to_lowercase()
}

/// Nobody approves or grants admin rights for their own account: a console user (`user:<name>`)
/// whose name is the device account's name is refused (PLAN.md, Temporary admin rights).
fn refuse_own_account(me: &str, account: &str) -> ApiResult<()> {
    if let Some(name) = me.strip_prefix("user:") {
        if !name.trim().is_empty() && bare_name(name) == bare_name(account) {
            return Err(ApiError::Forbidden {
                code: "own_account",
                message: "you can't approve admin rights for your own account: ask another admin",
            });
        }
    }
    Ok(())
}

async fn two_admin(st: &AppState) -> ApiResult<bool> {
    Ok(crate::settings::values(st)
        .await?
        .bool("admin_access.two_admin"))
}

fn check_minutes(m: u32) -> ApiResult<i32> {
    if (MIN_MINUTES..=MAX_MINUTES).contains(&m) {
        Ok(m as i32)
    } else {
        Err(ApiError::BadRequest(format!(
            "`minutes` must be {MIN_MINUTES}-{MAX_MINUTES}"
        )))
    }
}

fn check_note(n: Option<&str>) -> ApiResult<Option<String>> {
    check_len("note", n, 500)?;
    Ok(n.and_then(clean_reason))
}

/// Close pending requests past their expiry (the policy's `request_expiry_minutes`, sent by the
/// device), audited, so nobody approves a request the user was told had expired.
async fn expire(st: &AppState, tx: &mut sqlx::PgConnection) -> ApiResult<()> {
    for x in db::expire_stale(&mut *tx, st.tenant_id).await? {
        audit::append(
            &mut *tx,
            st.tenant_id,
            "system",
            "admin_access.expired",
            &format!("device:{}", x.device_id),
            json!({"request_id": x.id, "account": x.account_name,
                   "request_expires_at": x.request_expires_at}),
        )
        .await?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    device_id: Option<Uuid>,
    /// Only pending, approved and granted (default false: everything).
    #[serde(default)]
    open: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
}

pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<db::Request>>> {
    {
        let mut tx = st.pool.begin().await?;
        expire(&st, &mut tx).await?;
        tx.commit().await?;
    }
    let all = db::list(
        &st.pool,
        st.tenant_id,
        q.device_id,
        q.open.unwrap_or(false),
        page_limit(q.limit),
    )
    .await?;
    let mut out = vec![];
    for r in all {
        if in_scope(&st, r.device_id).await? {
            out.push(r);
        }
    }
    Ok(Json(out))
}

#[derive(Debug, Deserialize)]
pub struct Approve {
    /// Default: what the user asked for.
    #[serde(default)]
    minutes: Option<u32>,
    #[serde(default)]
    note: Option<String>,
    /// Required when the request carries a queued command: the `command_digest` the approver
    /// was shown. The signed `grant_admin` carries it; the device runs the command only if it
    /// matches.
    #[serde(default)]
    command_digest: Option<String>,
}

pub async fn approve(
    State(st): State<AppState>,
    Path(rid): Path<Uuid>,
    Json(b): Json<Approve>,
) -> ApiResult<Json<db::Request>> {
    let note = check_note(b.note.as_deref())?;
    {
        let mut tx = st.pool.begin().await?;
        expire(&st, &mut tx).await?;
        tx.commit().await?;
    }
    let mut tx = st.pool.begin().await?;
    let r = db::get(&mut tx, st.tenant_id, rid)
        .await?
        .ok_or(ApiError::NotFound)?;
    if !in_scope(&st, r.device_id).await? {
        return Err(ApiError::NotFound);
    }
    if r.status != "pending" {
        return Err(ApiError::Conflict(format!(
            "the request is {}, not pending",
            r.status
        )));
    }
    let me = actor();
    refuse_own_account(&me, &r.account_name)?;
    // Two-admin approval: the first approval is recorded and the request keeps waiting; a
    // different admin's approval issues the grant, with the shorter of the two lengths.
    let second = if two_admin(&st).await? {
        crate::break_glass::refuse_as_second_admin(&st).await?;
        match r.first_approved_by.as_deref() {
            None => {
                let minutes = check_minutes(b.minutes.unwrap_or(r.minutes as u32))?;
                if let Some(digest) = &r.command_digest {
                    if b.command_digest.as_deref() != Some(digest.as_str()) {
                        return Err(ApiError::Conflict(
                            "the request carries a command that runs as root when approved; \
                             reload it and approve with its command_digest"
                                .into(),
                        ));
                    }
                }
                let r =
                    db::first_approval(&mut tx, st.tenant_id, rid, &me, note.as_deref(), minutes)
                        .await?
                        .ok_or_else(|| {
                            ApiError::Conflict("the request is no longer pending".into())
                        })?;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    &me,
                    "admin_access.first_approved",
                    &format!("device:{}", r.device_id),
                    json!({"request_id": r.id, "account": r.account_name, "minutes": minutes,
                           "note": note, "command_digest": r.command_digest}),
                )
                .await?;
                tx.commit().await?;
                return Ok(Json(r));
            }
            Some(first) if first == me => {
                return Err(ApiError::Conflict(
                    "you gave the first approval: a different admin must give the second".into(),
                ))
            }
            Some(first) => Some((first.to_string(), r.first_minutes)),
        }
    } else {
        None
    };
    let asked = b.minutes.unwrap_or(r.minutes as u32);
    let minutes = check_minutes(match second.as_ref().and_then(|s| s.1) {
        Some(first) => asked.min(first as u32),
        None => asked,
    })?;
    let mut params = json!({
        "request_id": r.id,
        // An admin's own grant (two-admin approval) names the account only; the device finds it.
        "account": match &r.account_id {
            Some(id) => json!({"id": id, "name": r.account_name}),
            None => json!({"name": r.account_name}),
        },
        "minutes": minutes,
    });
    // A queued command runs as root on the device once approved: the approval names it.
    let command = r.command.as_ref().map(|c| c.0.clone());
    if let Some(digest) = &r.command_digest {
        if b.command_digest.as_deref() != Some(digest.as_str()) {
            return Err(ApiError::Conflict(
                "the request carries a command that runs as root when approved; reload it and \
                 approve with its command_digest"
                    .into(),
            ));
        }
        params["command_digest"] = json!(digest);
    }
    let cmd = crate::policy::issue_command(
        &st,
        &mut tx,
        r.device_id,
        CommandType::GrantAdmin,
        &params,
        approval_ttl(&r),
    )
    .await?;
    let r = db::decide(
        &mut tx,
        st.tenant_id,
        rid,
        true,
        &me,
        note.as_deref(),
        Some(minutes),
        Some(cmd.id),
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("the request is no longer pending".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "admin_access.approved",
        &format!("device:{}", r.device_id),
        json!({"request_id": r.id, "account": r.account_name, "account_id": r.account_id,
               "minutes": minutes, "asked_minutes": r.minutes, "note": note,
               "command_id": cmd.id, "first_approved_by": second.as_ref().map(|s| &s.0),
               "queued_command": command.as_ref().map(|c| mdm_core::admin_access::display_argv(&c.argv)),
               "command_digest": r.command_digest}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(r))
}

#[derive(Debug, Deserialize)]
pub struct Deny {
    #[serde(default)]
    note: Option<String>,
}

pub async fn deny(
    State(st): State<AppState>,
    Path(rid): Path<Uuid>,
    Json(b): Json<Deny>,
) -> ApiResult<Json<db::Request>> {
    let note = check_note(b.note.as_deref())?;
    {
        let mut tx = st.pool.begin().await?;
        expire(&st, &mut tx).await?;
        tx.commit().await?;
    }
    let mut tx = st.pool.begin().await?;
    let r = db::get(&mut tx, st.tenant_id, rid)
        .await?
        .ok_or(ApiError::NotFound)?;
    if !in_scope(&st, r.device_id).await? {
        return Err(ApiError::NotFound);
    }
    let me = actor();
    let r = db::decide(
        &mut tx,
        st.tenant_id,
        rid,
        false,
        &me,
        note.as_deref(),
        None,
        None,
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("the request is no longer pending".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "admin_access.denied",
        &format!("device:{}", r.device_id),
        json!({"request_id": r.id, "account": r.account_name, "account_id": r.account_id,
               "note": note}),
    )
    .await?;
    // A sync now, so the user hears the answer within seconds over MQTT.
    crate::policy::issue_command(
        &st,
        &mut tx,
        r.device_id,
        CommandType::Sync,
        &json!({}),
        3600,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(r))
}

pub async fn revoke(
    State(st): State<AppState>,
    Path(rid): Path<Uuid>,
) -> ApiResult<Json<db::Request>> {
    let mut tx = st.pool.begin().await?;
    let r = db::get(&mut tx, st.tenant_id, rid)
        .await?
        .ok_or(ApiError::NotFound)?;
    if !in_scope(&st, r.device_id).await? {
        return Err(ApiError::NotFound);
    }
    if !matches!(r.status.as_str(), "approved" | "granted") {
        return Err(ApiError::Conflict(format!(
            "the request is {}; only approved or granted rights can be revoked",
            r.status
        )));
    }
    let cmd = crate::policy::issue_command(
        &st,
        &mut tx,
        r.device_id,
        CommandType::RevokeAdmin,
        &json!({"request_id": r.id}),
        REVOKE_TTL_SECS,
    )
    .await?;
    db::set_revoke_command(&mut tx, st.tenant_id, rid, cmd.id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "admin_access.revoke_requested",
        &format!("device:{}", r.device_id),
        json!({"request_id": r.id, "account": r.account_name, "account_id": r.account_id,
               "command_id": cmd.id}),
    )
    .await?;
    let r = db::get(&mut tx, st.tenant_id, rid)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok(Json(r))
}

#[derive(Debug, Deserialize)]
pub struct Grant {
    /// `user`, `DOMAIN\user`, `AzureAD\FirstLast` (Windows) or a user name (Linux).
    account: String,
    minutes: u32,
    #[serde(default)]
    reason: Option<String>,
}

pub async fn grant(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
    Json(b): Json<Grant>,
) -> ApiResult<(StatusCode, Json<db::Request>)> {
    let account = b.account.trim().to_string();
    if !valid_account_name(&account) {
        return Err(ApiError::BadRequest(
            "`account` must be an account name (no quotes, `$`, `;`, `|`, `&` or control characters)"
                .into(),
        ));
    }
    let minutes = check_minutes(b.minutes)?;
    check_len("reason", b.reason.as_deref(), 500)?;
    let reason = b.reason.as_deref().and_then(clean_reason);
    let device = devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if device.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    if !matches!(device.platform.as_str(), "windows" | "linux") {
        return Err(ApiError::BadRequest(
            "temporary admin rights are for Windows and Linux devices".into(),
        ));
    }
    let me = actor();
    refuse_own_account(&me, &account)?;
    let id = Uuid::now_v7();
    let mut tx = st.pool.begin().await?;
    // Two-admin approval: the grant waits as a request with this admin's approval as the first.
    if two_admin(&st).await? {
        let r = db::insert_pending_admin_grant(
            &mut tx,
            st.tenant_id,
            id,
            device_id,
            &account,
            minutes,
            reason.as_deref(),
            &me,
        )
        .await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            "admin_access.first_approved",
            &format!("device:{device_id}"),
            json!({"request_id": id, "account": account, "minutes": minutes, "reason": reason,
                   "started_by_admin": true}),
        )
        .await?;
        tx.commit().await?;
        return Ok((StatusCode::ACCEPTED, Json(r)));
    }
    let cmd = crate::policy::issue_command(
        &st,
        &mut tx,
        device_id,
        CommandType::GrantAdmin,
        &json!({"request_id": id, "account": {"name": account}, "minutes": minutes}),
        GRANT_TTL_SECS,
    )
    .await?;
    let r = db::insert_admin_grant(
        &mut tx,
        st.tenant_id,
        id,
        device_id,
        &account,
        minutes,
        reason.as_deref(),
        &me,
        cmd.id,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "admin_access.approved",
        &format!("device:{device_id}"),
        json!({"request_id": id, "account": account, "minutes": minutes, "reason": reason,
               "command_id": cmd.id, "started_by_admin": true}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(r)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_approves_their_own_account() {
        for account in ["ana", "LAB\\ana", "ana@lab.example", "AzureAD\\Ana"] {
            assert!(
                refuse_own_account("user:ana", account).is_err(),
                "{account}"
            );
        }
        assert!(refuse_own_account("user:ana@lab.example", "LAB\\ana").is_err());
        assert!(refuse_own_account("user:ana", "anabel").is_ok());
        // Tokens and the bootstrap token name no person.
        assert!(refuse_own_account("api_token:1:ana", "ana").is_ok());
        assert!(refuse_own_account("admin:bootstrap-token", "admin").is_ok());
    }
}
