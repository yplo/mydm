// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal requests in the console (docs/design/removal-requests.md):
//!
//! - `GET /api/v1/removal-requests?state=&device_id=` (`device.view`), newest first.
//! - `POST /api/v1/removal-requests/{id}/approve` `{settings?, keep_agent?, note?}`: queues the
//!   ordinary signed `unenroll` command, with the checks of the commands endpoint, in one
//!   transaction with the decision.
//! - `POST /api/v1/removal-requests/{id}/decline` `{note?}`
//! - `POST /api/v1/removal-requests/{id}/cancel`: takes an approval back until the device ran it.
//!
//! Deciding needs `device.wipe`, as unenrolling does, and the device in the caller's groups. A
//! round every 30 seconds approves what policy lets personal phones have without an admin
//! (audited as `system:removal-requests`) and marks requests whose command failed or ran out.

use crate::{rbac, AppState};
use axum::extract::{Path, Query, State};
use axum::Json;
use mdm_core::policy::CommandType;
use mdm_core::removal::RequestState;
use mdm_db::{audit, devices, removal_requests as db};
use mdm_http::{check_len, page_limit, page_offset, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

const ACTOR: &str = "system:removal-requests";
/// How long the unenroll command waits for the device, as for any unenroll.
const COMMAND_TTL: i64 = 90 * 86400;
const ROUND: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    device_id: Option<Uuid>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Serialize)]
pub struct RemovalRequests {
    pub items: Vec<db::Request>,
    pub total: i64,
}

/// Requests to take devices out of management, newest first.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<RemovalRequests>> {
    if q.state
        .as_deref()
        .is_some_and(|s| RequestState::parse(s) == RequestState::Unknown)
    {
        return Err(ApiError::BadRequest("unknown `state`".into()));
    }
    let scope = rbac::scope();
    let (items, total) = db::list(
        &st.pool,
        st.tenant_id,
        &db::Filter {
            state: q.state.as_deref(),
            device_id: q.device_id,
            groups: scope.as_deref(),
            limit: page_limit(q.limit),
            offset: page_offset(q.offset),
        },
    )
    .await?;
    Ok(Json(RemovalRequests { items, total }))
}

#[derive(Deserialize, Default)]
pub struct Approval {
    /// `remove` (default) or `keep` the security settings (contract §21).
    #[serde(default)]
    settings: Option<String>,
    #[serde(default)]
    keep_agent: Option<bool>,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct Refusal {
    #[serde(default)]
    note: Option<String>,
}

fn clean_note(n: Option<String>) -> ApiResult<Option<String>> {
    check_len("note", n.as_deref(), 500)?;
    Ok(n.and_then(|t| mdm_core::removal::clean(&t, 500)))
}

/// The request, locked, with its device, when the caller may act on that device.
async fn load(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
) -> ApiResult<(db::Request, devices::Device)> {
    let r = db::get(tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let d = devices::get(&st.pool, st.tenant_id, r.device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = rbac::scope() {
        if !d.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    Ok((r, d))
}

/// The request as it stands now, for the answer.
async fn read_back(
    st: &AppState,
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    id: Uuid,
) -> ApiResult<db::Request> {
    let r = db::get(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok(r)
}

async fn approve_as(st: &AppState, id: Uuid, a: Approval, me: &str) -> ApiResult<db::Request> {
    let note = clean_note(a.note)?;
    // Only what differs from the defaults, as the console's Unenroll sends it.
    let mut options = json!({});
    if let Some(s) = a.settings.filter(|s| s != "remove") {
        options["settings"] = json!(s);
    }
    if a.keep_agent == Some(true) {
        options["keep_agent"] = json!(true);
    }
    let mut tx = st.pool.begin().await?;
    let (r, device) = load(st, &mut tx, id).await?;
    if r.state != "pending" {
        return Err(ApiError::Conflict(format!(
            "the request is {}, not pending",
            r.state
        )));
    }
    if device.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    crate::policy::check_unenroll_params(st, &device, &options).await?;
    let mut params = options.clone();
    params["notice_secs"] = json!(r.notice_secs);
    let cmd = crate::policy::issue_command(
        st,
        &mut tx,
        device.id,
        CommandType::Unenroll,
        &params,
        COMMAND_TTL,
    )
    .await?;
    db::approve(
        &mut tx,
        st.tenant_id,
        id,
        me,
        note.as_deref(),
        &options,
        cmd.id,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        me,
        "device.removal_approved",
        &format!("device:{}", device.id),
        json!({"request_id": id, "command_id": cmd.id, "options": options, "note": note}),
    )
    .await?;
    read_back(st, tx, id).await
}

/// Approve a request: the device unenrolls the next time it connects.
pub async fn approve(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<Approval>>,
) -> ApiResult<Json<db::Request>> {
    let a = body.map(|b| b.0).unwrap_or_default();
    Ok(Json(approve_as(&st, id, a, &rbac::actor()).await?))
}

/// Decline a request; the person sees the note.
pub async fn decline(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<Refusal>>,
) -> ApiResult<Json<db::Request>> {
    let note = clean_note(body.and_then(|b| b.0.note))?;
    let me = rbac::actor();
    let mut tx = st.pool.begin().await?;
    let (r, device) = load(&st, &mut tx, id).await?;
    if !db::decline(&mut tx, st.tenant_id, id, &me, note.as_deref()).await? {
        return Err(ApiError::Conflict(format!(
            "the request is {}, not pending",
            r.state
        )));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "device.removal_declined",
        &format!("device:{}", device.id),
        json!({"request_id": id, "note": note}),
    )
    .await?;
    Ok(Json(read_back(&st, tx, id).await?))
}

/// Take an approval back before the device has unenrolled.
pub async fn cancel(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<db::Request>> {
    let mut tx = st.pool.begin().await?;
    let (r, device) = load(&st, &mut tx, id).await?;
    if !db::cancel(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::Conflict(format!(
            "the request is {}, not approved",
            r.state
        )));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "device.removal_cancelled",
        &format!("device:{}", device.id),
        json!({"request_id": id, "command_id": r.command_id}),
    )
    .await?;
    Ok(Json(read_back(&st, tx, id).await?))
}

/// What a round did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Round {
    pub approved: usize,
    pub failed: usize,
}

/// One round: automatic approvals, and requests whose command failed or ran out.
pub async fn run_once(st: &AppState) -> ApiResult<Round> {
    let mut round = Round::default();
    let mut tx = st.pool.begin().await?;
    for (id, device) in db::fail_ended(&mut tx, st.tenant_id).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "device.removal_failed",
            &format!("device:{device}"),
            json!({"request_id": id}),
        )
        .await?;
        round.failed += 1;
    }
    tx.commit().await?;
    if st.signer.is_none() {
        return Ok(round);
    }
    for id in db::automatic_pending(&st.pool, st.tenant_id).await? {
        match approve_as(st, id, Approval::default(), ACTOR).await {
            Ok(_) => round.approved += 1,
            Err(e) => tracing::warn!(request = %id, error = ?e, "automatic removal approval"),
        }
    }
    Ok(round)
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(ROUND);
        loop {
            every.tick().await;
            if let Err(e) = run_once(&st).await {
                tracing::warn!(error = ?e, "removal requests round failed");
            }
        }
    });
}
