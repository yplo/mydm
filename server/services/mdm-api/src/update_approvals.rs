// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/update-approvals`: which Windows updates and app versions go to which groups,
//! required or optional, through WSUS or the agent (PLAN.md, "App and update management in the
//! console"). The WSUS endpoint reads them (`mdm_db::update_approvals::active_for_groups`).
//!
//! Permissions: the route needs `app.update.approve`. An approval for every group is for callers
//! not scoped to some groups; one for a single group moves that group, so it also needs
//! `policy.publish` and `group.assign` within the caller's scope (as group rollouts do).

use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use mdm_db::{app_updates, audit, groups, update_approvals as db};
use mdm_http::{ApiError, ApiResult};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct NewApproval {
    item_kind: String,
    item_id: String,
    #[serde(default)]
    group_id: Option<Uuid>,
    action: String,
    #[serde(default = "default_route")]
    route: String,
    #[serde(default)]
    deadline: Option<DateTime<Utc>>,
    #[serde(default)]
    reason: Option<String>,
}

fn default_route() -> String {
    "auto".into()
}

fn is_guid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        && s.chars().all(|c| c == '-' || c.is_ascii_hexdigit())
}

fn forbidden(message: &'static str) -> ApiError {
    ApiError::Forbidden {
        code: "forbidden",
        message,
    }
}

/// Who may approve for this target (see the module docs).
pub(crate) fn may_approve_for(group: Option<Uuid>) -> ApiResult<()> {
    match group {
        None => {
            if crate::rbac::scope().is_some() {
                return Err(forbidden(
                    "an approval for every group is not for a caller scoped to some groups",
                ));
            }
            Ok(())
        }
        Some(g) => {
            if !crate::rbac::grants("policy.publish") || !crate::rbac::grants("group.assign") {
                return Err(forbidden(
                    "approving for one group needs policy.publish and group.assign",
                ));
            }
            if crate::rbac::scope().is_some_and(|s| !s.contains(&g)) {
                return Err(forbidden("the group is outside your device-group scope"));
            }
            Ok(())
        }
    }
}

/// `POST /api/v1/update-approvals`: set the approval for an item and group (replaces the active
/// one for that pair).
pub async fn put(
    State(st): State<AppState>,
    Json(b): Json<NewApproval>,
) -> ApiResult<(StatusCode, Json<db::Approval>)> {
    may_approve_for(b.group_id)?;
    if b.action != "uninstall" {
        crate::windows_update::refuse_with_own_wsus(&st, "Windows updates").await?;
    }
    // `uninstall` rolls an update back: Windows Update removes it where it can be removed.
    if !matches!(b.action.as_str(), "install" | "optional" | "uninstall") {
        return Err(ApiError::BadRequest(
            "action is install, optional or uninstall".into(),
        ));
    }
    if b.action == "uninstall" && b.item_kind != "os_update" {
        return Err(ApiError::BadRequest(
            "uninstall is for Windows updates; roll an app back from its tracked app instead"
                .into(),
        ));
    }
    if !matches!(b.route.as_str(), "auto" | "wsus" | "agent") {
        return Err(ApiError::BadRequest("route is auto, wsus or agent".into()));
    }
    if b.action == "optional" && b.deadline.is_some() {
        return Err(ApiError::BadRequest(
            "an optional item has no deadline: the user decides".into(),
        ));
    }
    let reason = b
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| r.chars().take(500).collect::<String>());
    let item_id = match b.item_kind.as_str() {
        "os_update" => {
            let id = b.item_id.trim().to_ascii_lowercase();
            if !is_guid(&id) {
                return Err(ApiError::BadRequest(
                    "os_update item_id is the update's GUID".into(),
                ));
            }
            id
        }
        "app_version" => {
            let (source, version) = b.item_id.split_once('/').ok_or_else(|| {
                ApiError::BadRequest("app_version item_id is <source_id>/<version>".into())
            })?;
            let source: Uuid = source.parse().map_err(|_| {
                ApiError::BadRequest("app_version item_id is <source_id>/<version>".into())
            })?;
            let mut conn = st.pool.acquire().await?;
            let v = app_updates::upstream(&mut conn, st.tenant_id, source, version)
                .await?
                .ok_or(ApiError::NotFound)?;
            if v.status != "approved" {
                return Err(ApiError::Conflict(format!(
                    "{version} is {}: approve the version itself first",
                    v.status
                )));
            }
            format!("{source}/{version}")
        }
        _ => {
            return Err(ApiError::BadRequest(
                "item_kind is os_update or app_version".into(),
            ))
        }
    };
    let mut tx = st.pool.begin().await?;
    if let Some(g) = b.group_id {
        if !groups::exists(&mut tx, st.tenant_id, g).await? {
            return Err(ApiError::NotFound);
        }
    }
    let actor = crate::rbac::actor();
    let rule = reason
        .as_ref()
        .map(|r| format!("approved by an admin: {r}"));
    let (row, old) = db::put(
        &mut tx,
        st.tenant_id,
        &db::NewApproval {
            item_kind: &b.item_kind,
            item_id: &item_id,
            group_id: b.group_id,
            action: &b.action,
            route: &b.route,
            deadline: b.deadline,
            rule: rule.as_deref(),
        },
        &actor,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "update_approval.put",
        &format!("{}:{}", b.item_kind, item_id),
        json!({"id": row.id, "group_id": b.group_id, "action": b.action, "route": b.route,
               "deadline": b.deadline, "reason": reason, "replaces": old.as_ref().map(|o| o.id)}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(row)))
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    #[serde(default)]
    item_kind: Option<String>,
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    group_id: Option<Uuid>,
    #[serde(default)]
    include_revoked: bool,
    #[serde(default)]
    limit: Option<i64>,
}

pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<db::Approval>>> {
    Ok(Json(
        db::list(
            &st.pool,
            st.tenant_id,
            q.item_kind.as_deref(),
            q.item_id.as_deref(),
            q.group_id,
            q.include_revoked,
            q.limit.unwrap_or(100).clamp(1, 500),
        )
        .await?,
    ))
}

/// `DELETE /api/v1/update-approvals/{id}`: revoke (the row stays in the history).
pub async fn revoke(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let a = db::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    may_approve_for(a.group_id)?;
    let mut tx = st.pool.begin().await?;
    let actor = crate::rbac::actor();
    if db::revoke(&mut tx, st.tenant_id, id, &actor)
        .await?
        .is_none()
    {
        return Err(ApiError::Conflict("already revoked".into()));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "update_approval.revoke",
        &format!("{}:{}", a.item_kind, a.item_id),
        json!({"id": id, "group_id": a.group_id}),
    )
    .await?;
    tx.commit().await?;
    // Firmware leaves the group's policy at once: it can't be undone where it was written.
    if a.item_kind == mdm_db::firmware::KIND {
        if let Err(e) = crate::drivers::sync_all(&st, &actor).await {
            tracing::warn!(error = ?e, "driver policies not brought up to date");
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------- automatic approval rules ----------

pub async fn list_rules(
    State(st): State<AppState>,
) -> ApiResult<Json<Vec<mdm_db::approval_rules::Rule>>> {
    Ok(Json(
        mdm_db::approval_rules::list(&st.pool, st.tenant_id).await?,
    ))
}

async fn check_rule(st: &AppState, r: &mdm_db::approval_rules::RuleIn) -> ApiResult<()> {
    r.validate().map_err(ApiError::BadRequest)?;
    may_approve_for(r.group_id)?;
    if r.enabled {
        crate::windows_update::refuse_with_own_wsus(st, "Windows updates").await?;
    }
    if let Some(g) = r.group_id {
        let mut conn = st.pool.acquire().await?;
        if !groups::exists(&mut conn, st.tenant_id, g).await? {
            return Err(ApiError::NotFound);
        }
    }
    Ok(())
}

/// `POST /api/v1/approval-rules`: a standing approval for Windows updates that match.
pub async fn create_rule(
    State(st): State<AppState>,
    Json(r): Json<mdm_db::approval_rules::RuleIn>,
) -> ApiResult<(StatusCode, Json<mdm_db::approval_rules::Rule>)> {
    check_rule(&st, &r).await?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let rule = mdm_db::approval_rules::create(&mut tx, st.tenant_id, &r, &actor)
        .await
        .map_err(rule_name_taken)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "approval_rule.create",
        &format!("approval_rule:{}", rule.id),
        json!(rule),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

fn rule_name_taken(e: sqlx::Error) -> ApiError {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            ApiError::Conflict("a rule with this name exists".into())
        }
        _ => e.into(),
    }
}

pub async fn update_rule(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(r): Json<mdm_db::approval_rules::RuleIn>,
) -> ApiResult<Json<mdm_db::approval_rules::Rule>> {
    let before = mdm_db::approval_rules::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    may_approve_for(before.group_id)?;
    check_rule(&st, &r).await?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let rule = mdm_db::approval_rules::update(&mut tx, st.tenant_id, id, &r, &actor)
        .await
        .map_err(rule_name_taken)?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "approval_rule.update",
        &format!("approval_rule:{id}"),
        json!({"before": before, "after": rule}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(rule))
}

pub async fn delete_rule(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let before = mdm_db::approval_rules::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    may_approve_for(before.group_id)?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    mdm_db::approval_rules::delete(&mut tx, st.tenant_id, id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "approval_rule.delete",
        &format!("approval_rule:{id}"),
        json!(before),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Apply the rules to the Windows updates in the catalog (called by the engine once the update
/// catalog, `os_updates`, is filled; the facts come from there).
pub async fn apply_rules(
    st: &AppState,
    updates: &[mdm_db::approval_rules::UpdateFacts],
    now: DateTime<Utc>,
) -> ApiResult<usize> {
    let rules = mdm_db::approval_rules::list(&st.pool, st.tenant_id).await?;
    let mut tx = st.pool.begin().await?;
    let n = mdm_db::approval_rules::apply(&mut tx, st.tenant_id, &rules, updates, now).await?;
    tx.commit().await?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    #[test]
    fn guids() {
        assert!(super::is_guid("8d1a3e92-6a55-4e1b-9b8c-2e6e1a5c3f01"));
        assert!(!super::is_guid("8d1a3e92-6a55-4e1b-9b8c"));
        assert!(!super::is_guid("zz1a3e92-6a55-4e1b-9b8c-2e6e1a5c3f01"));
    }
}
