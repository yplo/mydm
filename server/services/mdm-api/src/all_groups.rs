// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/policies/{id}/all-groups` (docs/design/policies-on-every-device-group.md): an admin's
//! policy on every device group, also groups made later and the group whose policies devices
//! without a group get. Every group holds it as an ordinary assignment that
//! `policy::sign_group_assignments` puts back, so whatever decides what a device gets needs
//! nothing new. Security path: this decides what every device gets, so admins limited to some
//! device groups can't use it.

use crate::{policy, rbac, AppState};
use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use mdm_db::all_groups::{self as db, Exception};
use mdm_db::{audit, groups, policies, root_policy};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use uuid::Uuid;

/// The priority when none is given: what the console uses for one group.
const PRIORITY: i32 = 10;
/// Who signs for groups that lacked a marked policy.
const ACTOR: &str = "system:all-groups";

// ---- signing -----------------------------------------------------------------------

/// `items` (policy, version, priority) for a device group's next manifest with the policies that
/// are on every group (`policy::sign_group_assignments`). A version named in `items` stays, so
/// rollouts move these policies group by group like any other; one left out comes back as the
/// group has it.
pub(crate) async fn with_marked(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    group: Uuid,
    items: &[(Uuid, i64, i32)],
) -> sqlx::Result<Vec<(Uuid, i64, i32)>> {
    let mut out = items.to_vec();
    let marks = db::for_group(&mut *conn, tenant, group).await?;
    if marks.is_empty() {
        return Ok(out);
    }
    let current = policies::assignments(&mut *conn, tenant, group).await?;
    for m in marks {
        match out.iter_mut().find(|i| i.0 == m.policy_id) {
            Some(i) => i.2 = m.priority,
            None => {
                let version = current
                    .iter()
                    .find(|a| a.policy_id == m.policy_id)
                    .map_or(m.version, |a| a.version);
                out.push((m.policy_id, version, m.priority));
            }
        }
    }
    Ok(out)
}

/// A group's own page can't change the version or priority of a policy that is on every group.
/// Leaving it out is no error: it stays, like MyDM's own policies.
pub(crate) async fn check_group(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    group: Uuid,
    items: &[(Uuid, i64, i32)],
) -> ApiResult<()> {
    let marks = db::for_group(&mut *tx, st.tenant_id, group).await?;
    if marks.is_empty() {
        return Ok(());
    }
    let current = policies::assignments(&mut *tx, st.tenant_id, group).await?;
    for m in marks {
        let Some(asked) = items.iter().find(|i| i.0 == m.policy_id) else {
            continue;
        };
        let has = current
            .iter()
            .find(|a| a.policy_id == m.policy_id)
            .map_or(m.version, |a| a.version);
        if (asked.1, asked.2) != (has, m.priority) {
            return Err(ApiError::Conflict(format!(
                "the policy {} is on every device group (here v{has}, priority {}): change its version or priority on the policy's page, or make this group an exception there",
                m.policy_name, m.priority
            )));
        }
    }
    Ok(())
}

/// Sign the group again when it lacks a policy that is on every group (a new group).
pub(crate) async fn sync_group(st: &AppState, group: Uuid, actor: &str) -> ApiResult<()> {
    let mut tx = st.pool.begin().await?;
    if !db::missing(&mut tx, st.tenant_id).await?.contains(&group) {
        return Ok(());
    }
    policies::lock_group(&mut tx, st.tenant_id, group).await?;
    let items = current_items(&mut tx, st.tenant_id, group).await?;
    policy::sign_group_assignments(st, &mut tx, group, &items, actor).await?;
    tx.commit().await?;
    Ok(())
}

/// Every group that lacks such a policy gets it: groups made by the setup steps or the first-run
/// wizard, and those an older server changed. Run every minute (`server_trust::spawn`).
pub async fn sync(st: &AppState) -> anyhow::Result<()> {
    if st.signer.is_none() {
        return Ok(());
    }
    let groups = {
        let mut conn = st.pool.acquire().await?;
        db::missing(&mut conn, st.tenant_id).await?
    };
    for g in groups {
        sync_group(st, g, ACTOR)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    }
    Ok(())
}

async fn current_items(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    group: Uuid,
) -> sqlx::Result<Vec<(Uuid, i64, i32)>> {
    Ok(policies::assignments(conn, tenant, group)
        .await?
        .into_iter()
        .map(|a| (a.policy_id, a.version, a.priority))
        .collect())
}

// ---- routes ------------------------------------------------------------------------

/// Whether a policy is on every device group, and how.
#[derive(Serialize)]
pub struct AllGroups {
    pub enabled: bool,
    /// The version a new group gets. This and the next three are absent while `enabled` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_at: Option<DateTime<Utc>>,
    /// Device groups that don't get it by themselves.
    pub exceptions: Vec<Exception>,
}

async fn view(st: &AppState, conn: &mut sqlx::PgConnection, id: Uuid) -> ApiResult<AllGroups> {
    let mark = db::get(&mut *conn, st.tenant_id, id).await?;
    Ok(AllGroups {
        enabled: mark.is_some(),
        version: mark.as_ref().map(|m| m.version),
        priority: mark.as_ref().map(|m| m.priority),
        set_at: mark.as_ref().map(|m| m.set_at),
        set_by: mark.map(|m| m.set_by),
        exceptions: db::exceptions(&mut *conn, st.tenant_id, id).await?,
    })
}

/// `GET /api/v1/policies/{id}/all-groups`: whether the policy is on every device group, with the
/// version new groups get, the priority and the exceptions.
pub async fn get(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<AllGroups>> {
    let mut conn = st.pool.acquire().await?;
    if !policies::is_live(&mut conn, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    Ok(Json(view(&st, &mut conn, id).await?))
}

#[derive(Deserialize)]
pub struct SetAllGroups {
    /// The version every group moves to. Absent: the newest when the policy wasn't on every group
    /// yet, otherwise each group keeps the version it has.
    #[serde(default)]
    version: Option<i64>,
    /// Absent: as it is, 10 at first.
    #[serde(default)]
    priority: Option<i32>,
    /// Device groups that don't get it. Absent: as they are.
    #[serde(default)]
    exceptions: Option<Vec<Uuid>>,
}

/// The change reaches groups outside the caller's scope, future ones too.
fn unscoped() -> ApiResult<()> {
    if rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "scope",
            message: "a policy on every device group reaches groups outside your scope; your account is limited to some",
        });
    }
    Ok(())
}

/// One change at a time, together with the policies MyDM keeps on every group.
async fn lock(conn: &mut sqlx::PgConnection) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('default_policies', 0))")
        .execute(conn)
        .await?;
    Ok(())
}

/// `PUT /api/v1/policies/{id}/all-groups`: put the policy on every device group, or change its
/// version (also back to an older one), priority or exceptions. All groups are signed in one
/// transaction. A group made an exception loses the policy; it can then be assigned to it by hand.
pub async fn set(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<SetAllGroups>,
) -> ApiResult<Json<AllGroups>> {
    unscoped()?;
    policy::signer(&st)?;
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    lock(&mut tx).await?;
    if !policies::is_live(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    policy::refuse_managed(&mut tx, &st, id).await?;

    let before = db::get(&mut tx, st.tenant_id, id).await?;
    let version = match (body.version, &before) {
        (Some(v), _) => v,
        (None, Some(b)) => b.version,
        (None, None) => crate::default_policies::latest_version(&mut tx, st.tenant_id, id)
            .await?
            .ok_or_else(|| ApiError::BadRequest("publish the policy first".into()))?,
    };
    if policies::version(&mut tx, st.tenant_id, id, version)
        .await?
        .is_none()
    {
        return Err(ApiError::BadRequest(format!(
            "the policy has no version {version}"
        )));
    }
    let priority = body
        .priority
        .or(before.as_ref().map(|b| b.priority))
        .unwrap_or(PRIORITY);
    if priority <= root_policy::PRIORITY || priority >= root_policy::CONNECTION_PRIORITY {
        return Err(ApiError::BadRequest(format!(
            "`priority` must be between {} and {}",
            root_policy::PRIORITY + 1,
            root_policy::CONNECTION_PRIORITY - 1
        )));
    }
    let excepted_before: BTreeSet<Uuid> = db::exceptions(&mut tx, st.tenant_id, id)
        .await?
        .into_iter()
        .map(|e| e.id)
        .collect();
    let excepted: BTreeSet<Uuid> = match body.exceptions {
        Some(list) => list.into_iter().collect(),
        None => excepted_before.clone(),
    };
    for g in &excepted {
        if !groups::exists(&mut tx, st.tenant_id, *g).await? {
            return Err(ApiError::BadRequest(format!("no device group {g}")));
        }
    }
    crate::user_groups::refuse_in_device_group(&st, &mut tx, &[(id, version, priority)]).await?;

    let list: Vec<Uuid> = excepted.iter().copied().collect();
    db::set(&mut tx, st.tenant_id, id, version, priority, &list, &actor).await?;
    // Every group moves to the version when one was asked for, or the first time.
    let move_all = body.version.is_some() || before.is_none();
    let mut signed = 0usize;
    for g in root_policy::live_groups(&mut tx, st.tenant_id).await? {
        policies::lock_group(&mut tx, st.tenant_id, g).await?;
        let mut items = current_items(&mut tx, st.tenant_id, g).await?;
        let has = items.iter().find(|i| i.0 == id).copied();
        let want = if excepted.contains(&g) {
            // What an exception was given by hand stays; a group that becomes one loses it.
            if before.is_none() || excepted_before.contains(&g) {
                has
            } else {
                None
            }
        } else {
            // A group that stops being an exception joins the others.
            let v = has
                .filter(|_| !move_all && !excepted_before.contains(&g))
                .map_or(version, |h| h.1);
            Some((id, v, priority))
        };
        if want == has {
            continue;
        }
        items.retain(|i| i.0 != id);
        items.extend(want);
        policy::sign_group_assignments(&st, &mut tx, g, &items, &actor).await?;
        signed += 1;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "policy.all_groups",
        &format!("policy:{id}"),
        json!({
            "version": version,
            "priority": priority,
            "exceptions": list,
            "groups_signed": signed,
            "previous": before.as_ref().map(|b| json!({
                "version": b.version, "priority": b.priority, "exceptions": excepted_before,
            })),
        }),
    )
    .await?;
    tx.commit().await?;
    let mut conn = st.pool.acquire().await?;
    Ok(Json(view(&st, &mut conn, id).await?))
}

#[derive(Deserialize)]
pub struct Remove {
    /// Also take the policy off the groups that had it this way.
    #[serde(default)]
    unassign: bool,
}

/// What ending it did.
#[derive(Serialize)]
pub struct Removed {
    /// Groups the policy was taken off; 0 without `unassign`.
    pub unassigned: usize,
}

/// `DELETE /api/v1/policies/{id}/all-groups`: the policy is no longer on every device group. The
/// groups keep it as an ordinary assignment, so no device changes, unless `?unassign=true` takes
/// it off them; exceptions keep what they were given by hand.
pub async fn remove(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<Remove>,
) -> ApiResult<Json<Removed>> {
    unscoped()?;
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    lock(&mut tx).await?;
    let before = db::get(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let excepted: Vec<Uuid> = db::exceptions(&mut tx, st.tenant_id, id)
        .await?
        .into_iter()
        .map(|e| e.id)
        .collect();
    db::remove(&mut tx, st.tenant_id, id).await?;
    let mut unassigned = 0usize;
    if q.unassign {
        for g in root_policy::live_groups(&mut tx, st.tenant_id).await? {
            if excepted.contains(&g) {
                continue;
            }
            policies::lock_group(&mut tx, st.tenant_id, g).await?;
            let mut items = current_items(&mut tx, st.tenant_id, g).await?;
            let n = items.len();
            items.retain(|i| i.0 != id);
            if items.len() < n {
                policy::sign_group_assignments(&st, &mut tx, g, &items, &actor).await?;
                unassigned += 1;
            }
        }
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "policy.all_groups_ended",
        &format!("policy:{id}"),
        json!({
            "version": before.version, "priority": before.priority, "exceptions": excepted,
            "unassigned": unassigned,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Removed { unassigned }))
}
