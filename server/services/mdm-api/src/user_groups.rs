// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/user-groups` (docs/design/user-groups.md): groups of device users, their members and
//! mappings, and the rules of the policies attached to them. A device gets them beside its own
//! group's (`mdm_db::user_groups::policy_groups`). Security path: who is in a group decides which
//! policies a device gets, so admins limited to some device groups can't use these routes.

use crate::answers::Items;
use crate::policy::{self, SignedAssignments};
use crate::{rbac, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use mdm_db::user_groups::{self as db, GroupRef, Member, Reached, SeenGroup, UserGroup};
use mdm_db::{audit, groups, policies};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use uuid::Uuid;

/// Most people picked by hand, and most mappings, of one group.
const MAX_MEMBERS: usize = 5000;
const MAX_MAPPINGS: usize = 200;

// ---- rules ------------------------------------------------------------------------

/// Setting types about the machine and not its user: the schema says `x-user-groups: false`.
fn device_only(setting_type: &str) -> bool {
    static T: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    T.get_or_init(|| {
        crate::policy::SETTING_SCHEMAS
            .iter()
            .filter(|(_, text)| {
                serde_json::from_str::<Value>(text)
                    .is_ok_and(|v| v.get("x-user-groups") == Some(&Value::Bool(false)))
            })
            .map(|(t, _)| *t)
            .collect()
    })
    .contains(setting_type)
}

/// Policies MyDM keeps for device groups: the roots and the connection policy.
async fn kept_everywhere(tx: &mut sqlx::PgConnection, tenant: Uuid) -> ApiResult<Vec<Uuid>> {
    let mut out: Vec<Uuid> = mdm_db::root_policy::get(&mut *tx, tenant)
        .await?
        .map(|r| r.policy_id)
        .into_iter()
        .collect();
    out.extend(mdm_db::root_policy::connection_policy(&mut *tx, tenant).await?);
    Ok(out)
}

async fn refuse_other_kind(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    ids: &[Uuid],
    kind: &str,
) -> ApiResult<()> {
    let found = db::attached_to_other_kind(&mut *tx, st.tenant_id, ids, kind).await?;
    let Some((policy, _)) = found.first() else {
        return Ok(());
    };
    let names: Vec<&str> = found
        .iter()
        .filter(|(p, _)| p == policy)
        .map(|(_, n)| n.as_str())
        .collect();
    let name = policies::get(&st.pool, st.tenant_id, *policy)
        .await?
        .map(|p| p.name)
        .unwrap_or_default();
    let (here, there) = if kind == "user" {
        ("user", "device")
    } else {
        ("device", "user")
    };
    Err(ApiError::Conflict(format!(
        "the policy {name} is attached to the {there} group(s) {}; a policy goes to device groups or to user groups, not both: stack a second policy on it for this {here} group",
        names.join(", ")
    )))
}

/// A device group doesn't get a policy that user groups have.
pub(crate) async fn refuse_in_device_group(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    items: &[(Uuid, i64, i32)],
) -> ApiResult<()> {
    let kept = kept_everywhere(&mut *tx, st.tenant_id).await?;
    let ids: Vec<Uuid> = items
        .iter()
        .map(|i| i.0)
        .filter(|p| !kept.contains(p))
        .collect();
    refuse_other_kind(st, tx, &ids, "device").await
}

/// What a user group can't carry.
async fn check(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    items: &[(Uuid, i64, i32)],
) -> ApiResult<()> {
    let ids: Vec<Uuid> = items.iter().map(|i| i.0).collect();
    for (policy_id, version, _) in items {
        policy::refuse_managed(&mut *tx, st, *policy_id).await?;
        if mdm_db::default_policies::is_default_policy(&mut *tx, st.tenant_id, *policy_id).await? {
            return Err(ApiError::Conflict(
                "a platform's default policy belongs to device groups".into(),
            ));
        }
        if let Some(m) = mdm_db::all_groups::get(&mut *tx, st.tenant_id, *policy_id).await? {
            return Err(ApiError::Conflict(format!(
                "the policy {} is on every device group; a policy goes to device groups or to user groups, not both: stack a second policy on it for this user group",
                m.policy_name
            )));
        }
        let v = policies::version(&mut *tx, st.tenant_id, *policy_id, *version)
            .await?
            .ok_or_else(|| {
                ApiError::BadRequest(format!("policy {policy_id} has no version {version}"))
            })?;
        let types: BTreeSet<String> = crate::effective::version_settings(v.envelope)?
            .into_iter()
            .map(|s| s.setting_type)
            .filter(|t| device_only(t))
            .collect();
        if !types.is_empty() {
            let types: Vec<String> = types.into_iter().collect();
            return Err(ApiError::BadRequest(format!(
                "a user group can't carry settings about the device itself: {}; attach them to device groups",
                types.join(", ")
            )));
        }
    }
    refuse_other_kind(st, tx, &ids, "user").await
}

/// Sign a user group's assignments (`policy::sign_group_assignments`). A policy has one version in
/// all user groups, since a person can be in several and the merge would mix two versions: the
/// other groups that have it move in the same transaction.
pub(crate) async fn sign(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    group_id: Uuid,
    items: &[(Uuid, i64, i32)],
    actor: &str,
) -> ApiResult<SignedAssignments> {
    db::lock(&mut *tx).await?;
    check(st, &mut *tx, items).await?;
    let mut reached: BTreeSet<Uuid> = BTreeSet::new();
    let out = policy::sign_assignments(st, &mut *tx, group_id, items, actor).await?;
    let mut moved = vec![group_id];
    for g in db::behind(&mut *tx, st.tenant_id, group_id, items).await? {
        let theirs: Vec<(Uuid, i64, i32)> = policies::assignments(&mut *tx, st.tenant_id, g)
            .await?
            .into_iter()
            .map(|a| {
                let v = items.iter().find(|i| i.0 == a.policy_id).map(|i| i.1);
                (a.policy_id, v.unwrap_or(a.version), a.priority)
            })
            .collect();
        policy::sign_assignments(st, &mut *tx, g, &theirs, actor).await?;
        moved.push(g);
    }
    for g in moved {
        let d = db::devices(&mut *tx, st.tenant_id, g).await?;
        reached.extend(d.into_iter().map(|d| d.id));
    }
    let reached: Vec<Uuid> = reached.into_iter().collect();
    db::nudge(&mut *tx, st.tenant_id, &reached).await?;
    Ok(out)
}

/// A release before user groups takes them for device groups and gives them the policies MyDM
/// keeps. After an upgrade back to this one they are taken off again (docs/UPGRADING.md).
pub async fn drop_kept_policies(st: &AppState) -> anyhow::Result<()> {
    let fail = |e: ApiError| anyhow::anyhow!("{e:?}");
    for g in db::list(&st.pool, st.tenant_id).await? {
        let mut tx = st.pool.begin().await?;
        db::lock(&mut tx).await?;
        let mut keep = Vec::new();
        let mut found = false;
        for a in policies::assignments(&mut tx, st.tenant_id, g.id).await? {
            if policy::refuse_managed(&mut tx, st, a.policy_id)
                .await
                .is_ok()
            {
                keep.push((a.policy_id, a.version, a.priority));
            } else {
                found = true;
            }
        }
        if found {
            policy::sign_assignments(st, &mut tx, g.id, &keep, "system:user-groups")
                .await
                .map_err(fail)?;
            tx.commit().await?;
        }
    }
    Ok(())
}

// ---- who may change what a person's devices get ------------------------------------

/// Whether the caller may change who gets a user group's policies: with `group.assign`, or where
/// an Owner allows it (`identity.helpdesk_assigns_group_users`).
async fn may_give_policies(st: &AppState) -> ApiResult<bool> {
    Ok(rbac::grants("group.assign")
        || st
            .settings
            .get(&st.pool, st.tenant_id)
            .await?
            .bool(db::HELPDESK_SETTING))
}

/// The user groups of a person that carry policies. Giving a device to that person hands it those
/// policies, so it is refused for callers who may not assign policies.
pub(crate) async fn check_new_owner(st: &AppState, user: Uuid) -> ApiResult<Vec<GroupRef>> {
    let theirs = db::of_user(&st.pool, st.tenant_id, user).await?;
    if theirs.is_empty() || may_give_policies(st).await? {
        return Ok(theirs);
    }
    let mut conn = st.pool.acquire().await?;
    let mut with = Vec::new();
    for g in &theirs {
        if !policies::assignments(&mut conn, st.tenant_id, g.id)
            .await?
            .is_empty()
        {
            with.push(g.name.as_str());
        }
    }
    if with.is_empty() {
        drop(conn);
        return Ok(theirs);
    }
    Err(ApiError::Conflict(format!(
        "this person is in user groups with policies ({}), which the device would get; that needs the permission to assign policies to groups",
        with.join(", ")
    )))
}

pub(crate) fn unscoped() -> ApiResult<()> {
    if rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "scope",
            message:
                "user groups reach devices in every device group; your account is limited to some",
        });
    }
    Ok(())
}

async fn load(st: &AppState, id: Uuid) -> ApiResult<UserGroup> {
    db::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

/// Members and mappings of a group that carries policies hand those out.
async fn check_change(st: &AppState, g: &UserGroup) -> ApiResult<()> {
    if g.policy_count > 0 && !may_give_policies(st).await? {
        return Err(ApiError::Conflict(format!(
            "the group {} carries policies, so changing who is in it needs the permission to assign policies to groups",
            g.name
        )));
    }
    Ok(())
}

// ---- routes ------------------------------------------------------------------------

/// `GET /api/v1/user-groups`: every user group with its member, device and policy counts.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Items<UserGroup>>> {
    unscoped()?;
    Ok(Json(Items {
        items: db::list(&st.pool, st.tenant_id).await?,
    }))
}

#[derive(Deserialize)]
pub struct GroupBody {
    name: String,
    #[serde(default)]
    description: Option<String>,
}

fn checked(b: &GroupBody) -> ApiResult<(&str, Option<&str>)> {
    let name = b.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    check_len("name", Some(name), 200)?;
    let d = b
        .description
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty());
    check_len("description", d, 2000)?;
    Ok((name, d))
}

fn name_taken(name: &str) -> ApiError {
    ApiError::Conflict(format!(
        "a device or user group named `{name}` already exists"
    ))
}

/// `POST /api/v1/user-groups`: a new user group without members or policies.
pub async fn create(
    State(st): State<AppState>,
    Json(b): Json<GroupBody>,
) -> ApiResult<(StatusCode, Json<UserGroup>)> {
    unscoped()?;
    let (name, description) = checked(&b)?;
    let mut tx = st.pool.begin().await?;
    let id = db::create(&mut tx, st.tenant_id, name, description)
        .await?
        .ok_or_else(|| name_taken(name))?;
    log(&st, &mut tx, "user_group.create", id, json!({"name": name})).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(load(&st, id).await?)))
}

async fn log(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    action: &str,
    id: Uuid,
    detail: Value,
) -> ApiResult<()> {
    audit::append(
        tx,
        st.tenant_id,
        &rbac::actor(),
        action,
        &format!("user_group:{id}"),
        detail,
    )
    .await?;
    Ok(())
}

/// A user group with the people in it and the devices they have.
#[derive(Serialize)]
pub struct GroupDetail {
    #[serde(flatten)]
    group: UserGroup,
    members: Vec<Member>,
    devices: Vec<Reached>,
}

/// `GET /api/v1/user-groups/{id}`: the group, who is in it and why, and the devices it reaches.
pub async fn get(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<GroupDetail>> {
    unscoped()?;
    let group = load(&st, id).await?;
    let mut conn = st.pool.acquire().await?;
    Ok(Json(GroupDetail {
        group,
        members: db::members(&mut *conn, st.tenant_id, id).await?,
        devices: db::devices(&mut conn, st.tenant_id, id).await?,
    }))
}

/// `PATCH /api/v1/user-groups/{id}`: name and description.
pub async fn patch(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<GroupBody>,
) -> ApiResult<Json<UserGroup>> {
    unscoped()?;
    let before = load(&st, id).await?;
    let (name, description) = checked(&b)?;
    let mut tx = st.pool.begin().await?;
    if !db::rename(&mut tx, st.tenant_id, id, name, description).await? {
        return Err(name_taken(name));
    }
    let detail = json!({"name": name, "previous": before.name});
    log(&st, &mut tx, "user_group.update", id, detail).await?;
    tx.commit().await?;
    Ok(Json(load(&st, id).await?))
}

/// `DELETE /api/v1/user-groups/{id}`: refused while policies are attached. The people and their
/// devices stay.
pub async fn delete(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    unscoped()?;
    load(&st, id).await?;
    let mut tx = st.pool.begin().await?;
    db::lock(&mut tx).await?;
    let n = policies::assignments(&mut tx, st.tenant_id, id)
        .await?
        .len();
    if n > 0 {
        return Err(ApiError::Conflict(format!(
            "{n} policies are attached to this group: take them off first"
        )));
    }
    db::set_members(&mut tx, st.tenant_id, id, &[], &rbac::actor()).await?;
    db::set_mappings(&mut tx, st.tenant_id, id, &[], &rbac::actor()).await?;
    match groups::archive(&mut tx, st.tenant_id, id, &rbac::actor()).await? {
        Ok(d) => {
            log(
                &st,
                &mut tx,
                "user_group.delete",
                id,
                json!({"name": d.name}),
            )
            .await?
        }
        Err(_) => return Err(ApiError::NotFound),
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What a change of members or mappings does to devices.
#[derive(Serialize)]
pub struct Changed {
    /// Only worked out, nothing was saved.
    dry_run: bool,
    people_added: usize,
    people_removed: usize,
    /// Devices that get the group's policies now.
    devices_gaining: Vec<Reached>,
    /// Devices that lose them.
    devices_losing: Vec<Reached>,
}

/// Who and which devices are in the group, before and after a change in one transaction.
struct Before {
    people: BTreeSet<Uuid>,
    devices: BTreeMap<Uuid, Reached>,
}

async fn snapshot(st: &AppState, tx: &mut sqlx::PgConnection, id: Uuid) -> ApiResult<Before> {
    Ok(Before {
        people: db::people(&mut *tx, st.tenant_id, id)
            .await?
            .into_iter()
            .collect(),
        devices: db::devices(&mut *tx, st.tenant_id, id)
            .await?
            .into_iter()
            .filter(|d| d.supported)
            .map(|d| (d.id, d))
            .collect(),
    })
}

/// Compare, audit, nudge and commit, or roll back when it was a dry run.
async fn finish(
    st: &AppState,
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    id: Uuid,
    before: Before,
    dry_run: bool,
    action: &str,
    detail: Value,
) -> ApiResult<Json<Changed>> {
    let after = snapshot(st, &mut tx, id).await?;
    let missing = |a: &BTreeMap<Uuid, Reached>, b: &BTreeMap<Uuid, Reached>| -> Vec<Reached> {
        a.values()
            .filter(|d| !b.contains_key(&d.id))
            .cloned()
            .collect()
    };
    let out = Changed {
        dry_run,
        people_added: after.people.difference(&before.people).count(),
        people_removed: before.people.difference(&after.people).count(),
        devices_gaining: missing(&after.devices, &before.devices),
        devices_losing: missing(&before.devices, &after.devices),
    };
    if dry_run {
        tx.rollback().await?;
        return Ok(Json(out));
    }
    let ids = |v: &[Reached]| -> Vec<Uuid> { v.iter().map(|d| d.id).collect() };
    let (gain, lose) = (ids(&out.devices_gaining), ids(&out.devices_losing));
    let mut detail = detail;
    detail["devices_gaining"] = json!(gain);
    detail["devices_losing"] = json!(lose);
    log(st, &mut tx, action, id, detail).await?;
    let all: Vec<Uuid> = gain.into_iter().chain(lose).collect();
    db::nudge(&mut tx, st.tenant_id, &all).await?;
    tx.commit().await?;
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct MembersBody {
    /// Everybody picked by hand; people the identity provider's groups bring stay.
    user_ids: Vec<Uuid>,
    /// Only say what would change.
    #[serde(default)]
    dry_run: bool,
}

/// `PUT /api/v1/user-groups/{id}/members`: replace the people picked by hand.
pub async fn put_members(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<MembersBody>,
) -> ApiResult<Json<Changed>> {
    unscoped()?;
    let g = load(&st, id).await?;
    check_change(&st, &g).await?;
    if b.user_ids.len() > MAX_MEMBERS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_MEMBERS} people picked by hand; map a group of the identity provider for more"
        )));
    }
    let mut tx = st.pool.begin().await?;
    db::lock(&mut tx).await?;
    let before = snapshot(&st, &mut tx, id).await?;
    let (added, removed) =
        db::set_members(&mut tx, st.tenant_id, id, &b.user_ids, &rbac::actor()).await?;
    let detail = json!({"added": added, "removed": removed});
    finish(&st, tx, id, before, b.dry_run, "user_group.members", detail).await
}

#[derive(Deserialize)]
pub struct MappingsBody {
    /// Groups of the identity provider, as it sends them at sign-in (Entra ID: object IDs).
    values: Vec<String>,
    #[serde(default)]
    dry_run: bool,
}

/// `PUT /api/v1/user-groups/{id}/mappings`: replace the identity provider's groups that fill it.
pub async fn put_mappings(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<MappingsBody>,
) -> ApiResult<Json<Changed>> {
    unscoped()?;
    let g = load(&st, id).await?;
    check_change(&st, &g).await?;
    let values: Vec<String> = b
        .values
        .iter()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if values.len() > MAX_MAPPINGS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_MAPPINGS} groups of the identity provider"
        )));
    }
    for v in &values {
        check_len("values", Some(v), 500)?;
    }
    let mut tx = st.pool.begin().await?;
    db::lock(&mut tx).await?;
    let before = snapshot(&st, &mut tx, id).await?;
    db::set_mappings(&mut tx, st.tenant_id, id, &values, &rbac::actor()).await?;
    let detail = json!({"values": values, "previous": g.mappings});
    finish(&st, tx, id, before, b.dry_run, "user_group.mapping", detail).await
}

/// `GET /api/v1/user-groups/{id}/policies`: the policies attached to it.
pub async fn get_policies(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<policy::GroupPolicies>> {
    unscoped()?;
    load(&st, id).await?;
    let mut conn = st.pool.acquire().await?;
    Ok(Json(policy::policies_of(&st, &mut conn, id).await?))
}

/// `PUT /api/v1/user-groups/{id}/policies`: replace the attached policies and sign them. A policy
/// other user groups have moves to the same version there too.
pub async fn put_policies(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<policy::Assign>,
) -> ApiResult<Json<SignedAssignments>> {
    unscoped()?;
    load(&st, id).await?;
    let mut tx = st.pool.begin().await?;
    let items = policy::check_assignments(&st, &mut tx, &b).await?;
    let out = sign(&st, &mut tx, id, &items, &rbac::actor()).await?;
    tx.commit().await?;
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct EffectiveQuery {
    platform: mdm_core::Platform,
}

/// Answer of `GET /api/v1/user-groups/{id}/effective-policy`.
#[derive(Serialize)]
pub struct UserGroupEffective {
    #[serde(flatten)]
    pub explained: crate::effective::Explained,
    /// The devices that get this group's policies, each measured against the merge of all its
    /// groups, not against this group's alone.
    pub devices: crate::effective::Holding,
}

/// `GET /api/v1/user-groups/{id}/effective-policy?platform=`: what the group's policies add up to
/// by themselves on one platform, and whether the devices it reaches hold what they should; each
/// device merges them with its own group's.
pub async fn effective(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<EffectiveQuery>,
) -> ApiResult<Json<UserGroupEffective>> {
    unscoped()?;
    load(&st, id).await?;
    let reached = db::holders(&st.pool, st.tenant_id, q.platform.as_str(), None, Some(id)).await?;
    Ok(Json(UserGroupEffective {
        explained: crate::effective::explain_groups(&st, &[id], q.platform).await?,
        devices: crate::effective::holding(&st, reached, q.platform).await?,
    }))
}

/// `GET /api/v1/identity-groups`: groups of the identity provider seen at people's sign-ins, to
/// pick from when mapping.
pub async fn identity_groups(State(st): State<AppState>) -> ApiResult<Json<Items<SeenGroup>>> {
    unscoped()?;
    Ok(Json(Items {
        items: db::seen_groups(&st.pool, st.tenant_id).await?,
    }))
}

/// `GET /api/v1/end-users/{id}/user-groups`: the user groups a person is in now.
pub async fn of_user(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Items<GroupRef>>> {
    Ok(Json(Items {
        items: db::of_user(&st.pool, st.tenant_id, id).await?,
    }))
}
