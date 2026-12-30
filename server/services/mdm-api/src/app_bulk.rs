// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Several catalog apps at once (docs/design/several-apps-at-once.md): the ticked rows of the
//! Apps page go into a policy, leave their policies, get another approval rule, or are deployed
//! urgently.
//!
//! Each request is one step for all its apps, so a policy gets one new signed version however many
//! apps were ticked. An app that can't be done doesn't stop the others: the answer has one result
//! for every app, with the reason. What takes apps away or skips a waiting time answers what it
//! would do first (`preview`), which the console shows before the person confirms.

use crate::app_discovery::{app_setting, free_id, is_for, refused, Refused};
use crate::app_updates::{approve_in, clean_reason, may_move_groups, payload_of, RolloutRequest};
use crate::AppState;
use axum::{extract::State, Json};
use chrono::Utc;
use mdm_core::app_choices::AppChoices;
use mdm_core::policy::Setting;
use mdm_db::{app_updates as db, apps, audit, groups, policies};
use mdm_feeds::{version, FeedKind};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

/// Most apps in one request.
const MAX_APPS: usize = 2000;
/// Most apps added to one policy in one request (a policy holds 500 settings).
const MAX_ADD: usize = 200;

fn check_count(n: usize, max: usize) -> ApiResult<()> {
    if n == 0 || n > max {
        return Err(ApiError::BadRequest(format!("1 to {max} apps")));
    }
    Ok(())
}

/// The reason to show for one app, or the error when it isn't about the app (the database is
/// gone, a right is missing): that ends the request.
fn reason_of(e: ApiError) -> ApiResult<String> {
    match e {
        ApiError::BadRequest(m) | ApiError::Conflict(m) => Ok(m),
        ApiError::NotFound => Ok("not found".into()),
        e => Err(e),
    }
}

async fn catalog(st: &AppState) -> ApiResult<HashMap<Uuid, apps::App>> {
    Ok(apps::list_apps(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|a| (a.id, a))
        .collect())
}

/// The feed each app is tracked from.
async fn sources(st: &AppState) -> ApiResult<HashMap<Uuid, db::Source>> {
    let mut out = HashMap::new();
    for s in db::sources(&st.pool, st.tenant_id).await? {
        out.entry(s.app_id).or_insert(s);
    }
    Ok(out)
}

// ---------- policies ----------

/// A policy as it is now: its newest version and what that holds.
struct Now {
    version: i64,
    settings: Vec<Setting>,
}

/// Read a policy to change it. Refused for policies the server keeps, and for those built on
/// others, whose settings the next refresh would write over.
async fn policy_now(st: &AppState, id: Uuid) -> ApiResult<Now> {
    let mut conn = st.pool.acquire().await?;
    crate::policy::refuse_managed(&mut conn, st, id).await?;
    let latest = policies::versions(&st.pool, st.tenant_id, id)
        .await?
        .into_iter()
        .next();
    let Some(v) = latest else {
        return Ok(Now {
            version: 0,
            settings: vec![],
        });
    };
    if mdm_db::policy_stacks::stack_of(&mut conn, st.tenant_id, id, v.version)
        .await?
        .is_some()
    {
        return Err(ApiError::Conflict(
            "this policy is built on others: change the apps in the policies it is built on".into(),
        ));
    }
    Ok(Now {
        version: v.version,
        settings: payload_of(&v.envelope)?.settings,
    })
}

/// A group with the policy.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyGroup {
    pub id: Uuid,
    pub name: String,
    pub devices: i64,
    /// It has the policy's newest version, so it moves along with `move_groups`. A group held on
    /// an older version stays there.
    pub moves: bool,
}

async fn groups_of(
    st: &AppState,
    policy: Uuid,
    newest: i64,
    counts: &HashMap<Uuid, i64>,
) -> ApiResult<Vec<PolicyGroup>> {
    Ok(policies::groups_with(&st.pool, st.tenant_id, policy)
        .await?
        .into_iter()
        .map(|(id, name, version)| PolicyGroup {
            id,
            name,
            devices: counts.get(&id).copied().unwrap_or(0),
            moves: version == newest,
        })
        .collect())
}

/// Sign `settings` (checked already) as the version after `base`, and give it to `move_to`.
async fn publish(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    policy: Uuid,
    base: i64,
    settings: Vec<Setting>,
    move_to: &[Uuid],
    actor: &str,
) -> ApiResult<i64> {
    let published = crate::policy::sign_settings(st, &mut *tx, policy, settings, actor).await?;
    // Someone else published since it was read: their change would be lost.
    if published.version != base + 1 {
        return Err(ApiError::Conflict(
            "the policy was changed at the same moment: try again".into(),
        ));
    }
    // The policy's draft takes the change along, so it can still be published.
    crate::policy_drafts::carry(st, &mut *tx, policy, published.version, actor).await?;
    for g in move_to {
        policies::lock_group(&mut *tx, st.tenant_id, *g).await?;
        let items: Vec<(Uuid, i64, i32)> = policies::assignments(&mut *tx, st.tenant_id, *g)
            .await?
            .into_iter()
            .map(|a| {
                let v = if a.policy_id == policy && a.version == base {
                    published.version
                } else {
                    a.version
                };
                (a.policy_id, v, a.priority)
            })
            .collect();
        crate::policy::sign_group_assignments(st, &mut *tx, *g, &items, actor).await?;
    }
    Ok(published.version)
}

/// Why several apps at once leave a Helm chart or container image out. These change something that
/// already runs, so each is decided for that app alone (owner, 20 Dec 2026): a chart can drop
/// values with a new version, and MyDM only watches images.
fn workload(src: &db::Source) -> Option<&'static str> {
    match FeedKind::parse(&src.feed_kind) {
        FeedKind::Helm => Some("a Helm chart: decide on the app's page"),
        FeedKind::Oci => Some("a container image: MyDM only watches it for new versions"),
        _ => None,
    }
}

// ---------- into a policy ----------

#[derive(Deserialize)]
pub struct AddItem {
    app_id: Uuid,
    /// How this app lands on devices; default the request's `mode`.
    #[serde(default)]
    mode: Option<String>,
    /// As the request's `leave_manual_copies`, for this app; default the request's.
    #[serde(default)]
    leave_manual_copies: Option<bool>,
    /// As the request's, for this app; what is left out is as in the request.
    #[serde(flatten)]
    choices: AppChoices,
}

/// Body of `POST /api/v1/apps/add-to-policy`.
#[derive(Deserialize)]
pub struct AddApps {
    policy_id: Uuid,
    apps: Vec<AddItem>,
    /// `install`, `upgrade`, `store` or `vm` as for one app.
    mode: String,
    /// Apps without an approved version wait and go in once one is approved, instead of failing.
    #[serde(default)]
    when_approved: bool,
    /// Also give the new version to the groups that have the policy's newest version now
    /// (`group.assign`).
    #[serde(default)]
    move_groups: bool,
    /// Apps tracked from a feed, `install` and `upgrade`: copies on devices that MyDM didn't
    /// install stay as they are.
    #[serde(default)]
    leave_manual_copies: bool,
    /// What happens with an older version, a newer version and an uninstalled copy; what is left
    /// out is the mode's default (docs/design/app-version-choices.md).
    #[serde(flatten)]
    choices: AppChoices,
}

/// What became of one app.
#[derive(Serialize)]
pub struct AddResult {
    app_id: Uuid,
    name: String,
    /// `added`, `waiting` (until a version is approved), `has` (it was in the policy already) or
    /// `failed` (`error` says why).
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    package_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    setting_id: Option<String>,
    /// Dependencies the app needs that no tracked app provides.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    missing_dependencies: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl AddResult {
    fn new(app_id: Uuid, name: &str, status: &'static str) -> AddResult {
        AddResult {
            app_id,
            name: name.to_string(),
            status,
            package_version: None,
            setting_id: None,
            missing_dependencies: vec![],
            error: None,
        }
    }

    fn failed(app_id: Uuid, name: &str, why: String) -> AddResult {
        AddResult {
            error: Some(why),
            ..AddResult::new(app_id, name, "failed")
        }
    }
}

/// Answer of `POST /api/v1/apps/add-to-policy`.
#[derive(Serialize)]
pub struct AddedApps {
    policy_id: Uuid,
    policy_name: String,
    /// The policy's new version; absent when no app went in now.
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<i64>,
    /// Groups that got the new version.
    groups_moved: usize,
    results: Vec<AddResult>,
}

/// `POST /api/v1/apps/add-to-policy`: put several catalog apps into a policy with one new signed
/// version. An app that can't go in is listed with the reason and the others go in all the same;
/// one without an approved version waits for it when `when_approved` is set.
pub async fn add(State(st): State<AppState>, Json(b): Json<AddApps>) -> ApiResult<Json<AddedApps>> {
    check_count(b.apps.len(), MAX_ADD)?;
    let actor = crate::rbac::actor();
    let policy = policies::get(&st.pool, st.tenant_id, b.policy_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let now = policy_now(&st, b.policy_id).await?;
    let (catalog, sources) = (catalog(&st).await?, sources(&st).await?);
    let index = crate::app_dependencies::Index::load(&st).await?;

    let mut settings = now.settings.clone();
    let mut results: Vec<AddResult> = vec![];
    // (place in `results`, setting) and (source, app, mode, leave_manual_copies, choices).
    let mut new: Vec<(usize, Setting)> = vec![];
    let mut wait: Vec<(Uuid, Uuid, String, bool, AppChoices)> = vec![];
    let mut seen = BTreeSet::new();
    for item in &b.apps {
        if !seen.insert(item.app_id) {
            continue;
        }
        let Some(app) = catalog.get(&item.app_id) else {
            results.push(AddResult::failed(item.app_id, "", "not found".into()));
            continue;
        };
        let mode = item.mode.as_deref().unwrap_or(&b.mode);
        let leave = item.leave_manual_copies.unwrap_or(b.leave_manual_copies);
        let choices = item.choices.or(&b.choices);
        let src = sources.get(&app.id);
        if let Some(why) = src.and_then(workload) {
            results.push(AddResult::failed(app.id, &app.name, why.into()));
            continue;
        }
        if let Some(src) = src {
            if !crate::apps::has_approved(&st, src.id).await? && b.when_approved {
                if let Err(e) =
                    crate::app_discovery::check_waiting(&src.feed_kind, mode, leave, &choices)
                {
                    results.push(AddResult::failed(app.id, &app.name, reason_of(e)?));
                    continue;
                }
                let id = app.id.to_string();
                results.push(if settings.iter().any(|s| is_for(s, &id, None)) {
                    AddResult::new(app.id, &app.name, "has")
                } else {
                    wait.push((src.id, app.id, mode.to_string(), leave, choices));
                    AddResult::new(app.id, &app.name, "waiting")
                });
                continue;
            }
        }
        let made = match src {
            Some(src) => {
                app_setting(&st, &index, src, mode, None, None, None, leave, &choices).await
            }
            None => crate::apps::uploaded_setting(&st, app, mode, &choices).await,
        };
        let mut made = match made {
            Ok(m) => m,
            Err(e) => {
                results.push(AddResult::failed(app.id, &app.name, reason_of(e)?));
                continue;
            }
        };
        match refused(&settings, app.id, &made.setting) {
            Some(Refused::Has) => {
                results.push(AddResult::new(app.id, &app.name, "has"));
                continue;
            }
            Some(why) => {
                results.push(AddResult::failed(app.id, &app.name, why.to_string()));
                continue;
            }
            None => {}
        }
        free_id(&settings, &mut made.setting);
        new.push((results.len(), made.setting.clone()));
        results.push(AddResult {
            package_version: Some(made.package_version),
            setting_id: Some(made.setting.id.clone()),
            missing_dependencies: made.missing,
            ..AddResult::new(app.id, &app.name, "added")
        });
        settings.push(made.setting);
    }

    let mut ready = None;
    if !new.is_empty() {
        let (checked, problems) = crate::policy::check_settings(&st, b.policy_id, settings).await?;
        ready = if problems.is_empty() {
            Some(checked)
        } else {
            without_bad(&st, &b, now.settings, new, &mut results).await?
        };
    }

    let mut out = AddedApps {
        policy_id: b.policy_id,
        policy_name: policy.name,
        version: None,
        groups_moved: 0,
        results,
    };
    if ready.is_none() && wait.is_empty() {
        return Ok(Json(out));
    }
    let mut tx = st.pool.begin().await?;
    if let Some(settings) = ready {
        let move_to: Vec<Uuid> = if b.move_groups {
            let l = groups_of(&st, b.policy_id, now.version, &HashMap::new()).await?;
            l.into_iter().filter(|g| g.moves).map(|g| g.id).collect()
        } else {
            vec![]
        };
        if !move_to.is_empty() {
            may_move_groups(&move_to)?;
        }
        let version = publish(
            &st,
            &mut tx,
            b.policy_id,
            now.version,
            settings,
            &move_to,
            &actor,
        )
        .await?;
        out.version = Some(version);
        out.groups_moved = move_to.len();
        for r in out.results.iter().filter(|r| r.status == "added") {
            audit::append(
                &mut tx,
                st.tenant_id,
                &actor,
                "app.add_to_policy",
                &format!("app:{}", r.app_id),
                json!({"policy_id": b.policy_id, "version": version, "setting_id": r.setting_id,
                       "package_version": r.package_version, "apps_in_request": b.apps.len(),
                       "groups_moved": out.groups_moved,
                       "missing_dependencies": r.missing_dependencies}),
            )
            .await?;
        }
    }
    for (source, app, mode, leave, choices) in &wait {
        db::queue_policy_add(
            &mut tx,
            st.tenant_id,
            *source,
            b.policy_id,
            mode,
            *leave,
            choices,
            &actor,
        )
        .await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "app.add_to_policy_queued",
            &format!("app:{app}"),
            json!({"policy_id": b.policy_id, "policy_name": out.policy_name, "mode": mode,
                   "leave_manual_copies": leave, "choices": choices, "waiting": true}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(out))
}

/// The apps together don't pass the checks of a publish: leave out the ones that don't pass on
/// their own. An error when the policy still has a problem.
async fn without_bad(
    st: &AppState,
    b: &AddApps,
    mut settings: Vec<Setting>,
    new: Vec<(usize, Setting)>,
    results: &mut [AddResult],
) -> ApiResult<Option<Vec<Setting>>> {
    let mut good = 0;
    for (i, s) in new {
        let (_, problems) = crate::policy::check_settings(st, b.policy_id, vec![s.clone()]).await?;
        match problems.into_iter().next() {
            None => {
                settings.push(s);
                good += 1;
            }
            Some(p) => {
                results[i] = AddResult::failed(results[i].app_id, &results[i].name, p);
            }
        }
    }
    if good == 0 {
        return Ok(None);
    }
    let (checked, problems) = crate::policy::check_settings(st, b.policy_id, settings).await?;
    match problems.into_iter().next() {
        None => Ok(Some(checked)),
        Some(p) => Err(ApiError::Conflict(format!(
            "the policy can't be published: {p}"
        ))),
    }
}

// ---------- out of policies ----------

/// Body of `POST /api/v1/apps/remove-from-policies`.
#[derive(Deserialize)]
pub struct RemoveApps {
    app_ids: Vec<Uuid>,
    /// Only these policies; default every policy whose newest version has one of the apps, or that
    /// one of them waits to go into.
    #[serde(default)]
    policy_ids: Option<Vec<Uuid>>,
    /// Also give the new versions to the groups that have a policy's newest version now
    /// (`group.assign`).
    #[serde(default)]
    move_groups: bool,
    /// Only say what would happen.
    #[serde(default)]
    preview: bool,
}

/// An app in a policy.
#[derive(Serialize)]
pub struct AppInPolicy {
    app_id: Uuid,
    name: String,
    /// The settings taken out.
    setting_ids: Vec<String>,
    /// Devices uninstall it, because its setting says so (`uninstall_on_removal`). Otherwise
    /// copies on devices stay, and MyDM no longer updates them through this policy.
    uninstalls: bool,
    /// It only waited to go into the policy: it no longer does.
    waiting: bool,
}

/// A policy the apps leave.
#[derive(Serialize)]
pub struct PolicyLeft {
    policy_id: Uuid,
    policy_name: String,
    apps: Vec<AppInPolicy>,
    groups: Vec<PolicyGroup>,
    /// The policy's new version; absent in a preview, and when apps only waited.
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<i64>,
    /// Groups that got the new version.
    groups_moved: usize,
    /// Why the policy can't be changed. The others are changed all the same.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// An app named in the request.
#[derive(Serialize)]
pub struct NamedApp {
    app_id: Uuid,
    name: String,
}

/// Answer of `POST /api/v1/apps/remove-from-policies`.
#[derive(Serialize)]
pub struct RemovedApps {
    policies: Vec<PolicyLeft>,
    /// Apps no policy has.
    in_no_policy: Vec<NamedApp>,
}

/// The settings that bring one of `apps`, by place, with the app. A setting that keeps a blocked
/// Android package away stays: taking it out would let the app back.
fn settings_of(settings: &[Setting], apps: &[&apps::App]) -> BTreeMap<usize, Uuid> {
    let mut out = BTreeMap::new();
    for a in apps {
        let id = a.id.to_string();
        let package = (a.platform == "android").then_some(a.identifier.as_str());
        for (i, s) in settings.iter().enumerate() {
            if s.value["installType"] != "BLOCKED" && is_for(s, &id, package) {
                out.insert(i, a.id);
            }
        }
    }
    out
}

/// `POST /api/v1/apps/remove-from-policies`: take several catalog apps out of the policies that
/// have them, with one new signed version for each policy, and stop those that wait to go in.
/// `preview` says which policies, groups and devices that concerns and what happens to installed
/// copies, and changes nothing.
pub async fn remove(
    State(st): State<AppState>,
    Json(b): Json<RemoveApps>,
) -> ApiResult<Json<RemovedApps>> {
    check_count(b.app_ids.len(), MAX_APPS)?;
    let actor = crate::rbac::actor();
    let catalog = catalog(&st).await?;
    let mut ids: Vec<Uuid> = b.app_ids.clone();
    ids.sort();
    ids.dedup();
    let named: Vec<&apps::App> = ids.iter().filter_map(|i| catalog.get(i)).collect();
    if named.len() != ids.len() {
        return Err(ApiError::NotFound);
    }
    let wanted = |p: &Uuid| b.policy_ids.as_ref().is_none_or(|l| l.contains(p));
    let of_source: HashMap<Uuid, Uuid> = db::all_sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|s| (s.id, s.app_id))
        .collect();
    let mut waiting: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for w in db::policy_adds(&st.pool, st.tenant_id, None).await? {
        if let Some(app) = of_source.get(&w.source_id).filter(|a| ids.contains(a)) {
            if wanted(&w.policy_id) {
                waiting.entry(w.policy_id).or_default().insert(*app);
            }
        }
    }
    let counts = groups::device_counts(&st.pool, st.tenant_id).await?;
    let mut has: BTreeSet<Uuid> = waiting.values().flatten().copied().collect();
    let mut concerned: BTreeSet<Uuid> = waiting.keys().copied().collect();
    for (id, _, _, envelope) in policies::latest_envelopes(&st.pool, st.tenant_id).await? {
        let Ok(p) = payload_of(&envelope) else {
            continue;
        };
        let here = settings_of(&p.settings, &named);
        if !here.is_empty() && wanted(&id) {
            has.extend(here.values());
            concerned.insert(id);
        }
    }
    let mut left = vec![];
    for id in concerned {
        let Some(policy) = policies::get(&st.pool, st.tenant_id, id).await? else {
            continue;
        };
        let mut p = PolicyLeft {
            policy_id: id,
            policy_name: policy.name,
            apps: vec![],
            groups: vec![],
            version: None,
            groups_moved: 0,
            error: None,
        };
        let waits = waiting.get(&id).cloned().unwrap_or_default();
        if let Err(e) = leave(&st, &b, &named, &waits, &counts, &mut p, &actor).await {
            p.error = Some(reason_of(e)?);
        }
        left.push(p);
    }
    left.sort_by_key(|p| p.policy_name.to_lowercase());
    Ok(Json(RemovedApps {
        policies: left,
        in_no_policy: named
            .iter()
            .filter(|a| !has.contains(&a.id))
            .map(|a| NamedApp {
                app_id: a.id,
                name: a.name.clone(),
            })
            .collect(),
    }))
}

/// Take the apps out of one policy, or say what that would do.
async fn leave(
    st: &AppState,
    b: &RemoveApps,
    named: &[&apps::App],
    waits: &BTreeSet<Uuid>,
    counts: &HashMap<Uuid, i64>,
    out: &mut PolicyLeft,
    actor: &str,
) -> ApiResult<()> {
    let latest = policies::versions(&st.pool, st.tenant_id, out.policy_id)
        .await?
        .into_iter()
        .next();
    let held = match &latest {
        Some(v) => payload_of(&v.envelope)?.settings,
        None => vec![],
    };
    let gone = settings_of(&held, named);
    for a in named {
        let mine: Vec<&Setting> = gone
            .iter()
            .filter(|(_, app)| **app == a.id)
            .map(|(i, _)| &held[*i])
            .collect();
        if mine.is_empty() && !waits.contains(&a.id) {
            continue;
        }
        out.apps.push(AppInPolicy {
            app_id: a.id,
            name: a.name.clone(),
            setting_ids: mine.iter().map(|s| s.id.clone()).collect(),
            uninstalls: mine.iter().any(|s| s.value["uninstall_on_removal"] == true),
            waiting: mine.is_empty(),
        });
    }
    let mut next = None;
    if !gone.is_empty() {
        let newest = latest.map_or(0, |v| v.version);
        out.groups = groups_of(st, out.policy_id, newest, counts).await?;
        // After the lists, so a preview shows them beside the reason.
        let now = policy_now(st, out.policy_id).await?;
        if now.version != newest {
            return Err(ApiError::Conflict(
                "the policy was changed at the same moment: try again".into(),
            ));
        }
        let rest: Vec<Setting> = now
            .settings
            .into_iter()
            .enumerate()
            .filter(|(i, _)| !gone.contains_key(i))
            .map(|(_, s)| s)
            .collect();
        let (rest, problems) = crate::policy::check_settings(st, out.policy_id, rest).await?;
        if let Some(p) = problems.into_iter().next() {
            return Err(ApiError::Conflict(format!(
                "the policy can't be published without the apps: {p}"
            )));
        }
        next = Some((newest, rest));
    }
    if b.preview {
        return Ok(());
    }
    let mut tx = st.pool.begin().await?;
    let mut moved = 0;
    let mut version = None;
    if let Some((newest, rest)) = next {
        let move_to: Vec<Uuid> = out
            .groups
            .iter()
            .filter(|g| b.move_groups && g.moves)
            .map(|g| g.id)
            .collect();
        if !move_to.is_empty() {
            may_move_groups(&move_to)?;
        }
        version = Some(publish(st, &mut tx, out.policy_id, newest, rest, &move_to, actor).await?);
        moved = move_to.len();
    }
    for id in waits {
        db::cancel_policy_add(&mut tx, st.tenant_id, *id, out.policy_id).await?;
    }
    for a in &out.apps {
        audit::append(
            &mut tx,
            st.tenant_id,
            actor,
            if a.waiting {
                "app.add_to_policy_cancelled"
            } else {
                "app.remove_from_policy"
            },
            &format!("app:{}", a.app_id),
            json!({"policy_id": out.policy_id, "version": version, "setting_ids": a.setting_ids,
                   "uninstalls": a.uninstalls, "groups_moved": moved,
                   "apps_in_request": named.len()}),
        )
        .await?;
    }
    tx.commit().await?;
    out.version = version;
    out.groups_moved = moved;
    Ok(())
}

// ---------- approval rule ----------

/// Body of `POST /api/v1/apps/approval-rule`.
#[derive(Deserialize)]
pub struct RuleForApps {
    app_ids: Vec<Uuid>,
    /// `default` (follow the server setting), `manual`, `after_quarantine` (automatic once the
    /// waiting time is over) or `immediate` (automatic without a waiting time).
    rule: String,
}

/// What became of one app.
#[derive(Serialize)]
pub struct RuleResult {
    app_id: Uuid,
    name: String,
    /// `changed`, `same` (it had the rule) or `failed` (`error` says why).
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Answer of `POST /api/v1/apps/approval-rule`.
#[derive(Serialize)]
pub struct RuledApps {
    results: Vec<RuleResult>,
}

/// What a rule means for one app: the approval, whether it follows the server setting, and the
/// waiting times to write (`None` keeps the app's own).
#[derive(Debug, PartialEq)]
struct Rule {
    approval: String,
    follows: bool,
    days: Option<i32>,
    hours: Option<i32>,
}

/// `days` and `hours` are the app's waiting times now; `usual` is the server's approval setting
/// and its waiting times.
fn rule_for(rule: &str, days: i32, hours: i32, usual: (&str, i32, i32)) -> Option<Rule> {
    let of = |approval: &str, follows, days, hours| Rule {
        approval: approval.to_string(),
        follows,
        days,
        hours,
    };
    // An app that had no waiting time gets the server's back, or a rule called "after the
    // quarantine" would approve at once.
    let (d, h) = if days == 0 {
        (Some(usual.1), Some(hours.max(usual.2)))
    } else {
        (None, None)
    };
    Some(match rule {
        "default" => of(usual.0, true, d, h),
        "manual" => of("manual", false, None, None),
        "after_quarantine" => of("automatic", false, d, h),
        "immediate" => of("automatic", false, Some(0), Some(0)),
        _ => return None,
    })
}

/// `POST /api/v1/apps/approval-rule`: give several tracked apps the same rule for approving new
/// versions. `immediate` approves a version as soon as it is downloaded, converted and scanned; a
/// version that needs review or that the malware scan stopped still waits for a person.
pub async fn approval_rule(
    State(st): State<AppState>,
    Json(b): Json<RuleForApps>,
) -> ApiResult<Json<RuledApps>> {
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "tracked apps are for every group: not for a caller scoped to some groups",
        });
    }
    check_count(b.app_ids.len(), MAX_APPS)?;
    let actor = crate::rbac::actor();
    let server = st.settings.get(&st.pool, st.tenant_id).await?;
    let approval = server.str("updates.approval");
    let usual = (
        approval.as_str(),
        server.int("updates.quarantine_days") as i32,
        server.int("updates.min_watch_hours") as i32,
    );
    let (catalog, sources) = (catalog(&st).await?, sources(&st).await?);
    let mut results = vec![];
    let mut changed = vec![];
    let mut seen = BTreeSet::new();
    let mut tx = st.pool.begin().await?;
    for id in &b.app_ids {
        if !seen.insert(*id) {
            continue;
        }
        let name = catalog.get(id).map_or("", |a| a.name.as_str()).to_string();
        let mut push = |status, error: Option<&str>| {
            results.push(RuleResult {
                app_id: *id,
                name: name.clone(),
                status,
                error: error.map(String::from),
            })
        };
        let Some(src) = sources.get(id) else {
            push(
                "failed",
                Some("not tracked from a feed, so it gets no new versions to approve"),
            );
            continue;
        };
        if src.prefs["driver"] == true {
            push(
                "failed",
                Some("tracked as a driver: drivers are approved on the Driver updates page"),
            );
            continue;
        }
        // By hand is what they start with, so going back to it is always fine.
        if let Some(why) = workload(src).filter(|_| b.rule != "manual") {
            push("failed", Some(why));
            continue;
        }
        let r = rule_for(&b.rule, src.quarantine_days, src.min_watch_hours, usual).ok_or_else(
            || {
                ApiError::BadRequest(
                    "rule is default, manual, after_quarantine or immediate".into(),
                )
            },
        )?;
        let same = src.approval == r.approval
            && src.approval_follows == r.follows
            && r.days.is_none_or(|d| d == src.quarantine_days)
            && r.hours.is_none_or(|h| h == src.min_watch_hours);
        if same {
            push("same", None);
            continue;
        }
        db::update_source(
            &mut tx,
            st.tenant_id,
            src.id,
            Some(&r.approval),
            r.days,
            r.hours,
            None,
            None,
            false,
        )
        .await?;
        db::set_approval_follows(&mut tx, st.tenant_id, src.id, r.follows).await?;
        changed.push((src.id, r));
        push("changed", None);
    }
    for (id, r) in &changed {
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "app_source.update",
            &format!("app_source:{id}"),
            json!({"rule": b.rule, "approval": r.approval, "follows_setting": r.follows,
                   "quarantine_days": r.days, "min_watch_hours": r.hours,
                   "apps_in_request": b.app_ids.len()}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(RuledApps { results }))
}

// ---------- urgent deployment ----------

#[derive(Deserialize)]
pub struct UrgentItem {
    app_id: Uuid,
    /// The version the preview named. Default the newest that can go out.
    #[serde(default)]
    version: Option<String>,
}

/// Body of `POST /api/v1/apps/urgent`.
#[derive(Deserialize)]
pub struct UrgentApps {
    apps: Vec<UrgentItem>,
    /// Why it can't wait (required unless `preview`).
    #[serde(default)]
    reason: Option<String>,
    /// Only say what would happen.
    #[serde(default)]
    preview: bool,
}

/// A group that gets the version now.
#[derive(Serialize)]
pub struct UrgentGroup {
    id: Uuid,
    name: String,
    devices: i64,
    /// The version its policy has now.
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
}

/// What became of one app (in a preview: what would).
#[derive(Serialize)]
pub struct UrgentResult {
    app_id: Uuid,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    /// `deployed` (a preview: would be), `current` (every group has it) or `failed` (`error` says
    /// why).
    status: &'static str,
    /// The version was still in its waiting time or not approved.
    approves: bool,
    /// Its waiting time isn't over.
    in_quarantine: bool,
    groups: Vec<UrgentGroup>,
    /// Groups pinned to a version: they stay on it.
    pinned: Vec<UrgentGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Answer of `POST /api/v1/apps/urgent`.
#[derive(Serialize)]
pub struct UrgentAnswer {
    results: Vec<UrgentResult>,
    /// Devices in all the groups that move, each counted once.
    devices: i64,
}

/// The version of an app to deploy: the one named, or the newest. One that needs review or that
/// has no package is for the app's own page, where the reason stands beside it.
fn urgent_version<'a>(
    versions: &'a [db::Upstream],
    source: Uuid,
    named: Option<&str>,
) -> Result<&'a db::Upstream, String> {
    let mut mine: Vec<&db::Upstream> = versions.iter().filter(|v| v.source_id == source).collect();
    mine.sort_by(|a, b| version::compare(&b.version, &a.version));
    let v = match named {
        Some(n) => mine
            .into_iter()
            .find(|v| v.version == n)
            .ok_or_else(|| format!("version {n} can't be deployed any more"))?,
        None => mine
            .into_iter()
            .next()
            .ok_or_else(|| "there is no version to deploy".to_string())?,
    };
    if v.status == "needs_review" {
        return Err(format!(
            "version {} needs review: decide on the app's page",
            v.version
        ));
    }
    if v.setting.is_none() || v.sha256.is_none() {
        return Err(format!("version {} isn't downloaded yet", v.version));
    }
    Ok(v)
}

/// `POST /api/v1/apps/urgent`: deploy the newest version of several tracked apps now. Approves the
/// versions, whatever is left of their waiting time, and moves every group whose policy has an
/// older one, past extra days and deployment phases. Pinned groups stay. The approval rules of the
/// apps don't change. `preview` names the versions, groups and devices, and changes nothing.
pub async fn urgent(
    State(st): State<AppState>,
    Json(b): Json<UrgentApps>,
) -> ApiResult<Json<UrgentAnswer>> {
    check_count(b.apps.len(), MAX_APPS)?;
    if !crate::rbac::grants("app.update.approve") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "an urgent deployment approves and rolls out: needs app.update.approve and policy.publish",
        });
    }
    let reason = clean_reason(b.reason.clone())?;
    if reason.is_none() && !b.preview {
        return Err(ApiError::BadRequest(
            "reason: say why this can't wait".into(),
        ));
    }
    let actor = crate::rbac::actor();
    let (catalog, sources) = (catalog(&st).await?, sources(&st).await?);
    let versions = db::open_and_approved(&st.pool, st.tenant_id).await?;
    let states = crate::app_updates::group_states(&st).await?;
    let counts = groups::device_counts(&st.pool, st.tenant_id).await?;
    let mut results: Vec<UrgentResult> = vec![];
    let mut plan: Vec<(usize, Uuid, String)> = vec![];
    let mut seen = BTreeSet::new();
    for item in &b.apps {
        if !seen.insert(item.app_id) {
            continue;
        }
        let mut r = UrgentResult {
            app_id: item.app_id,
            name: catalog
                .get(&item.app_id)
                .map_or(String::new(), |a| a.name.clone()),
            version: None,
            status: "failed",
            approves: false,
            in_quarantine: false,
            groups: vec![],
            pinned: vec![],
            error: None,
        };
        let found = sources
            .get(&item.app_id)
            .ok_or_else(|| "not tracked from a feed".to_string())
            .and_then(|s| match workload(s) {
                Some(why) => Err(why.to_string()),
                None => Ok(s),
            })
            .and_then(|s| {
                urgent_version(&versions, s.id, item.version.as_deref()).map(|v| (s.id, v))
            });
        let (source, v) = match found {
            Ok(x) => x,
            Err(why) => {
                r.error = Some(why);
                results.push(r);
                continue;
            }
        };
        r.version = Some(v.version.clone());
        r.approves = v.status != "approved";
        r.in_quarantine = v.status == "quarantined";
        for (_, s) in states.iter().filter(|(id, _)| *id == source) {
            let older = s
                .current_version
                .as_deref()
                .is_none_or(|c| version::compare(&v.version, c).is_gt());
            // One group can have the app in two policies.
            if !older || r.groups.iter().chain(&r.pinned).any(|g| g.id == s.group_id) {
                continue;
            }
            let g = UrgentGroup {
                id: s.group_id,
                name: s.group_name.clone(),
                devices: counts.get(&s.group_id).copied().unwrap_or(0),
                from: s.current_version.clone(),
            };
            if s.pinned_version.is_some() {
                r.pinned.push(g);
            } else {
                r.groups.push(g);
            }
        }
        if r.groups.is_empty() && !r.approves {
            r.status = "current";
        } else {
            r.status = "deployed";
            plan.push((results.len(), source, v.version.clone()));
        }
        results.push(r);
    }
    let moving: BTreeSet<Uuid> = results
        .iter()
        .flat_map(|r| r.groups.iter().map(|g| g.id))
        .collect();
    may_move_groups(&moving.iter().copied().collect::<Vec<_>>())?;
    if !b.preview {
        deploy(
            &st,
            &plan,
            &mut results,
            &reason.unwrap_or_default(),
            &actor,
        )
        .await?;
    }
    let reached: BTreeMap<Uuid, i64> = results
        .iter()
        .filter(|r| r.status == "deployed")
        .flat_map(|r| r.groups.iter().map(|g| (g.id, g.devices)))
        .collect();
    Ok(Json(UrgentAnswer {
        results,
        devices: reached.values().sum(),
    }))
}

/// Approve the planned versions, then move the groups in one rollout, so each policy gets one new
/// version. When one app can't be rolled out, the others are, each on its own.
async fn deploy(
    st: &AppState,
    plan: &[(usize, Uuid, String)],
    results: &mut [UrgentResult],
    reason: &str,
    actor: &str,
) -> ApiResult<()> {
    let failed = |r: &mut UrgentResult, e: ApiError| -> ApiResult<()> {
        r.status = "failed";
        r.error = Some(reason_of(e)?);
        Ok(())
    };
    let mut asked: Vec<(usize, Uuid, RolloutRequest)> = vec![];
    let mut tx = st.pool.begin().await?;
    for (i, source, ver) in plan {
        let r = &mut results[*i];
        let why = format!("urgent: {reason}");
        if let Err(e) = approve_in(st, &mut tx, *source, ver, Some(&why)).await {
            failed(r, e)?;
            continue;
        }
        audit::append(
            &mut tx,
            st.tenant_id,
            actor,
            "app_update.urgent",
            &format!("app_source:{source}"),
            json!({"version": ver, "reason": reason, "apps_in_request": plan.len(),
                   "skipped_pinned": r.pinned.iter().map(|g| g.id).collect::<Vec<_>>()}),
        )
        .await?;
        if !r.groups.is_empty() {
            let req = RolloutRequest {
                group_ids: r.groups.iter().map(|g| g.id).collect(),
                version: Some(ver.clone()),
                components_only: false,
            };
            asked.push((*i, *source, req));
        }
    }
    tx.commit().await?;
    let all: Vec<(Uuid, &RolloutRequest)> = asked.iter().map(|(_, s, r)| (*s, r)).collect();
    if !all.is_empty() {
        match crate::app_updates::rollout(st, Utc::now(), Some(&all), actor).await {
            Ok(_) => {}
            Err(ApiError::BadRequest(_) | ApiError::Conflict(_)) => {
                for (i, source, req) in &asked {
                    let one = [(*source, req)];
                    if let Err(e) =
                        crate::app_updates::rollout(st, Utc::now(), Some(&one), actor).await
                    {
                        failed(&mut results[*i], e)?;
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
    crate::app_templates::offer_approved(st).await?;
    crate::apps::add_waiting(st).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn rule(approval: &str, follows: bool, days: Option<i32>, hours: Option<i32>) -> Option<Rule> {
        Some(Rule {
            approval: approval.into(),
            follows,
            days,
            hours,
        })
    }

    #[test]
    fn only_immediate_takes_the_waiting_time_away() {
        let usual = ("manual", 7, 24);
        assert_eq!(
            rule_for("after_quarantine", 14, 48, usual),
            rule("automatic", false, None, None)
        );
        assert_eq!(
            rule_for("default", 14, 48, usual),
            rule("manual", true, None, None)
        );
        assert_eq!(
            rule_for("manual", 0, 0, usual),
            rule("manual", false, None, None)
        );
        assert_eq!(
            rule_for("immediate", 14, 48, usual),
            rule("automatic", false, Some(0), Some(0))
        );
        assert_eq!(rule_for("now", 14, 48, usual), None);
    }

    #[test]
    fn leaving_immediate_brings_the_waiting_time_back() {
        let usual = ("automatic", 7, 24);
        for r in ["after_quarantine", "default"] {
            assert_eq!(
                rule_for(r, 0, 0, usual),
                rule("automatic", r == "default", Some(7), Some(24)),
                "{r}"
            );
        }
        // A longer watch of the app's own stays.
        assert_eq!(
            rule_for("after_quarantine", 0, 72, usual),
            rule("automatic", false, Some(7), Some(72))
        );
    }

    #[test]
    fn a_blocked_android_app_stays_blocked() {
        let a = app("android", "org.example.app");
        let s = |t: &str, v: Value| Setting {
            setting_type: t.into(),
            id: "x".into(),
            platforms: vec![],
            scope: Default::default(),
            value: v,
        };
        let held = [
            s(
                "android.applications@1",
                json!({"packageName": "org.example.app", "installType": "BLOCKED"}),
            ),
            s(
                "android.applications@1",
                json!({"packageName": "org.example.app", "installType": "AVAILABLE"}),
            ),
            s("desktop.store_app@1", json!({"mdm": {"app_id": a.id}})),
            s(
                "desktop.store_app@1",
                json!({"mdm": {"app_id": Uuid::now_v7()}}),
            ),
        ];
        let l: Vec<usize> = settings_of(&held, &[&a]).into_keys().collect();
        assert_eq!(l, [1, 2]);
    }

    fn app(platform: &str, identifier: &str) -> apps::App {
        apps::App {
            id: Uuid::now_v7(),
            platform: platform.into(),
            identifier: identifier.into(),
            name: "App".into(),
            description: None,
            borrowed_description: None,
            borrowed_from: None,
            created_at: Utc::now(),
            latest_version_code: None,
            icon_sha256: None,
            substitute_icon: None,
            category: None,
            publisher: None,
            details_edited_by: None,
            details_edited_at: None,
            family: None,
            untracked_at: None,
        }
    }
}
