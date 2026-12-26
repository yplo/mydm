// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Block and unblock a catalog app from the Apps page (docs/design/app-lifecycle-and-internal-app-store.md,
//! "Console flow"). Blocking puts the app on a block list of its platform (the one named, else the
//! first block list, else a new `Blocked apps (<platform>)` list), publishes the list when it held
//! no other unpublished change, and moves every policy whose app control setting uses the list to
//! the new list version: the policy gets its next version and the groups that had its newest
//! version get the new one. Unblocking removes the app's entries from every block list the same
//! way. Which entries block an app: those linked to one of its feeds, or whose rule names it
//! (Linux and Android package, Windows publisher rule whose product is the app's name).

use crate::app_control::{publish_in, unscoped};
use crate::rbac::actor;
use crate::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use mdm_core::app_control::{refuse_block_rule, Rule, RuleKind, ANDROID_SETTING, DESKTOP_SETTING};
use mdm_db::app_updates::Source;
use mdm_db::apps::App;
use mdm_db::{app_control as db, audit, policies};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use uuid::Uuid;

/// Changing a block list needs `app_control.manage` beside the route's `policy.publish`.
fn may_block() -> ApiResult<()> {
    unscoped()?;
    if !crate::rbac::grants("app_control.manage") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "blocking an app changes an app list, which needs app_control.manage",
        });
    }
    Ok(())
}

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::BadRequest(m.into())
}

/// The package an app has on devices: a tracked app's feed package, a Play app's without its
/// catalog prefix, else the identifier.
pub(crate) fn package_name(app: &App, sources: &[&Source]) -> String {
    match sources.first() {
        Some(s) => s.package_id.clone(),
        None => app
            .identifier
            .strip_prefix(crate::play::PREFIX)
            .unwrap_or(&app.identifier)
            .to_string(),
    }
}

/// Whether a list entry blocks this app.
pub(crate) fn blocks(e: &db::EntryRow, app: &App, sources: &[&Source]) -> bool {
    if e.action != "block" {
        return false;
    }
    if e.app_source_id
        .is_some_and(|id| sources.iter().any(|s| s.id == id))
    {
        return true;
    }
    std::iter::once(&e.rule.0)
        .chain(e.links.0.iter())
        .any(|r| names_app(r, app, sources))
}

pub(crate) fn names_app(r: &Rule, app: &App, sources: &[&Source]) -> bool {
    match (app.platform.as_str(), &r.kind) {
        ("linux", RuleKind::Package) | ("android", RuleKind::AndroidPackage) => {
            r.package.as_deref() == Some(package_name(app, sources).as_str())
        }
        ("windows", RuleKind::Publisher) => r.product.as_deref().is_some_and(|p| {
            let (p, n) = (p.to_lowercase(), app.name.to_lowercase());
            p == n || p.starts_with(&format!("{n} "))
        }),
        _ => false,
    }
}

/// The rule that blocks the app on its devices.
async fn rule_for(st: &AppState, app: &App, sources: &[&Source]) -> ApiResult<Rule> {
    Ok(match app.platform.as_str() {
        "linux" => Rule::package(&package_name(app, sources), None),
        "android" => Rule {
            kind: RuleKind::AndroidPackage,
            ..Rule::package(&package_name(app, sources), None)
        },
        "windows" => {
            let (name, publisher) =
                mdm_db::app_discovery::windows_identity_by_name(&st.pool, st.tenant_id, &app.name)
                    .await?
                    .ok_or_else(|| {
                        bad("no PC reports this app yet, so its publisher is unknown: block it under Apps, App control, by file hash or from training")
                    })?;
            Rule::publisher(&publisher, Some(&name))
        }
        _ => return Err(bad("apps of this platform can't be blocked")),
    })
}

pub(crate) async fn app_and_sources(st: &AppState, id: Uuid) -> ApiResult<(App, Vec<Source>)> {
    let app = mdm_db::apps::get_app(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    // Entries made while the app was tracked still block it.
    let sources = mdm_db::app_updates::all_sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|s| s.app_id == id)
        .collect();
    Ok((app, sources))
}

/// The block lists of a platform with their draft entries.
pub(crate) async fn block_lists(
    st: &AppState,
    platform: Option<&str>,
) -> ApiResult<Vec<(db::AppList, Vec<db::EntryRow>)>> {
    let mut out = vec![];
    let mut conn = st.pool.acquire().await?;
    for l in db::lists(&mut *conn, st.tenant_id, platform).await? {
        if l.kind == "block" {
            let entries = db::entries(&mut conn, l.id).await?;
            out.push((l, entries));
        }
    }
    Ok(out)
}

/// A block list that has the app.
#[derive(Serialize)]
pub struct BlockedBy {
    list_id: Uuid,
    list_name: String,
    entry_id: String,
    /// The list's published version is its newest content.
    published: bool,
}

/// For `GET /api/v1/apps`: the block lists each app is on (`{list_id, list_name, entry_id}`).
pub async fn blocked_by_app(
    st: &AppState,
    catalog: &[App],
    sources: &[Source],
) -> ApiResult<HashMap<Uuid, Vec<BlockedBy>>> {
    let lists = block_lists(st, None).await?;
    let mut out: HashMap<Uuid, Vec<BlockedBy>> = HashMap::new();
    for app in catalog {
        let src: Vec<&Source> = sources.iter().filter(|s| s.app_id == app.id).collect();
        for (l, entries) in &lists {
            if l.platform != app.platform {
                continue;
            }
            for e in entries.iter().filter(|e| blocks(e, app, &src)) {
                out.entry(app.id).or_default().push(BlockedBy {
                    list_id: l.id,
                    list_name: l.name.clone(),
                    entry_id: e.id.clone(),
                    published: !l.unpublished,
                });
            }
        }
    }
    Ok(out)
}

/// A policy that was published again to carry a changed list, and moved on its groups.
#[derive(Serialize)]
pub struct MovedPolicy {
    pub id: Uuid,
    pub name: String,
    /// The version it was published as.
    pub version: i64,
    /// How many groups were moved to it.
    pub groups: usize,
}

/// A list that changed, and the policies that now carry it.
#[derive(Serialize)]
pub struct ListChange {
    pub list_id: Uuid,
    pub list_name: String,
    /// Whether the list was published; a list with other unpublished changes keeps this one in
    /// its draft.
    pub published: bool,
    pub policies: Vec<MovedPolicy>,
}

/// Lists that changed.
#[derive(Serialize)]
pub struct ListChanges {
    pub lists: Vec<ListChange>,
}

/// Answer of `POST /api/v1/apps/{id}/block`.
#[derive(Serialize)]
pub struct Blocked {
    pub list_id: Uuid,
    pub list_name: String,
    /// The block entry made.
    pub entry_id: String,
    pub published: bool,
    pub policies: Vec<MovedPolicy>,
}

/// Publish the list's next version, then move every policy whose newest version uses the list to
/// a version with the new list version, and the groups on that policy's newest version with it.
/// Returns the policies moved.
pub(crate) async fn publish_and_move(
    st: &AppState,
    list_id: Uuid,
    note: &str,
) -> ApiResult<Vec<MovedPolicy>> {
    let me = actor();
    let mut tx = st.pool.begin().await?;
    publish_in(st, &mut tx, list_id, Some(note), &me).await?;
    tx.commit().await?;
    let id = list_id.to_string();
    let mut moved = vec![];
    for (policy_id, name, version, envelope) in
        policies::latest_envelopes(&st.pool, st.tenant_id).await?
    {
        let mut payload = crate::app_updates::payload_of(&envelope)?;
        let mut uses = false;
        for s in payload.settings.iter_mut() {
            if s.setting_type != DESKTOP_SETTING && s.setting_type != ANDROID_SETTING {
                continue;
            }
            if let Some(lists) = s.value.get_mut("lists").and_then(Value::as_array_mut) {
                for r in lists.iter_mut() {
                    if r.get("id").and_then(Value::as_str) == Some(id.as_str()) {
                        if let Some(o) = r.as_object_mut() {
                            o.remove("version");
                        }
                        uses = true;
                    }
                }
            }
        }
        if !uses {
            continue;
        }
        let mut tx = st.pool.begin().await?;
        let groups = policies::groups_on_version(&mut tx, st.tenant_id, policy_id, version).await?;
        crate::app_updates::may_move_groups(&groups)?;
        let published =
            crate::policy::sign_policy_version(st, &mut tx, policy_id, payload.settings, &me)
                .await?;
        for g in &groups {
            let items: Vec<(Uuid, i64, i32)> = policies::assignments(&mut tx, st.tenant_id, *g)
                .await?
                .into_iter()
                .map(|a| {
                    let v = if a.policy_id == policy_id {
                        published.version
                    } else {
                        a.version
                    };
                    (a.policy_id, v, a.priority)
                })
                .collect();
            crate::policy::sign_group_assignments(st, &mut tx, *g, &items, &me).await?;
        }
        tx.commit().await?;
        moved.push(MovedPolicy {
            id: policy_id,
            name,
            version: published.version,
            groups: groups.len(),
        });
    }
    Ok(moved)
}

#[derive(Deserialize, Default)]
pub struct BlockBody {
    /// The block list to use; default the platform's first block list, or a new one.
    #[serde(default)]
    list_id: Option<Uuid>,
}

/// `POST /api/v1/apps/{id}/block`: put the app on a block list and bring the policies that use
/// the list up to date. `published` is false when the list held other unpublished changes: the
/// entry then waits in the draft until the list is published under App control.
pub async fn block_app(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<BlockBody>>,
) -> ApiResult<(StatusCode, Json<Blocked>)> {
    may_block()?;
    let b = body.map(|Json(b)| b).unwrap_or_default();
    let (app, sources) = app_and_sources(&st, id).await?;
    let sources: Vec<&Source> = sources.iter().collect();
    let rule = rule_for(&st, &app, &sources).await?;
    if let Some(why) = refuse_block_rule(&rule) {
        return Err(bad(format!("{} {why}", app.name)));
    }
    rule.validate(false).map_err(bad)?;
    let lists = block_lists(&st, Some(&app.platform)).await?;
    if let Some((l, _)) = lists
        .iter()
        .find(|(_, es)| es.iter().any(|e| blocks(e, &app, &sources)))
    {
        return Err(ApiError::Conflict(format!(
            "{} is blocked already, on the list {}",
            app.name, l.name
        )));
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let (list, had_draft) = match b.list_id {
        Some(lid) => {
            let (l, _) = lists
                .into_iter()
                .find(|(l, _)| l.id == lid)
                .ok_or_else(|| bad("no block list of this app's platform with that id"))?;
            let draft = l.unpublished && l.version.is_some();
            (l, draft)
        }
        None => match lists.into_iter().next() {
            Some((l, _)) => {
                let draft = l.unpublished && l.version.is_some();
                (l, draft)
            }
            None => {
                let name = format!(
                    "Blocked apps ({})",
                    match app.platform.as_str() {
                        "windows" => "Windows",
                        "linux" => "Linux",
                        _ => "Android",
                    }
                );
                let l = db::create_list(
                    &mut tx,
                    st.tenant_id,
                    &name,
                    &app.platform,
                    "block",
                    Some("Apps blocked from the app catalog."),
                    &me,
                )
                .await
                .map_err(|e| match e {
                    sqlx::Error::Database(d) if d.is_unique_violation() => ApiError::Conflict(
                        format!("a list named {name} exists: pick it as the block list"),
                    ),
                    e => e.into(),
                })?;
                (l, false)
            }
        },
    };
    let (entry_id, _) = db::add_entry(
        &mut tx,
        list.id,
        db::NewEntry {
            name: &app.name,
            action: "block",
            rule: &rule,
            app_key: None,
            notify_on_use: false,
            notify_on_block: true,
            source: "catalog",
            app_source_id: sources.first().map(|s| s.id),
        },
        &me,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app.block",
        &format!("app:{id}"),
        json!({"list_id": list.id, "entry": entry_id, "match": rule}),
    )
    .await?;
    tx.commit().await?;
    let policies = if had_draft {
        vec![]
    } else {
        publish_and_move(&st, list.id, &format!("Blocked {}", app.name)).await?
    };
    Ok((
        StatusCode::CREATED,
        Json(Blocked {
            list_id: list.id,
            list_name: list.name,
            entry_id,
            published: !had_draft,
            policies,
        }),
    ))
}

/// `DELETE /api/v1/apps/{id}/block`: take the app off every block list and bring the policies
/// that use those lists up to date (lists with other unpublished changes keep the removal in
/// their draft).
pub async fn unblock_app(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ListChanges>> {
    may_block()?;
    let (app, sources) = app_and_sources(&st, id).await?;
    let sources: Vec<&Source> = sources.iter().collect();
    let me = actor();
    let mut lists = vec![];
    for (l, entries) in block_lists(&st, Some(&app.platform)).await? {
        let hits: Vec<&db::EntryRow> = entries
            .iter()
            .filter(|e| blocks(e, &app, &sources))
            .collect();
        if hits.is_empty() {
            continue;
        }
        let had_draft = l.unpublished && l.version.is_some();
        let mut tx = st.pool.begin().await?;
        for e in &hits {
            db::remove_entry(&mut tx, l.id, &e.id).await?;
        }
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            "app.unblock",
            &format!("app:{id}"),
            json!({"list_id": l.id, "entries": hits.iter().map(|e| &e.id).collect::<Vec<_>>()}),
        )
        .await?;
        tx.commit().await?;
        let policies = if had_draft {
            vec![]
        } else {
            publish_and_move(&st, l.id, &format!("Unblocked {}", app.name)).await?
        };
        lists.push(ListChange {
            list_id: l.id,
            list_name: l.name,
            published: !had_draft,
            policies,
        });
    }
    if lists.is_empty() {
        return Err(ApiError::NotFound);
    }
    Ok(Json(ListChanges { lists }))
}
