// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App control in the admin API (PLAN.md, "Application allow and block lists (app control)").
//!
//! Lists (`app_control.view` to read, `app_control.manage` to change, unscoped callers only,
//! since lists are tenant-wide):
//! - `GET|POST /api/v1/app-lists`, `GET|PATCH|DELETE /api/v1/app-lists/{id}` (the draft with its
//!   entries, auto-approve rules, versions and the approval state of every program seen);
//! - `POST /api/v1/app-lists/{id}/entries` adds an entry from a rule, a program identity (training,
//!   an event, a request) or an installed app; `PATCH|DELETE …/entries/{eid}`;
//!   `POST …/entries/{eid}/link` attaches another identity to an entry;
//!   `POST …/entries/{eid}/feed` links it to a tracked feed package (keeps it updated);
//! - `POST /api/v1/app-lists/{id}/publish` makes the next immutable version;
//!   `GET …/versions/{v}`;
//! - `POST|DELETE /api/v1/app-lists/{id}/rules[/{rid}]` auto-approve rules;
//!   `POST …/decisions` approves, blocks or ignores programs from the suggestions;
//!   `POST …/auto-approve` runs the rules now (they also run every 15 minutes).
//!
//! Training and checks (`app_control.view`):
//! - `GET /api/v1/app-control/catalog` apps seen (training and inventory) for the picker;
//! - `GET /api/v1/app-control/suggest?list_id=&days=&group_id=&device_id=` the suggested list;
//! - `GET /api/v1/app-control/replay?list_id=&days=` what a list would have blocked;
//! - `GET /api/v1/app-control/events`, `GET /api/v1/app-control/training`.
//!
//! Devices: `GET /api/v1/devices/{id}/app-control` (`app_control.view`);
//! `POST|DELETE /api/v1/devices/{id}/app-control/training` (`app_control.train`) signs
//! `app_control_train`; `POST /api/v1/devices/{id}/app-control/suspend` (`app_control.train`)
//! signs `app_control_suspend`.
//!
//! Requests (`app_control.view` / `app_control.exception`): `GET /api/v1/app-control/requests`,
//! `POST …/requests/{rid}/approve` (`minutes`, or `add_to_list`) and `…/deny`.
//!
//! At publish, [`expand`] fills `entries` of every app control setting from its lists and stamps
//! `training.started_at`; both are server-filled and never trusted from the request.

use crate::policy::issue_command;
use crate::rbac::{actor, scope};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use mdm_core::app_control::{
    self as core, auto_approve, clamp_train_minutes, refuse_block_rule, suggest, Action,
    ApproveContext, AutoRule, Effective, Entry, ListKind, ListRef, Mode, ProgramIdentity, Rule,
    Seen, Suggestion, ALLOW_MAX_MINUTES, ANDROID_SETTING, DESKTOP_SETTING, SUSPEND_MAX_MINUTES,
};
use mdm_core::envelope::{parse_payload, Envelope};
use mdm_core::policy::{CommandType, PolicyVersion, Setting};
use mdm_db::{app_control as db, audit, devices, policies};
use mdm_http::{check_len, page_limit, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const PLATFORMS: &[&str] = &["windows", "linux", "android"];

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::BadRequest(m.into())
}

/// Lists are tenant-wide: changing them needs a caller not limited to some device groups.
pub(crate) fn unscoped() -> ApiResult<()> {
    if scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "app lists apply to every device; a caller limited to device groups can't change them",
        });
    }
    Ok(())
}

async fn device_in_scope(st: &AppState, device_id: Uuid) -> ApiResult<devices::Device> {
    let d = devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = scope() {
        if !d.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    Ok(d)
}

fn setting_platforms(ty: &str) -> &'static [&'static str] {
    if ty == ANDROID_SETTING {
        &["android"]
    } else {
        &["windows", "linux"]
    }
}

// =============================================================================================
// Publish: fill entries, stamp training
// =============================================================================================

/// Fills `entries` of every app control setting from its lists (refusing entries that would block
/// the system or the agent, and lists of another platform), pins the list versions it used, and
/// stamps `training.started_at` (kept from the policy's previous version while the training
/// settings are unchanged, so republishing doesn't restart it).
pub async fn expand(st: &AppState, policy_id: Uuid, settings: &mut [Setting]) -> ApiResult<()> {
    let is_ac =
        |s: &Setting| s.setting_type == DESKTOP_SETTING || s.setting_type == ANDROID_SETTING;
    if !settings.iter().any(is_ac) {
        return Ok(());
    }
    let before = previous_training(st, policy_id).await?;
    let now = Utc::now();
    let mut conn = st.pool.acquire().await?;
    for s in settings.iter_mut().filter(|s| is_ac(s)) {
        let ty = s.setting_type.clone();
        let sid = s.id.clone();
        let err = |m: String| bad(format!("{ty} `{sid}`: {m}"));
        let Some(obj) = s.value.as_object_mut() else {
            return Err(err("the value must be an object".into()));
        };
        // Quiet reporting: admin rules never cover system or program folders or a whole drive.
        if let Some(rh) = obj.get("report_handling").filter(|v| !v.is_null()) {
            let h: mdm_core::quiet::ReportHandling = serde_json::from_value(rh.clone())
                .map_err(|e| err(format!("report_handling: {e}")))?;
            mdm_core::quiet::validate(&h).map_err(|m| err(format!("report_handling: {m}")))?;
        }
        let refs: Vec<ListRef> = match obj.get("lists") {
            None | Some(Value::Null) => vec![],
            Some(v) => serde_json::from_value(v.clone()).map_err(|e| err(format!("lists: {e}")))?,
        };
        if refs.len() > 20 {
            return Err(err("at most 20 lists".into()));
        }
        let mut entries: Vec<Entry> = vec![];
        let mut pinned = vec![];
        let mut ids = BTreeSet::new();
        for r in &refs {
            let (list, v) = db::version(&mut conn, st.tenant_id, r.id, r.version)
                .await?
                .ok_or_else(|| {
                    err(format!(
                        "app list {} {} is not published",
                        r.id,
                        r.version
                            .map(|v| format!("version {v}"))
                            .unwrap_or_default()
                    ))
                })?;
            if !setting_platforms(&ty).contains(&list.platform.as_str()) {
                return Err(err(format!(
                    "app list `{}` is for {}, not for this setting",
                    list.name, list.platform
                )));
            }
            let prefix = &list.id.simple().to_string()[..8];
            for mut e in v.entries.0 {
                if e.action == Action::Block {
                    if let Some(why) = refuse_block_rule(&e.rule) {
                        return Err(err(format!("`{}` in `{}` {why}", e.name, list.name)));
                    }
                }
                e.rule
                    .validate(e.action == Action::Allow)
                    .map_err(|m| err(format!("`{}` in `{}`: {m}", e.name, list.name)))?;
                e.id = format!("{prefix}:{}", e.id);
                if ids.insert(e.id.clone()) {
                    entries.push(e);
                }
            }
            pinned.push(json!({"id": r.id, "version": v.version}));
        }
        if entries.len() > core::MAX_ENTRIES {
            return Err(err(format!("more than {} entries", core::MAX_ENTRIES)));
        }
        if let Some(always) = obj.get("always_allow") {
            let always: Vec<Entry> = serde_json::from_value(always.clone())
                .map_err(|e| err(format!("always_allow: {e}")))?;
            for e in &always {
                e.rule
                    .validate(true)
                    .map_err(|m| err(format!("always_allow `{}`: {m}", e.name)))?;
            }
        }
        obj.insert("lists".into(), Value::Array(pinned));
        obj.insert(
            "entries".into(),
            serde_json::to_value(&entries).unwrap_or_default(),
        );
        // Training start: server-stamped.
        let training = obj.entry("training").or_insert_with(|| json!({}));
        if let Some(t) = training.as_object_mut() {
            t.remove("started_at");
        }
        let mode = obj.get("mode").and_then(Value::as_str).unwrap_or("off");
        if mode == "train" {
            let key = training_key(obj);
            let started = before
                .get(&(ty.clone(), sid.clone()))
                .filter(|(k, _)| *k == key)
                .map(|(_, at)| at.clone())
                .unwrap_or_else(|| json!(now.to_rfc3339_opts(SecondsFormat::Secs, true)));
            if let Some(t) = obj.get_mut("training").and_then(Value::as_object_mut) {
                t.insert("started_at".into(), started);
            }
        }
    }
    Ok(())
}

/// What decides whether a training run continues: the mode and the training settings without
/// the stamp.
fn training_key(obj: &serde_json::Map<String, Value>) -> String {
    let mut t = obj.get("training").cloned().unwrap_or(json!({}));
    if let Some(o) = t.as_object_mut() {
        o.remove("started_at");
    }
    format!(
        "{}|{}",
        obj.get("mode").and_then(Value::as_str).unwrap_or(""),
        t
    )
}

async fn previous_training(
    st: &AppState,
    policy_id: Uuid,
) -> ApiResult<BTreeMap<(String, String), (String, Value)>> {
    let mut out = BTreeMap::new();
    let Some(row) = policies::versions(&st.pool, st.tenant_id, policy_id)
        .await?
        .into_iter()
        .next()
    else {
        return Ok(out);
    };
    let env: Envelope =
        serde_json::from_value(row.envelope).map_err(|e| ApiError::Internal(e.into()))?;
    let payload: PolicyVersion = parse_payload(
        &env.payload_bytes()
            .map_err(|e| ApiError::Internal(e.into()))?,
    )
    .map_err(|e| ApiError::Internal(e.into()))?;
    for s in payload.settings {
        if s.setting_type != DESKTOP_SETTING && s.setting_type != ANDROID_SETTING {
            continue;
        }
        let Some(obj) = s.value.as_object() else {
            continue;
        };
        if let Some(at) = obj.get("training").and_then(|t| t.get("started_at")) {
            out.insert(
                (s.setting_type.clone(), s.id.clone()),
                (training_key(obj), at.clone()),
            );
        }
    }
    Ok(out)
}

// =============================================================================================
// Lists
// =============================================================================================

#[derive(Deserialize)]
pub struct ListsQuery {
    #[serde(default)]
    platform: Option<String>,
}

pub async fn list_lists(
    State(st): State<AppState>,
    Query(q): Query<ListsQuery>,
) -> ApiResult<Json<Vec<db::AppList>>> {
    Ok(Json(
        db::lists(&st.pool, st.tenant_id, q.platform.as_deref()).await?,
    ))
}

#[derive(Deserialize)]
pub struct NewList {
    name: String,
    platform: String,
    kind: String,
    #[serde(default)]
    description: Option<String>,
    /// Auto-approve rules to start with; default for allow lists: the catalog rule (owner's
    /// default, 2 Dec 2026).
    #[serde(default)]
    rules: Option<Vec<AutoRule>>,
}

fn check_name(n: &str) -> ApiResult<String> {
    let n = n.trim();
    if n.is_empty() || n.chars().count() > 200 || n.chars().any(char::is_control) {
        return Err(bad("`name` must be 1-200 characters"));
    }
    Ok(n.to_string())
}

pub async fn create_list(
    State(st): State<AppState>,
    Json(b): Json<NewList>,
) -> ApiResult<(StatusCode, Json<db::AppList>)> {
    unscoped()?;
    let name = check_name(&b.name)?;
    if !PLATFORMS.contains(&b.platform.as_str()) {
        return Err(bad("`platform` is windows, linux or android"));
    }
    if !["allow", "block"].contains(&b.kind.as_str()) {
        return Err(bad("`kind` is allow or block"));
    }
    check_len("description", b.description.as_deref(), 2000)?;
    let rules = match b.rules {
        Some(r) => r,
        None if b.kind == "allow" => vec![AutoRule::Catalog],
        None => vec![],
    };
    for r in &rules {
        check_auto_rule(r, &b.platform, &b.kind)?;
        crate::training::check_group(&st, r).await?;
    }
    for kind in ["trace", "self_update"] {
        if rules.iter().filter(|r| r.name() == kind).count() > 1 {
            return Err(bad(format!("a list has one {kind} rule at most")));
        }
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let list = db::create_list(
        &mut tx,
        st.tenant_id,
        &name,
        &b.platform,
        &b.kind,
        b.description.as_deref(),
        &me,
    )
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            ApiError::Conflict("a list with this name exists".into())
        }
        e => e.into(),
    })?;
    for r in &rules {
        db::add_auto_rule(&mut tx, list.id, r, &me).await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.create",
        &format!("app_list:{}", list.id),
        json!({"name": name, "platform": b.platform, "kind": b.kind, "rules": rules}),
    )
    .await?;
    tx.commit().await?;
    // An allow list with the Catalog rule starts with the catalog's apps.
    let list = if b.kind == "allow" && rules.contains(&AutoRule::Catalog) {
        crate::app_approve::after_add(&st).await;
        load_list(&st, list.id).await?
    } else {
        list
    };
    Ok((StatusCode::CREATED, Json(list)))
}

#[derive(Serialize)]
pub struct ListDetail {
    #[serde(flatten)]
    list: db::AppList,
    entries: Vec<db::EntryRow>,
    rules: Vec<db::RuleRow>,
    versions: Vec<db::VersionSummary>,
    decisions: Vec<db::Decision>,
}

async fn load_list(st: &AppState, id: Uuid) -> ApiResult<db::AppList> {
    let mut conn = st.pool.acquire().await?;
    db::get_list(&mut conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

pub async fn get_list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ListDetail>> {
    let list = load_list(&st, id).await?;
    let mut conn = st.pool.acquire().await?;
    Ok(Json(ListDetail {
        entries: db::entries(&mut conn, id).await?,
        rules: db::auto_rules(&mut conn, id).await?,
        decisions: db::decisions(&mut conn, id).await?,
        versions: db::versions(&mut *conn, id).await?,
        list,
    }))
}

#[derive(Deserialize)]
pub struct EditList {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    description: Option<Option<String>>,
    #[serde(default)]
    publish_mode: Option<String>,
    #[serde(default)]
    auto_link: Option<bool>,
}

fn double_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

pub async fn edit_list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<EditList>,
) -> ApiResult<Json<db::AppList>> {
    unscoped()?;
    let name = b.name.as_deref().map(check_name).transpose()?;
    if let Some(Some(d)) = &b.description {
        check_len("description", Some(d), 2000)?;
    }
    if let Some(m) = &b.publish_mode {
        if !["manual", "auto"].contains(&m.as_str()) {
            return Err(bad("`publish_mode` is manual or auto"));
        }
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let ok = db::update_list(
        &mut tx,
        st.tenant_id,
        id,
        name.as_deref(),
        b.description.as_ref().map(|d| d.as_deref()),
        b.publish_mode.as_deref(),
        b.auto_link,
    )
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            ApiError::Conflict("a list with this name exists".into())
        }
        e => e.into(),
    })?;
    if !ok {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.edit",
        &format!("app_list:{id}"),
        json!({"name": name, "description": b.description, "publish_mode": b.publish_mode,
               "auto_link": b.auto_link}),
    )
    .await?;
    let list = db::get_list(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok(Json(list))
}

pub async fn delete_list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    unscoped()?;
    let me = actor();
    let mut tx = st.pool.begin().await?;
    if !db::delete_list(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.delete",
        &format!("app_list:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct NewEntry {
    #[serde(default)]
    name: Option<String>,
    /// A rule as it is...
    #[serde(default, rename = "match")]
    rule: Option<Rule>,
    /// ...or the strongest rule for a program (training, an event, a request)...
    #[serde(default)]
    program: Option<ProgramIdentity>,
    /// ...or an installed app from inventory (`platform` is the list's).
    #[serde(default)]
    app_key: Option<String>,
    /// Default: the list's kind.
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    notify_on_use: Option<bool>,
    #[serde(default)]
    notify_on_block: Option<bool>,
    /// Where it came from: manual, suggestion, inventory, event, request, catalog.
    #[serde(default)]
    source: Option<String>,
    /// Tracked feed package that keeps it updated.
    #[serde(default)]
    app_source_id: Option<Uuid>,
}

/// The rule for an installed app reported in inventory: package rules on Linux, package names on
/// Android (block entries only, since inventory carries no certificate), publisher + product on
/// Windows (the publisher as Windows lists it, which usually is the signer's name).
async fn rule_for_installed(
    st: &AppState,
    platform: &str,
    app_key: &str,
) -> ApiResult<(Rule, String)> {
    let (name, publisher) =
        mdm_db::app_discovery::installed_identity(&st.pool, st.tenant_id, platform, app_key)
            .await?
            .ok_or_else(|| bad("no device reports this app"))?;
    let rule = match platform {
        "linux" => Rule::package(app_key, None),
        "android" => Rule {
            kind: core::RuleKind::AndroidPackage,
            ..Rule::package(app_key, None)
        },
        _ => match publisher.as_deref().filter(|p| !p.trim().is_empty()) {
            Some(p) => Rule::publisher(p, Some(&name)),
            None => return Err(bad(
                "this Windows app reports no publisher: add it from training data or by file hash",
            )),
        },
    };
    Ok((rule, name))
}

fn rule_kind_ok(platform: &str, r: &Rule) -> bool {
    use core::RuleKind as K;
    match platform {
        "windows" => matches!(
            r.kind,
            K::Publisher | K::PackageFamily | K::Hash | K::Path | K::Origin
        ),
        "linux" => matches!(r.kind, K::Package | K::Hash | K::Path | K::Origin),
        "android" => matches!(r.kind, K::AndroidPackage | K::Origin),
        _ => false,
    }
}

/// An entry added to a list (`created: false`: it was there already).
#[derive(Serialize)]
pub struct EntryAdded {
    pub id: String,
    pub created: bool,
}

/// An auto-approve rule added to a list.
#[derive(Serialize)]
pub struct RuleAdded {
    pub id: Uuid,
}

/// What a decision on suggestions did.
#[derive(Serialize)]
pub struct Decided {
    pub entries_added: usize,
    /// Keys that matched no suggestion.
    pub unknown: Vec<String>,
}

/// What running the auto-approve rules now did.
#[derive(Serialize)]
pub struct AutoApproved {
    pub approved: usize,
    /// Versions learnt from install traces.
    pub learnt: usize,
}

/// The command that suspends app control on the device.
#[derive(Serialize)]
pub struct Suspended {
    pub command_id: Uuid,
}

/// Quiet reporting since a day: per rule, and the quiet groups.
#[derive(Serialize)]
pub struct QuietAnswer {
    pub since: chrono::NaiveDate,
    pub rules: Vec<db::QuietRuleRow>,
    pub groups: Vec<db::QuietGroupRow>,
}

pub async fn add_entry(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<NewEntry>,
) -> ApiResult<(StatusCode, Json<EntryAdded>)> {
    unscoped()?;
    let list = load_list(&st, id).await?;
    let (rule, default_name) = match (&b.rule, &b.program, &b.app_key) {
        (Some(r), None, None) => (r.clone(), r.describe()),
        (None, Some(p), None) => (
            p.strongest_rule()
                .ok_or_else(|| bad("this program carries no identity to match"))?,
            p.display_name(),
        ),
        (None, None, Some(k)) => {
            check_len("app_key", Some(k), 512)?;
            rule_for_installed(&st, &list.platform, k).await?
        }
        _ => return Err(bad("give one of `match`, `program` or `app_key`")),
    };
    let action = b.action.clone().unwrap_or_else(|| list.kind.clone());
    if !["allow", "block"].contains(&action.as_str()) {
        return Err(bad("`action` is allow or block"));
    }
    if !rule_kind_ok(&list.platform, &rule) {
        return Err(bad(format!(
            "a {} rule doesn't apply to {} devices",
            rule.kind.as_str(),
            list.platform
        )));
    }
    rule.validate(action == "allow").map_err(bad)?;
    if action == "block" {
        if let Some(why) = refuse_block_rule(&rule) {
            return Err(bad(format!("this entry {why}")));
        }
    }
    let name = b.name.clone().unwrap_or(default_name);
    let name = check_name(&name)?;
    let source = b.source.clone().unwrap_or_else(|| "manual".into());
    if ![
        "manual",
        "suggestion",
        "inventory",
        "event",
        "request",
        "catalog",
    ]
    .contains(&source.as_str())
    {
        return Err(bad("unknown `source`"));
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let (eid, created) = db::add_entry(
        &mut tx,
        id,
        db::NewEntry {
            name: &name,
            action: &action,
            rule: &rule,
            app_key: b.app_key.as_deref(),
            notify_on_use: b.notify_on_use.unwrap_or(false),
            notify_on_block: b.notify_on_block.unwrap_or(true),
            source: &source,
            app_source_id: b.app_source_id,
        },
        &me,
    )
    .await?;
    if created {
        let key = b.program.as_ref().map(ProgramIdentity::group_key);
        if let Some(key) = &key {
            let state = if action == "allow" {
                "approved"
            } else {
                "blocked"
            };
            db::decide(
                &mut tx,
                st.tenant_id,
                id,
                key,
                state,
                Some(&rule),
                "manual",
                &me,
            )
            .await?;
        }
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            "app_list.entry_add",
            &format!("app_list:{id}"),
            json!({"entry": eid, "name": name, "action": action, "match": rule, "source": source}),
        )
        .await?;
    }
    tx.commit().await?;
    if created && list.auto_link {
        auto_link_entry(&st, &list, &eid, &name).await;
    }
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(EntryAdded { id: eid, created }),
    ))
}

/// Links a new entry to a tracked feed package with the same name, when exactly one exists. Never
/// tracks a new package on its own: unsure matches are left to the admin (**Link to feed
/// package**).
async fn auto_link_entry(st: &AppState, list: &db::AppList, eid: &str, name: &str) {
    let Ok(sources) = mdm_db::app_updates::sources(&st.pool, st.tenant_id).await else {
        return;
    };
    let want = name.trim().to_ascii_lowercase();
    let hits: Vec<_> = sources
        .iter()
        .filter(|s| {
            s.name.trim().to_ascii_lowercase() == want || s.package_id.to_ascii_lowercase() == want
        })
        .collect();
    if hits.len() != 1 {
        return;
    }
    let Ok(mut tx) = st.pool.begin().await else {
        return;
    };
    if db::update_entry(
        &mut tx,
        list.id,
        eid,
        None,
        None,
        None,
        None,
        Some(Some(hits[0].id)),
    )
    .await
    .unwrap_or(false)
        && audit::append(
            &mut tx,
            st.tenant_id,
            "system",
            "app_list.entry_feed_link",
            &format!("app_list:{}", list.id),
            json!({"entry": eid, "app_source_id": hits[0].id, "package_id": hits[0].package_id,
                   "automatic": true}),
        )
        .await
        .is_ok()
    {
        let _ = tx.commit().await;
    }
}

#[derive(Deserialize)]
pub struct EditEntry {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "match")]
    rule: Option<Rule>,
    #[serde(default)]
    notify_on_use: Option<bool>,
    #[serde(default)]
    notify_on_block: Option<bool>,
}

pub async fn edit_entry(
    State(st): State<AppState>,
    Path((id, eid)): Path<(Uuid, String)>,
    Json(b): Json<EditEntry>,
) -> ApiResult<StatusCode> {
    unscoped()?;
    let list = load_list(&st, id).await?;
    let name = b.name.as_deref().map(check_name).transpose()?;
    if let Some(r) = &b.rule {
        if !rule_kind_ok(&list.platform, r) {
            return Err(bad("this rule doesn't apply to the list's platform"));
        }
        r.validate(list.kind == "allow").map_err(bad)?;
        if list.kind == "block" {
            if let Some(why) = refuse_block_rule(r) {
                return Err(bad(format!("this entry {why}")));
            }
        }
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    if !db::update_entry(
        &mut tx,
        id,
        &eid,
        name.as_deref(),
        b.rule.as_ref(),
        b.notify_on_use,
        b.notify_on_block,
        None,
    )
    .await?
    {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.entry_edit",
        &format!("app_list:{id}"),
        json!({"entry": eid, "name": name, "match": b.rule, "notify_on_use": b.notify_on_use,
               "notify_on_block": b.notify_on_block}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_entry(
    State(st): State<AppState>,
    Path((id, eid)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    unscoped()?;
    load_list(&st, id).await?;
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let entries = db::entries(&mut tx, id).await?;
    // What other rules keep for an app (a version learnt from traces, its own updates) is removed
    // by itself; the app stays.
    let kept = [crate::trace_learning::SOURCE, crate::self_update::SOURCE];
    let app = entries
        .iter()
        .find(|e| e.id == eid && !kept.contains(&e.source.as_str()))
        .and_then(|e| e.rule.0.app_id);
    if let Some(e) = entries
        .iter()
        .find(|e| e.id == eid && e.source == crate::self_update::SOURCE)
    {
        let key = crate::self_update::key(&e.rule.0);
        db::decide(
            &mut tx,
            st.tenant_id,
            id,
            &key,
            "ignored",
            None,
            "manual",
            &me,
        )
        .await?;
    }
    if !db::remove_entry(&mut tx, id, &eid).await? {
        return Err(ApiError::NotFound);
    }
    // What was learnt for an app goes with its approval.
    for e in entries
        .iter()
        .filter(|e| app.is_some() && e.rule.0.app_id == app && kept.contains(&e.source.as_str()))
    {
        db::remove_entry(&mut tx, id, &e.id).await?;
    }
    // A catalog app's approval stays removed: the catalog round doesn't add it again.
    if let Some(app) = app {
        let key = crate::app_approve::decision_key(app);
        db::decide(
            &mut tx,
            st.tenant_id,
            id,
            &key,
            "ignored",
            None,
            "manual",
            &me,
        )
        .await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.entry_remove",
        &format!("app_list:{id}"),
        json!({"entry": eid}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct LinkBody {
    #[serde(default, rename = "match")]
    rule: Option<Rule>,
    #[serde(default)]
    program: Option<ProgramIdentity>,
}

/// Attach another identity (x86/x64 builds, a renamed file, a new signer) to an entry.
pub async fn link_entry(
    State(st): State<AppState>,
    Path((id, eid)): Path<(Uuid, String)>,
    Json(b): Json<LinkBody>,
) -> ApiResult<StatusCode> {
    unscoped()?;
    let list = load_list(&st, id).await?;
    let rule = match (b.rule, &b.program) {
        (Some(r), None) => r,
        (None, Some(p)) => p
            .strongest_rule()
            .ok_or_else(|| bad("this program carries no identity"))?,
        _ => return Err(bad("give `match` or `program`")),
    };
    if !rule_kind_ok(&list.platform, &rule) {
        return Err(bad("this rule doesn't apply to the list's platform"));
    }
    rule.validate(list.kind == "allow").map_err(bad)?;
    if list.kind == "block" {
        if let Some(why) = refuse_block_rule(&rule) {
            return Err(bad(format!("this identity {why}")));
        }
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    if !db::link_rule(&mut tx, id, &eid, &rule).await? {
        return Err(ApiError::NotFound);
    }
    if let Some(p) = &b.program {
        let state = if list.kind == "allow" {
            "approved"
        } else {
            "blocked"
        };
        db::decide(
            &mut tx,
            st.tenant_id,
            id,
            &p.group_key(),
            state,
            Some(&rule),
            "manual",
            &me,
        )
        .await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.entry_link",
        &format!("app_list:{id}"),
        json!({"entry": eid, "match": rule}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct FeedBody {
    /// The tracked app (`app_sources.id`), or null to unlink.
    source_id: Option<Uuid>,
}

/// Link an entry to a tracked feed package (it then follows the feed's approved versions; add it
/// to a policy as `desktop.app_upgrade@1` from the App updates page to keep it updated).
pub async fn feed_link(
    State(st): State<AppState>,
    Path((id, eid)): Path<(Uuid, String)>,
    Json(b): Json<FeedBody>,
) -> ApiResult<StatusCode> {
    unscoped()?;
    load_list(&st, id).await?;
    if let Some(s) = b.source_id {
        mdm_db::app_updates::source(&st.pool, st.tenant_id, s)
            .await?
            .ok_or_else(|| bad("no such tracked app"))?;
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    if !db::update_entry(&mut tx, id, &eid, None, None, None, None, Some(b.source_id)).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.entry_feed_link",
        &format!("app_list:{id}"),
        json!({"entry": eid, "app_source_id": b.source_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
pub struct PublishBody {
    #[serde(default)]
    note: Option<String>,
}

pub async fn publish(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<PublishBody>>,
) -> ApiResult<(StatusCode, Json<db::Version>)> {
    unscoped()?;
    let b = body.map(|Json(b)| b).unwrap_or_default();
    check_len("note", b.note.as_deref(), 500)?;
    load_list(&st, id).await?;
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let v = publish_in(&st, &mut tx, id, b.note.as_deref(), &me).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(v)))
}

pub(crate) async fn publish_in(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    note: Option<&str>,
    actor: &str,
) -> ApiResult<db::Version> {
    let v = db::publish(&mut *tx, id, note, actor).await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        actor,
        "app_list.publish",
        &format!("app_list:{id}"),
        json!({"version": v.version, "entries": v.entries.0.len(), "note": note}),
    )
    .await?;
    Ok(v)
}

pub async fn get_version(
    State(st): State<AppState>,
    Path((id, version)): Path<(Uuid, i32)>,
) -> ApiResult<Json<db::Version>> {
    let mut conn = st.pool.acquire().await?;
    let (_, v) = db::version(&mut conn, st.tenant_id, id, Some(version))
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(v))
}

// ---------------------------------------------------------------------------------------------
// Auto-approve rules and decisions
// ---------------------------------------------------------------------------------------------

fn check_auto_rule(r: &AutoRule, platform: &str, kind: &str) -> ApiResult<()> {
    let list_ok = |v: &Vec<String>, what: &str| -> ApiResult<()> {
        if v.is_empty() || v.len() > 100 || v.iter().any(|s| s.trim().is_empty() || s.len() > 400) {
            return Err(bad(format!("`{what}`: 1-100 non-empty values")));
        }
        Ok(())
    };
    match r {
        AutoRule::Catalog => Ok(()),
        AutoRule::Publisher {
            publishers,
            products,
        } => {
            list_ok(publishers, "publishers")?;
            if !products.is_empty() {
                list_ok(products, "products")?;
            }
            Ok(())
        }
        AutoRule::Repository { keys } => list_ok(keys, "keys"),
        AutoRule::AndroidSigner {
            certificates,
            installed_by_agent,
        } => {
            if !(*installed_by_agent && certificates.is_empty()) {
                list_ok(certificates, "certificates")?;
            }
            if certificates
                .iter()
                .any(|c| c.len() != 64 || !c.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(bad("certificates are SHA-256 hex"));
            }
            Ok(())
        }
        AutoRule::Spread {
            min_devices,
            min_percent,
            min_days,
        } => {
            if *min_devices == 0 && *min_percent == 0 {
                return Err(bad("spread: give min_devices or min_percent"));
            }
            if *min_percent > 100 || *min_days > 365 || *min_devices > 1_000_000 {
                return Err(bad("spread: min_percent ≤ 100, min_days ≤ 365"));
            }
            Ok(())
        }
        AutoRule::Trace {
            min_devices,
            platform_percent,
            min_percent,
            min_days,
            scan_days,
            train_group,
            update_policies,
        } => {
            if kind != "allow" || platform == "android" {
                return Err(bad(
                    "trace: for allow lists of Windows and Linux (Android apps are approved by their signing certificate)",
                ));
            }
            if platform_percent.is_some_and(|p| !(1..=100).contains(&p)) {
                return Err(bad("trace: platform_percent 1-100"));
            }
            if scan_days.is_some_and(|d| !(1..=365).contains(&d)) {
                return Err(bad("trace: scan_days 1-365"));
            }
            if (platform_percent.is_none() && !(2..=1_000_000).contains(min_devices))
                || !(51..=100).contains(min_percent)
                || !(1..=365).contains(min_days)
            {
                return Err(bad(
                    "trace: min_devices from 2, min_percent 51-100, min_days 1-365",
                ));
            }
            if (*update_policies || train_group.is_some()) && !crate::app_approve::may_publish() {
                return Err(ApiError::Forbidden {
                    code: "forbidden",
                    message: "a rule that updates policies by itself or has a training group needs policy.publish and group.assign",
                });
            }
            Ok(())
        }
        AutoRule::SelfUpdate { apps } => {
            if kind != "allow" || platform == "android" {
                return Err(bad(
                    "self_update: for allow lists of Windows and Linux (Android apps are approved by their signing certificate)",
                ));
            }
            if apps.len() > 500 {
                return Err(bad(
                    "self_update: at most 500 apps; none = everything on the list",
                ));
            }
            Ok(())
        }
        AutoRule::Unknown => Err(bad("unknown rule kind")),
    }
}

pub async fn add_rule(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(rule): Json<AutoRule>,
) -> ApiResult<(StatusCode, Json<RuleAdded>)> {
    unscoped()?;
    let list = load_list(&st, id).await?;
    check_auto_rule(&rule, &list.platform, &list.kind)?;
    crate::training::check_group(&st, &rule).await?;
    let me = actor();
    let mut tx = st.pool.begin().await?;
    crate::app_approve::lock(&mut tx, id).await?;
    if ["trace", "self_update"].contains(&rule.name())
        && db::auto_rules(&mut tx, id)
            .await?
            .iter()
            .any(|r| r.rule.0.name() == rule.name())
    {
        return Err(ApiError::Conflict(
            "the list has a rule of this kind already: remove that one first".into(),
        ));
    }
    let rid = db::add_auto_rule(&mut tx, id, &rule, &me).await?;
    if rule.name() == "self_update" {
        // Entries an admin took out under an earlier rule may come again.
        for d in db::decisions(&mut tx, id).await? {
            let k = &d.identity_key;
            if d.state == "ignored" && k.starts_with(crate::self_update::KEY) {
                db::decide(&mut tx, st.tenant_id, id, k, "pending", None, "manual", &me).await?;
            }
        }
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.rule_add",
        &format!("app_list:{id}"),
        json!({"rule_id": rid, "rule": rule}),
    )
    .await?;
    tx.commit().await?;
    if rule == AutoRule::Catalog {
        crate::app_approve::after_add(&st).await;
    }
    if rule.name() == "self_update" {
        crate::self_update::sync(&st, &list, &me).await?;
    }
    Ok((StatusCode::CREATED, Json(RuleAdded { id: rid })))
}

pub async fn remove_rule(
    State(st): State<AppState>,
    Path((id, rid)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    unscoped()?;
    let list = load_list(&st, id).await?;
    let me = actor();
    let mut tx = st.pool.begin().await?;
    crate::app_approve::lock(&mut tx, id).await?;
    if !db::remove_auto_rule(&mut tx, id, rid).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.rule_remove",
        &format!("app_list:{id}"),
        json!({"rule_id": rid}),
    )
    .await?;
    tx.commit().await?;
    crate::self_update::sync(&st, &list, &me).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct DecideBody {
    /// Programs by their identity key (from the suggestions).
    keys: Vec<String>,
    /// approved, blocked, ignored or pending (undo).
    state: String,
}

/// Approve, block or ignore programs from the suggestions. Approving or blocking adds the
/// suggestion's rule to the draft (entry action = the list's kind for approve, block for block).
pub async fn decide(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<DecideBody>,
) -> ApiResult<Json<Decided>> {
    unscoped()?;
    let list = load_list(&st, id).await?;
    if !["approved", "blocked", "ignored", "pending"].contains(&b.state.as_str()) {
        return Err(bad("`state` is approved, blocked, ignored or pending"));
    }
    if b.keys.is_empty() || b.keys.len() > 500 {
        return Err(bad("1-500 keys"));
    }
    let days = 400;
    let suggestions = suggestions_for(&st, &list, days, None, None).await?;
    let by_key: BTreeMap<&str, &Suggestion> =
        suggestions.iter().map(|s| (s.key.as_str(), s)).collect();
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let mut added = 0;
    let mut missing = vec![];
    for key in &b.keys {
        let Some(s) = by_key.get(key.as_str()) else {
            missing.push(key.clone());
            continue;
        };
        if matches!(b.state.as_str(), "approved" | "blocked") {
            let action = if b.state == "blocked" {
                "block"
            } else {
                "allow"
            };
            if action == "block" {
                if let Some(why) = refuse_block_rule(&s.rule) {
                    return Err(bad(format!("`{}` {why}", s.name)));
                }
            }
            s.rule
                .validate(action == "allow")
                .map_err(|m| bad(format!("`{}`: {m}", s.name)))?;
            let (_, created) = db::add_entry(
                &mut tx,
                id,
                db::NewEntry {
                    name: &s.name,
                    action,
                    rule: &s.rule,
                    app_key: None,
                    notify_on_use: false,
                    notify_on_block: true,
                    source: "suggestion",
                    app_source_id: None,
                },
                &me,
            )
            .await?;
            if created {
                added += 1;
            }
        }
        db::decide(
            &mut tx,
            st.tenant_id,
            id,
            key,
            &b.state,
            Some(&s.rule),
            "manual",
            &me,
        )
        .await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.decide",
        &format!("app_list:{id}"),
        json!({"state": b.state, "keys": b.keys.len(), "entries_added": added, "unknown": missing.len()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Decided {
        entries_added: added,
        unknown: missing,
    }))
}

/// Runs a list's auto-approve rules over what devices reported; returns how many programs were
/// approved. Publishes at once when the list's `publish_mode` is `auto`.
pub async fn run_auto_approve(st: &AppState, list: &db::AppList, actor: &str) -> ApiResult<usize> {
    let mut conn = st.pool.acquire().await?;
    let rules: Vec<AutoRule> = db::auto_rules(&mut conn, list.id)
        .await?
        .into_iter()
        .map(|r| r.rule.0)
        .collect();
    if rules.is_empty() {
        return Ok(0);
    }
    let decisions = db::decisions(&mut conn, list.id).await?;
    let removed = crate::app_approve::removed_apps(&decisions);
    let decided: BTreeSet<String> = decisions
        .into_iter()
        .filter(|d| d.state != "pending")
        .map(|d| d.identity_key)
        .collect();
    drop(conn);
    let days = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("app_control.observation_days");
    let suggestions = suggestions_for(st, list, days, None, None).await?;
    let since = (Utc::now() - Duration::days(days)).date_naive();
    let training = db::observing_devices(&st.pool, st.tenant_id, Some(&list.platform), since)
        .await?
        .len();
    let blocks = db::all_block_rules(&st.pool, st.tenant_id).await?;
    let catalog = catalog_names(st, &removed).await?;
    let mut tx = st.pool.begin().await?;
    let mut approved = 0;
    for s in suggestions.iter().filter(|s| !decided.contains(&s.key)) {
        let ctx = ApproveContext {
            in_catalog: in_catalog(&catalog, &s.sample),
            training_devices: training,
            blocked_elsewhere: blocks.iter().any(|r| r.matches(&s.sample)),
        };
        let Some(rule) = auto_approve(&rules, s, ctx) else {
            continue;
        };
        if s.rule.validate(true).is_err() {
            continue;
        }
        let via = format!("auto:{}", rule.name());
        db::add_entry(
            &mut tx,
            list.id,
            db::NewEntry {
                name: &s.name,
                action: "allow",
                rule: &s.rule,
                app_key: None,
                notify_on_use: false,
                notify_on_block: true,
                source: &via,
                app_source_id: None,
            },
            actor,
        )
        .await?;
        db::decide(
            &mut tx,
            st.tenant_id,
            list.id,
            &s.key,
            "approved",
            Some(&s.rule),
            &via,
            actor,
        )
        .await?;
        approved += 1;
    }
    if approved > 0 {
        audit::append(
            &mut tx,
            st.tenant_id,
            actor,
            "app_list.auto_approve",
            &format!("app_list:{}", list.id),
            json!({"approved": approved}),
        )
        .await?;
        if list.publish_mode == "auto" {
            publish_in(st, &mut tx, list.id, Some("automatic approvals"), actor).await?;
        }
    }
    tx.commit().await?;
    Ok(approved)
}

pub async fn auto_approve_now(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<AutoApproved>> {
    unscoped()?;
    let list = load_list(&st, id).await?;
    if list.kind != "allow" {
        return Err(bad("auto-approve rules apply to allow lists"));
    }
    let n = run_auto_approve(&st, &list, &actor()).await?;
    let learnt = crate::trace_learning::round(&st, &list).await?;
    Ok(Json(AutoApproved {
        approved: n,
        learnt,
    }))
}

/// Names of tracked feed packages and catalog apps, lower case (for the Catalog rule), without
/// the apps whose approval was removed from the list.
async fn catalog_names(st: &AppState, removed: &BTreeSet<Uuid>) -> ApiResult<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for s in mdm_db::app_updates::sources(&st.pool, st.tenant_id).await? {
        if removed.contains(&s.app_id) {
            continue;
        }
        out.insert(s.name.trim().to_ascii_lowercase());
        out.insert(s.package_id.trim().to_ascii_lowercase());
    }
    for a in mdm_db::apps::list_apps(&st.pool, st.tenant_id).await? {
        // An app nobody tracks any more approves nothing new by itself.
        if removed.contains(&a.id) || a.untracked_at.is_some() {
            continue;
        }
        out.insert(a.name.trim().to_ascii_lowercase());
        out.insert(a.identifier.trim().to_ascii_lowercase());
    }
    Ok(out)
}

fn in_catalog(names: &BTreeSet<String>, p: &ProgramIdentity) -> bool {
    [&p.product, &p.package]
        .iter()
        .filter_map(|v| v.as_deref())
        .any(|n| names.contains(&n.trim().to_ascii_lowercase()))
}

// =============================================================================================
// Training: catalog, suggestions, replay
// =============================================================================================

#[derive(Deserialize)]
pub struct CatalogQuery {
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    days: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
}

#[derive(Serialize)]
pub struct CatalogItem {
    source: &'static str,
    key: String,
    name: String,
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    rule: Option<Rule>,
    devices: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    runs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    program: Option<ProgramIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    publisher: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    versions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    flags: Vec<core::Flag>,
    platform: String,
}

/// Apps seen, for the list editor's picker: what training saw (strong identities) first, then
/// installed apps from inventory.
pub async fn catalog(
    State(st): State<AppState>,
    Query(q): Query<CatalogQuery>,
) -> ApiResult<Json<Vec<CatalogItem>>> {
    if let Some(p) = &q.platform {
        if !PLATFORMS.contains(&p.as_str()) {
            return Err(bad("`platform` is windows, linux or android"));
        }
    }
    check_len("q", q.q.as_deref(), 200)?;
    let limit = page_limit(q.limit);
    let days = q.days.unwrap_or(90).clamp(1, 730);
    let since = (Utc::now() - Duration::days(days)).date_naive();
    let needle =
        q.q.as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
    let mut out = vec![];
    let platforms: Vec<&str> = match &q.platform {
        Some(p) => vec![p.as_str()],
        None => PLATFORMS.to_vec(),
    };
    for platform in platforms {
        let rows = db::seen(&st.pool, st.tenant_id, Some(platform), since, None, false).await?;
        let seen: Vec<Seen> = rows.into_iter().map(to_seen).collect();
        for s in suggest(&seen) {
            let hay = serde_json::to_string(&s.sample)
                .unwrap_or_default()
                .to_ascii_lowercase();
            if needle.as_ref().is_some_and(|n| {
                !hay.contains(n.as_str()) && !s.name.to_ascii_lowercase().contains(n.as_str())
            }) {
                continue;
            }
            out.push(CatalogItem {
                source: "training",
                key: s.key,
                name: s.name,
                rule: Some(s.rule),
                devices: s.devices as i64,
                runs: Some(s.runs),
                program: Some(s.sample),
                app_key: None,
                publisher: None,
                versions: vec![],
                flags: s.flags,
                platform: platform.to_string(),
            });
        }
    }
    let inv = db::inventory_apps(
        &st.pool,
        st.tenant_id,
        q.platform.as_deref(),
        needle.as_deref(),
        limit,
    )
    .await?;
    for a in inv {
        out.push(CatalogItem {
            source: "inventory",
            key: format!("app:{}:{}", a.platform, a.app_key),
            name: a.name,
            rule: None,
            devices: a.devices,
            runs: None,
            program: None,
            app_key: Some(a.app_key),
            publisher: a.publisher,
            versions: a.versions,
            flags: vec![],
            platform: a.platform,
        });
    }
    out.truncate(limit as usize * 2);
    Ok(Json(out))
}

fn to_seen(r: db::SeenRow) -> Seen {
    Seen {
        program: r.program.0,
        device: r.device_id,
        runs: r.runs.max(0) as u64,
        first_seen: r.first_seen,
        last_seen: r.last_seen,
    }
}

async fn suggestions_for(
    st: &AppState,
    list: &db::AppList,
    days: i64,
    group_id: Option<Uuid>,
    device_id: Option<Uuid>,
) -> ApiResult<Vec<Suggestion>> {
    let since = (Utc::now() - Duration::days(days.clamp(1, 730))).date_naive();
    let devices: Option<Vec<Uuid>> = match (group_id, device_id) {
        (_, Some(d)) => Some(vec![d]),
        (Some(g), None) => Some(
            sqlx::query_scalar(
                "SELECT id FROM devices WHERE tenant_id = $1 AND device_group_id = $2",
            )
            .bind(st.tenant_id)
            .bind(g)
            .fetch_all(&st.pool)
            .await?,
        ),
        _ => None,
    };
    let rows = db::seen(
        &st.pool,
        st.tenant_id,
        Some(&list.platform),
        since,
        devices.as_deref(),
        false,
    )
    .await?;
    let seen: Vec<Seen> = rows.into_iter().map(to_seen).collect();
    Ok(suggest(&seen))
}

#[derive(Deserialize)]
pub struct SuggestQuery {
    list_id: Uuid,
    #[serde(default)]
    days: Option<i64>,
    #[serde(default)]
    group_id: Option<Uuid>,
    #[serde(default)]
    device_id: Option<Uuid>,
}

#[derive(Serialize)]
pub struct SuggestionView {
    #[serde(flatten)]
    s: Suggestion,
    /// pending, approved, blocked, ignored
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    decided_via: Option<String>,
    /// An entry of the draft already matches it.
    on_list: bool,
    /// The auto-approve rule that would approve it.
    #[serde(skip_serializing_if = "Option::is_none")]
    auto: Option<&'static str>,
    blocked_elsewhere: bool,
    in_catalog: bool,
}

#[derive(Serialize)]
pub struct SuggestAnswer {
    list_id: Uuid,
    days: i64,
    training_devices: usize,
    suggestions: Vec<SuggestionView>,
}

pub async fn suggestions(
    State(st): State<AppState>,
    Query(q): Query<SuggestQuery>,
) -> ApiResult<Json<SuggestAnswer>> {
    let list = load_list(&st, q.list_id).await?;
    if let Some(d) = q.device_id {
        device_in_scope(&st, d).await?;
    }
    let days = q
        .days
        .unwrap_or(core::POLICY_TRAIN_DEFAULT_DAYS as i64)
        .clamp(1, 730);
    let s = suggestions_for(&st, &list, days, q.group_id, q.device_id).await?;
    let since = (Utc::now() - Duration::days(days)).date_naive();
    let training = db::observing_devices(&st.pool, st.tenant_id, Some(&list.platform), since)
        .await?
        .len();
    let mut conn = st.pool.acquire().await?;
    let decisions: BTreeMap<String, db::Decision> = db::decisions(&mut conn, list.id)
        .await?
        .into_iter()
        .map(|d| (d.identity_key.clone(), d))
        .collect();
    let draft: Vec<Entry> = db::entries(&mut conn, list.id)
        .await?
        .iter()
        .flat_map(db::EntryRow::to_entries)
        .collect();
    let rules: Vec<AutoRule> = db::auto_rules(&mut conn, list.id)
        .await?
        .into_iter()
        .map(|r| r.rule.0)
        .collect();
    drop(conn);
    let blocks = db::all_block_rules(&st.pool, st.tenant_id).await?;
    let removed = crate::app_approve::removed_apps(decisions.values());
    let catalog = catalog_names(&st, &removed).await?;
    let out = s
        .into_iter()
        .map(|mut s| {
            let d = decisions.get(&s.key);
            let ctx = ApproveContext {
                in_catalog: in_catalog(&catalog, &s.sample),
                training_devices: training,
                blocked_elsewhere: blocks.iter().any(|r| r.matches(&s.sample)),
            };
            if ctx.in_catalog && s.installed_elsewhere() {
                s.flags.push(core::Flag::InstalledElsewhere);
            }
            let auto = if list.kind == "allow" {
                auto_approve(&rules, &s, ctx).map(AutoRule::name)
            } else {
                None
            };
            SuggestionView {
                state: d
                    .map(|d| d.state.clone())
                    .unwrap_or_else(|| "pending".into()),
                decided_via: d.map(|d| d.via.clone()),
                on_list: draft.iter().any(|e| e.rule.matches(&s.sample)),
                auto,
                blocked_elsewhere: ctx.blocked_elsewhere,
                in_catalog: ctx.in_catalog,
                s,
            }
        })
        .collect();
    Ok(Json(SuggestAnswer {
        list_id: list.id,
        days,
        training_devices: training,
        suggestions: out,
    }))
}

#[derive(Deserialize)]
pub struct ReplayQuery {
    list_id: Uuid,
    /// Default: the newest published version; `draft=true` checks the unpublished draft.
    #[serde(default)]
    version: Option<i32>,
    #[serde(default)]
    draft: Option<bool>,
    #[serde(default)]
    days: Option<i64>,
}

#[derive(Serialize)]
pub struct ReplayDevice {
    device_id: Uuid,
    hostname: Option<String>,
    blocked: Vec<ReplayProgram>,
}

#[derive(Serialize)]
pub struct ReplayProgram {
    name: String,
    key: String,
    runs: i64,
    reason: core::Reason,
}

#[derive(Serialize)]
pub struct ReplayAnswer {
    devices_checked: usize,
    devices_blocked: usize,
    percent: f64,
    warn_percent: i64,
    warn: bool,
    devices: Vec<ReplayDevice>,
}

/// What a list would have blocked on each device in the last days, as an allow or block list in
/// enforce mode on its own.
pub async fn replay(
    State(st): State<AppState>,
    Query(q): Query<ReplayQuery>,
) -> ApiResult<Json<ReplayAnswer>> {
    let list = load_list(&st, q.list_id).await?;
    let mut conn = st.pool.acquire().await?;
    let entries: Vec<Entry> = if q.draft.unwrap_or(false) {
        db::entries(&mut conn, list.id)
            .await?
            .iter()
            .flat_map(db::EntryRow::to_entries)
            .collect()
    } else {
        db::version(&mut conn, st.tenant_id, list.id, q.version)
            .await?
            .map(|(_, v)| v.entries.0)
            .ok_or_else(|| {
                bad("the list has no published version; replay the draft with draft=true")
            })?
    };
    drop(conn);
    let kind = if list.kind == "allow" {
        ListKind::Allow
    } else {
        ListKind::Block
    };
    let setting = core::DesktopSetting {
        mode: Mode::Enforce,
        list_kind: kind,
        entries,
        ..Default::default()
    };
    let android = core::AndroidSetting {
        mode: Mode::Enforce,
        list_kind: kind,
        entries: setting.entries.clone(),
        ..Default::default()
    };
    let eff = if list.platform == "android" {
        Effective::merge(&[], &[android], Utc::now())
    } else {
        Effective::merge(&[setting], &[], Utc::now())
    };
    let days = q.days.unwrap_or(14).clamp(1, 730);
    let since = (Utc::now() - Duration::days(days)).date_naive();
    let rows = db::seen(
        &st.pool,
        st.tenant_id,
        Some(&list.platform),
        since,
        None,
        true,
    )
    .await?;
    let groups = scope();
    let mut by_device: BTreeMap<Uuid, Vec<ReplayProgram>> = BTreeMap::new();
    let mut checked = BTreeSet::new();
    for r in rows {
        checked.insert(r.device_id);
        let v = eff.decide(&r.program.0);
        if v.block {
            by_device
                .entry(r.device_id)
                .or_default()
                .push(ReplayProgram {
                    name: r.program.0.display_name(),
                    key: r.identity_key,
                    runs: r.runs,
                    reason: v.reason,
                });
        }
    }
    let all: Vec<(Uuid, Option<String>, Option<Uuid>)> =
        sqlx::query_as("SELECT id, hostname, device_group_id FROM devices WHERE tenant_id = $1")
            .bind(st.tenant_id)
            .fetch_all(&st.pool)
            .await?;
    let host: BTreeMap<Uuid, (Option<String>, Option<Uuid>)> =
        all.into_iter().map(|(id, h, g)| (id, (h, g))).collect();
    let visible = |id: &Uuid| match &groups {
        None => true,
        Some(g) => host
            .get(id)
            .and_then(|h| h.1)
            .is_some_and(|x| g.contains(&x)),
    };
    let checked: Vec<Uuid> = checked.into_iter().filter(visible).collect();
    let devices: Vec<ReplayDevice> = by_device
        .into_iter()
        .filter(|(id, _)| visible(id))
        .map(|(id, mut blocked)| {
            blocked.sort_by_key(|p| std::cmp::Reverse(p.runs));
            ReplayDevice {
                device_id: id,
                hostname: host.get(&id).and_then(|h| h.0.clone()),
                blocked,
            }
        })
        .collect();
    let warn_percent = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("app_control.enforce_warn_percent");
    let percent = if checked.is_empty() {
        0.0
    } else {
        devices.len() as f64 * 100.0 / checked.len() as f64
    };
    Ok(Json(ReplayAnswer {
        devices_checked: checked.len(),
        devices_blocked: devices.len(),
        percent,
        warn_percent,
        warn: percent > warn_percent as f64,
        devices,
    }))
}

// =============================================================================================
// Events, training runs, device actions
// =============================================================================================

#[derive(Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    device_id: Option<Uuid>,
    #[serde(default)]
    group_id: Option<Uuid>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    before: Option<DateTime<Utc>>,
    #[serde(default)]
    limit: Option<i64>,
}

pub async fn events(
    State(st): State<AppState>,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Json<Vec<db::EventRow>>> {
    check_len("q", q.q.as_deref(), 200)?;
    let groups = scope();
    let f = db::EventFilter {
        device_id: q.device_id,
        group_id: q.group_id,
        kind: q.kind.as_deref(),
        query: q.q.as_deref(),
        groups: groups.as_deref(),
        before: q.before,
    };
    Ok(Json(
        db::events(&st.pool, st.tenant_id, &f, page_limit(q.limit)).await?,
    ))
}

#[derive(Deserialize)]
pub struct TrainingQuery {
    #[serde(default)]
    limit: Option<i64>,
}

pub async fn training_runs(
    State(st): State<AppState>,
    Query(q): Query<TrainingQuery>,
) -> ApiResult<Json<Vec<db::TrainingRun>>> {
    let runs = db::training_runs(&st.pool, st.tenant_id, None, page_limit(q.limit)).await?;
    let mut out = vec![];
    for r in runs {
        if device_in_scope(&st, r.device_id).await.is_ok() {
            out.push(r);
        }
    }
    Ok(Json(out))
}

#[derive(Serialize)]
pub struct DeviceView {
    training: Vec<db::TrainingRun>,
    training_until: Option<DateTime<Utc>>,
    events: Vec<db::EventRow>,
    requests: Vec<db::Request>,
    /// The agent lists `app_control_train` in its capabilities (older agents can't train).
    can_train: bool,
}

async fn capabilities(st: &AppState, device_id: Uuid) -> ApiResult<Vec<String>> {
    let row: Option<(Value,)> = sqlx::query_as(
        "SELECT i.data FROM device_inventory i JOIN devices d ON d.id = i.device_id
          WHERE d.tenant_id = $1 AND i.device_id = $2 AND i.section = 'mdm'",
    )
    .bind(st.tenant_id)
    .bind(device_id)
    .fetch_optional(&st.pool)
    .await?;
    Ok(row
        .and_then(|(v,)| v.get("capabilities").cloned())
        .and_then(|c| serde_json::from_value(c).ok())
        .unwrap_or_default())
}

pub async fn device_view(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<DeviceView>> {
    device_in_scope(&st, id).await?;
    let training = db::training_runs(&st.pool, st.tenant_id, Some(id), 20).await?;
    let now = Utc::now();
    let training_until = training
        .iter()
        .find(|t| t.stopped_at.is_none() && t.until > now)
        .map(|t| t.until);
    let f = db::EventFilter {
        device_id: Some(id),
        ..Default::default()
    };
    let events = db::events(&st.pool, st.tenant_id, &f, 50).await?;
    let requests = db::requests(&st.pool, st.tenant_id, Some(id), false, None, 50).await?;
    let caps = capabilities(&st, id).await?;
    Ok(Json(DeviceView {
        training,
        training_until,
        events,
        requests,
        can_train: caps.iter().any(|c| c == core::CAP_TRAIN),
    }))
}

#[derive(Deserialize)]
pub struct StartTraining {
    /// 60 to 43200 (30 days); default 7 days.
    #[serde(default)]
    minutes: Option<u32>,
    #[serde(default)]
    note: Option<String>,
}

pub async fn start_training(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<StartTraining>,
) -> ApiResult<(StatusCode, Json<db::TrainingRun>)> {
    device_in_scope(&st, id).await?;
    check_len("note", b.note.as_deref(), 500)?;
    let asked = b.minutes.unwrap_or(core::TRAIN_DEFAULT_MINUTES);
    if !(core::TRAIN_MIN_MINUTES..=core::TRAIN_MAX_MINUTES).contains(&asked) {
        return Err(bad(format!(
            "`minutes` must be {}-{} (1 hour to 30 days)",
            core::TRAIN_MIN_MINUTES,
            core::TRAIN_MAX_MINUTES
        )));
    }
    let minutes = clamp_train_minutes(asked);
    let until = Utc::now() + Duration::minutes(minutes as i64);
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let cmd = issue_command(
        &st,
        &mut tx,
        id,
        CommandType::AppControlTrain,
        &json!({"duration_minutes": minutes, "note": b.note}),
        (minutes as i64 * 60).max(86400),
    )
    .await?;
    let run = db::start_training(
        &mut tx,
        st.tenant_id,
        id,
        until,
        b.note.as_deref(),
        cmd.id,
        &me,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_control.training_start",
        &format!("device:{id}"),
        json!({"minutes": minutes, "until": until, "note": b.note, "command_id": cmd.id}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(run)))
}

pub async fn stop_training(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    device_in_scope(&st, id).await?;
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let was = db::stop_training(&mut tx, st.tenant_id, id, &me).await?;
    let cmd = issue_command(
        &st,
        &mut tx,
        id,
        CommandType::AppControlTrain,
        &json!({"duration_minutes": 0}),
        7 * 86400,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_control.training_stop",
        &format!("device:{id}"),
        json!({"was_running": was, "command_id": cmd.id}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct SuspendBody {
    /// 0 ends a suspension; at most 7 days.
    minutes: u32,
    #[serde(default)]
    reason: Option<String>,
}

pub async fn suspend(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<SuspendBody>,
) -> ApiResult<(StatusCode, Json<Suspended>)> {
    device_in_scope(&st, id).await?;
    check_len("reason", b.reason.as_deref(), 500)?;
    if b.minutes > SUSPEND_MAX_MINUTES {
        return Err(bad("`minutes` is 0-10080 (7 days)"));
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let cmd = issue_command(
        &st,
        &mut tx,
        id,
        CommandType::AppControlSuspend,
        &json!({"minutes": b.minutes}),
        7 * 86400,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        if b.minutes == 0 {
            "app_control.suspend_end"
        } else {
            "app_control.suspend"
        },
        &format!("device:{id}"),
        json!({"minutes": b.minutes, "reason": b.reason, "command_id": cmd.id}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(Suspended { command_id: cmd.id })))
}

// =============================================================================================
// Approval requests
// =============================================================================================

#[derive(Deserialize)]
pub struct RequestsQuery {
    #[serde(default)]
    device_id: Option<Uuid>,
    #[serde(default)]
    open: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
}

async fn expire(st: &AppState) -> ApiResult<()> {
    let mut tx = st.pool.begin().await?;
    for id in db::expire_requests(&mut tx, st.tenant_id).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            "system",
            "app_control.request_expired",
            &format!("app_control_request:{id}"),
            json!({"request_id": id}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn requests(
    State(st): State<AppState>,
    Query(q): Query<RequestsQuery>,
) -> ApiResult<Json<Vec<db::Request>>> {
    expire(&st).await?;
    let groups = scope();
    Ok(Json(
        db::requests(
            &st.pool,
            st.tenant_id,
            q.device_id,
            q.open.unwrap_or(false),
            groups.as_deref(),
            page_limit(q.limit),
        )
        .await?,
    ))
}

#[derive(Deserialize)]
pub struct ApproveBody {
    /// Allow on this device for this long (default: what the user asked for).
    #[serde(default)]
    minutes: Option<u32>,
    /// Instead: add the program to this list's draft (and publish it when `publish` is true).
    #[serde(default)]
    add_to_list: Option<Uuid>,
    #[serde(default)]
    publish: Option<bool>,
    #[serde(default)]
    note: Option<String>,
}

pub async fn approve_request(
    State(st): State<AppState>,
    Path(rid): Path<Uuid>,
    Json(b): Json<ApproveBody>,
) -> ApiResult<Json<db::Request>> {
    check_len("note", b.note.as_deref(), 500)?;
    expire(&st).await?;
    let mut tx = st.pool.begin().await?;
    let r = db::get_request(&mut tx, st.tenant_id, rid)
        .await?
        .ok_or(ApiError::NotFound)?;
    device_in_scope(&st, r.device_id).await?;
    if r.status != "pending" {
        return Err(ApiError::Conflict(format!(
            "the request is {}, not pending",
            r.status
        )));
    }
    let program = r.program.0.clone();
    let rule = program
        .strongest_rule()
        .ok_or_else(|| bad("the request carries no identity to allow"))?;
    let me = actor();
    let (until, cmd_id, list_id) = match b.add_to_list {
        Some(list_id) => {
            unscoped()?;
            let list = db::get_list(&mut tx, st.tenant_id, list_id)
                .await?
                .ok_or_else(|| bad("no such list"))?;
            if list.kind != "allow" {
                return Err(bad("approve into an allow list"));
            }
            rule.validate(true).map_err(bad)?;
            let (eid, _) = db::add_entry(
                &mut tx,
                list_id,
                db::NewEntry {
                    name: &program.display_name(),
                    action: "allow",
                    rule: &rule,
                    app_key: None,
                    notify_on_use: false,
                    notify_on_block: true,
                    source: "request",
                    app_source_id: None,
                },
                &me,
            )
            .await?;
            db::decide(
                &mut tx,
                st.tenant_id,
                list_id,
                &r.identity_key,
                "approved",
                Some(&rule),
                "manual",
                &me,
            )
            .await?;
            if b.publish.unwrap_or(false) {
                publish_in(&st, &mut tx, list_id, Some("approved request"), &me).await?;
            }
            audit::append(
                &mut tx,
                st.tenant_id,
                &me,
                "app_list.entry_add",
                &format!("app_list:{list_id}"),
                json!({"entry": eid, "match": rule, "source": "request", "request_id": rid}),
            )
            .await?;
            (None, None, Some(list_id))
        }
        None => {
            let minutes = b.minutes.unwrap_or(r.minutes as u32);
            if minutes == 0 || minutes > ALLOW_MAX_MINUTES {
                return Err(bad("`minutes` is 1-129600 (90 days)"));
            }
            let until = Utc::now() + Duration::minutes(minutes as i64);
            let cmd = issue_command(
                &st,
                &mut tx,
                r.device_id,
                CommandType::AppControlAllow,
                &json!({"match": rule, "name": program.display_name(), "until": until, "request_id": rid}),
                7 * 86400,
            )
            .await?;
            (Some(until), Some(cmd.id), None)
        }
    };
    let out = db::decide_request(
        &mut tx,
        st.tenant_id,
        rid,
        true,
        &me,
        b.note.as_deref(),
        until,
        cmd_id,
        list_id,
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("the request is no longer pending".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_control.request_approved",
        &format!("device:{}", r.device_id),
        json!({"request_id": rid, "program": program.display_name(), "until": until,
               "command_id": cmd_id, "list_id": list_id, "note": b.note}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct DenyBody {
    #[serde(default)]
    note: Option<String>,
}

pub async fn deny_request(
    State(st): State<AppState>,
    Path(rid): Path<Uuid>,
    Json(b): Json<DenyBody>,
) -> ApiResult<Json<db::Request>> {
    check_len("note", b.note.as_deref(), 500)?;
    expire(&st).await?;
    let mut tx = st.pool.begin().await?;
    let r = db::get_request(&mut tx, st.tenant_id, rid)
        .await?
        .ok_or(ApiError::NotFound)?;
    device_in_scope(&st, r.device_id).await?;
    let me = actor();
    let out = db::decide_request(
        &mut tx,
        st.tenant_id,
        rid,
        false,
        &me,
        b.note.as_deref(),
        None,
        None,
        None,
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("the request is no longer pending".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_control.request_denied",
        &format!("device:{}", r.device_id),
        json!({"request_id": rid, "program": r.program.0.display_name(), "note": b.note}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(out))
}

// =============================================================================================
// Background: auto-approve, expiry, retention
// =============================================================================================

/// Every 15 minutes: run auto-approve rules of allow lists, expire requests, prune old data.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(900));
        loop {
            every.tick().await;
            if let Err(e) = tick(&st).await {
                tracing::warn!(error = ?e, "app control round failed");
            }
        }
    });
}

pub async fn tick(st: &AppState) -> ApiResult<()> {
    expire(st).await?;
    if let Err(e) = crate::app_approve::reconcile(st, "system").await {
        tracing::warn!(error = ?e, "approving catalog apps in app control failed");
    }
    for list in db::lists(&st.pool, st.tenant_id, None).await? {
        if list.kind == "allow" {
            if let Err(e) = run_auto_approve(st, &list, "system").await {
                tracing::warn!(list = %list.id, error = ?e, "auto-approve failed");
            }
            if let Err(e) = crate::self_update::sync(st, &list, "system").await {
                tracing::warn!(list = %list.id, error = ?e, "apps that update themselves not brought up to date");
            }
            if let Err(e) = crate::trace_learning::round(st, &list).await {
                tracing::warn!(list = %list.id, error = ?e, "learning from install traces failed");
            }
        }
    }
    if let Err(e) = crate::training::round(st).await {
        tracing::warn!(error = ?e, "training installs failed");
    }
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let mut tx = st.pool.begin().await?;
    db::prune(
        &mut tx,
        st.tenant_id,
        v.int("app_control.observation_days"),
        v.int("app_control.event_days"),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

// =============================================================================================
// Quiet reporting (PLAN.md, "Quiet reporting: special handling for noisy apps")
// =============================================================================================

#[derive(Deserialize)]
pub struct QuietQuery {
    #[serde(default)]
    days: Option<i64>,
    #[serde(default)]
    rule: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

/// `GET /api/v1/app-control/quiet`: per rule, the devices, the groups reported and what was
/// counted without reporting; and the reported groups, newest first.
pub async fn quiet(
    State(st): State<AppState>,
    Query(q): Query<QuietQuery>,
) -> ApiResult<Json<QuietAnswer>> {
    let days = q.days.unwrap_or(30).clamp(1, 400);
    let since = (Utc::now() - chrono::Duration::days(days)).date_naive();
    let rules = db::quiet_by_rule(&st.pool, st.tenant_id, since).await?;
    let groups = db::quiet_groups(
        &st.pool,
        st.tenant_id,
        since,
        q.rule.as_deref(),
        q.limit.unwrap_or(200).clamp(1, 1000),
    )
    .await?;
    Ok(Json(QuietAnswer {
        since,
        rules,
        groups,
    }))
}
