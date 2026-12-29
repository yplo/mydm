// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Application templates an admin makes (docs/design/application-templates-pre-approved-app-
//! bundles.md, "Build spec: own templates"): from scratch, as a copy, from tracked apps, from what
//! a group's App Store offers, or from a file. They have the format of the built-in ones and are
//! applied by the same code (`app_templates::apply`); this module makes, checks and keeps them.
//!
//! Changing or deleting a template changes nothing on any device: each group keeps what the
//! template was when it was applied, and the difference is shown until an admin applies again.

use crate::app_templates::{
    is_preset, templates, AppTemplate, LinuxRef, Source, TemplateApp, TemplateRuntime,
    TemplateSummary, WindowsRef, CATEGORIES,
};
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{DateTime, Utc};
use mdm_core::platform::Platform;
use mdm_db::{app_templates as items, app_updates, audit, groups, own_app_templates as db};
use mdm_feeds::{presets::Preset, FeedKind};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Every own template's ID starts with this, and no built-in one ever does (a test in
/// `app_templates.rs` and schema/app-templates/README.md).
const PREFIX: &str = "own-";
const FORMAT: u32 = 1;
const MAX_TEMPLATES: usize = 200;
const MAX_APPS: usize = 200;
/// Longest app or runtime key; the setting `tpl-own-...-<key>` stays within 100 characters.
const MAX_KEY: usize = 40;

pub(crate) fn is_own(id: &str) -> bool {
    id.starts_with(PREFIX)
}

/// The template in a row, with the row's ID and name.
pub(crate) fn parsed(row: db::OwnTemplate) -> ApiResult<AppTemplate> {
    let mut t: AppTemplate = serde_json::from_value(row.body)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("template {}: {e}", row.id)))?;
    t.id = row.id;
    t.name = row.name;
    Ok(t)
}

fn bad<T>(message: impl Into<String>) -> ApiResult<T> {
    Err(ApiError::BadRequest(message.into()))
}

/// Templates are for every group, like tracked apps.
fn refuse_scoped() -> ApiResult<()> {
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message:
                "application templates are for every group: not for a caller scoped to some groups",
        });
    }
    Ok(())
}

// ---------- checks ----------

/// Text of one line, at most `max` characters.
fn check_text(field: &str, v: &str, min: usize, max: usize) -> Result<(), String> {
    let n = v.chars().count();
    if n < min || n > max {
        return Err(if min == 0 {
            format!("{field}: up to {max} characters")
        } else {
            format!("{field}: {min} to {max} characters")
        });
    }
    if v.chars().any(char::is_control) {
        return Err(format!("{field}: no line breaks or control characters"));
    }
    Ok(())
}

fn check_link(field: &str, v: &str) -> Result<(), String> {
    check_text(field, v, 0, 500)?;
    if v.is_empty() || mdm_feeds::net::parse(v).is_some_and(|u| u.scheme() == "https") {
        return Ok(());
    }
    Err(format!("{field}: an https address, or empty"))
}

fn check_key(field: &str, v: &str) -> Result<(), String> {
    let ok = (1..=MAX_KEY).contains(&v.len())
        && v.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && v.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-_".contains(c));
    if ok {
        return Ok(());
    }
    Err(format!(
        "{field} `{v}`: lower-case letters, digits, `.`, `-` and `_`, up to {MAX_KEY}"
    ))
}

/// The same characters tracking a package allows (`app_updates::track_source`).
fn check_package(field: &str, v: &str) -> Result<(), String> {
    let ok = (1..=200).contains(&v.len())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c));
    if ok {
        return Ok(());
    }
    Err(format!(
        "{field} `{v}`: a package ID of letters, digits, `.`, `_`, `+` and `-`"
    ))
}

/// What is wrong with a runtime package of a template, built-in or own.
pub(crate) fn runtime_problem(r: &TemplateRuntime, presets: &[Preset]) -> Option<String> {
    use mdm_core::runtimes::Kind;
    let rt = &r.runtime;
    if rt.runtime == Kind::Unknown {
        return Some("a runtime this server doesn't know".into());
    }
    if !["x64", "x86", "arm64"].contains(&rt.arch.as_str()) {
        return Some("arch is x64, x86 or arm64".into());
    }
    if rt.os.is_empty() {
        return Some("names no release (`os`)".into());
    }
    let windows = r.source.platform() == "windows";
    if rt.os.iter().any(|o| (o.id == "windows") != windows) {
        return Some("`os` names systems its package isn't for".into());
    }
    if !windows && r.feeds.is_empty() {
        return Some("a Linux package names its feeds".into());
    }
    for f in &r.feeds {
        match presets.iter().find(|p| p.id == *f) {
            None => return Some(format!("no feed preset `{f}`")),
            Some(p) if !r.source.takes(FeedKind::parse(&p.kind)) => {
                return Some(format!("the feed `{f}` has no packages of this kind"))
            }
            Some(_) => {}
        }
    }
    if rt.release.is_some() != (rt.runtime == Kind::DotnetFramework) {
        return Some("`release` is for .NET Framework, and needed there".into());
    }
    None
}

/// A feed the server has, as far as the checks need it.
struct Known<'a> {
    name: &'a str,
    kind: FeedKind,
}

/// Everything a template from outside is held to. Feeds are named, never addressed: only presets
/// and feeds this server already has count, so a file can't bring in a new source of software.
fn problems(t: &AppTemplate, presets: &[Preset], feeds: &[Known]) -> Vec<String> {
    let mut out = Vec::new();
    let mut check = |r: Result<(), String>| {
        if let Err(e) = r {
            out.push(e);
        }
    };
    if t.app_template_format != FORMAT {
        check(Err(format!(
            "app_template_format: this server reads format {FORMAT}"
        )));
    }
    check(check_text("name", &t.name, 1, 100));
    if t.name.trim() != t.name {
        check(Err("name: no spaces at the start or end".into()));
    }
    if t.description.chars().count() > 2000 {
        check(Err("description: up to 2000 characters".into()));
    }
    if t.category != "other" && !CATEGORIES.contains(&t.category.as_str()) {
        check(Err(format!(
            "category: one of {}, other",
            CATEGORIES.join(", ")
        )));
    }
    if !["open_source", "freeware", "other"].contains(&t.licensing.as_str()) {
        check(Err("licensing: open_source, freeware or other".into()));
    }
    if t.apps.is_empty() || t.apps.len() > MAX_APPS {
        check(Err(format!("apps: 1 to {MAX_APPS}")));
    }
    let mut keys = BTreeSet::new();
    let mut runtime_keys = BTreeSet::new();
    for a in &t.apps {
        let at = |what: &str| format!("app `{}`: {what}", a.key);
        check(check_key("app key", &a.key));
        if !keys.insert(a.key.as_str()) {
            check(Err(at("the key is there twice")));
        }
        check(check_text(&at("name"), &a.name, 1, 100));
        check(check_link(&at("homepage"), &a.homepage));
        check(check_link(
            &at("homepage_linux"),
            a.homepage_linux.as_deref().unwrap_or(""),
        ));
        check(check_text(&at("licence"), &a.licence, 0, 100));
        check(check_text(&at("group"), &a.group, 0, 60));
        check(check_text(
            &at("note"),
            a.note.as_deref().unwrap_or(""),
            0,
            500,
        ));
        if !["open_source", "freeware", "other"].contains(&a.licence_kind.as_str()) {
            check(Err(at("licence_kind: open_source, freeware or other")));
        } else if t.licensing == "open_source" && a.licence_kind != "open_source" {
            check(Err(at("not open source, but the template says it is")));
        }
        if a.maturity
            .as_deref()
            .is_some_and(|m| !["alpha", "beta"].contains(&m))
        {
            check(Err(at("maturity: alpha or beta")));
        }
        let plain = a.windows.is_some() || a.linux.is_some();
        if a.packages().is_empty() {
            check(Err(at("no package")));
        } else if plain && !a.runtimes.is_empty() {
            check(Err(at("either `runtimes` or packages for the App Store")));
        }
        if a.windows
            .as_ref()
            .is_some_and(|w| w.winget.is_some() == w.chocolatey.is_some())
        {
            check(Err(at("windows: a winget or a Chocolatey package")));
        }
        if a.packages().len() > 40 {
            check(Err(at("up to 40 packages")));
        }
        for p in a.packages() {
            check(check_package(&at("package"), p.id));
        }
        for r in &a.runtimes {
            check(check_key("runtime key", &r.key));
            if !runtime_keys.insert(r.key.as_str()) {
                check(Err(at(&format!("the runtime `{}` is there twice", r.key))));
            }
            check(check_text(&at("runtime name"), &r.name, 1, 100));
            if let Some(e) = runtime_problem(r, presets) {
                check(Err(at(&format!("runtime `{}`: {e}", r.key))));
            }
            if let Some(Err(ApiError::BadRequest(e))) =
                r.prefs.as_ref().map(crate::app_updates::check_prefs)
            {
                check(Err(at(&format!("runtime `{}`: {e}", r.key))));
            }
            let ok = r.variant.len() <= 40
                && r.variant
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-".contains(c));
            if !ok {
                check(Err(at("variant: lower-case letters, digits, . and -")));
            }
        }
        // An app waits under its key, or under its runtimes' keys.
        if a.runtimes.is_empty() && !runtime_keys.insert(a.key.as_str()) {
            check(Err(at("a runtime has the same key")));
        }
        if a.feeds.len() > 20 {
            check(Err(at("up to 20 feeds")));
        }
        for f in &a.feeds {
            let kinds: Vec<FeedKind> = match presets.iter().find(|p| p.id == *f) {
                Some(p) => vec![FeedKind::parse(&p.kind)],
                None => feeds
                    .iter()
                    .filter(|x| x.name == f)
                    .map(|x| x.kind)
                    .collect(),
            };
            if kinds.is_empty() {
                check(Err(at(&format!(
                    "no feed `{f}`: name a feed preset or a feed of this server (Settings, App feeds)"
                ))));
            } else if !a
                .packages()
                .iter()
                .any(|p| kinds.iter().any(|k| p.source.takes(*k)))
            {
                check(Err(at(&format!("the feed `{f}` has none of its packages"))));
            }
        }
    }
    out
}

/// Check a template and that its name is free (`id`: the template being changed).
async fn check(st: &AppState, t: &AppTemplate, id: Option<&str>) -> ApiResult<()> {
    let presets = mdm_feeds::presets::all();
    let feeds = app_updates::feeds(&st.pool, st.tenant_id).await?;
    let known: Vec<Known> = feeds
        .iter()
        .map(|f| Known {
            name: &f.name,
            kind: FeedKind::parse(&f.kind),
        })
        .collect();
    let mut found = problems(t, &presets, &known);
    if !found.is_empty() {
        let more = found.len().saturating_sub(10);
        found.truncate(10);
        if more > 0 {
            found.push(format!("and {more} more"));
        }
        return bad(found.join("; "));
    }
    // Policies are named after the template, so two never share a name.
    let name = t.name.to_lowercase();
    let builtin = templates(st).iter().any(|x| x.name.to_lowercase() == name);
    let own = db::list(&st.pool, st.tenant_id).await?;
    if id.is_none() && own.len() >= MAX_TEMPLATES {
        return Err(ApiError::Conflict(format!(
            "there are {MAX_TEMPLATES} own templates already; delete one first"
        )));
    }
    if builtin
        || own
            .iter()
            .any(|x| Some(x.id.as_str()) != id && x.name.to_lowercase() == name)
    {
        return Err(name_taken(&t.name));
    }
    Ok(())
}

fn name_taken(name: &str) -> ApiError {
    ApiError::Conflict(format!("a template named `{name}` exists already"))
}

// ---------- making, changing, deleting ----------

/// Lower-case letters and digits with single hyphens; empty when the text has none.
fn slug(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.to_lowercase().chars() {
        if out.len() >= max {
            break;
        }
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

async fn store(st: &AppState, mut t: AppTemplate, action: &str) -> ApiResult<TemplateSummary> {
    check(st, &t, None).await?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let base = match slug(&t.name, 32) {
        s if s.is_empty() => "template".to_string(),
        s => s,
    };
    let mut id = format!("{PREFIX}{base}");
    let mut n = 2;
    while db::id_taken(&mut tx, st.tenant_id, &id).await? {
        id = format!("{PREFIX}{base}-{n}");
        n += 1;
    }
    t.id = id.clone();
    let row = db::insert(&mut tx, st.tenant_id, &id, &t.name, &json!(t), &actor)
        .await?
        .ok_or_else(|| name_taken(&t.name))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        action,
        &format!("app_template:{id}"),
        json!({"name": t.name, "apps": t.apps.iter().map(|a| &a.key).collect::<Vec<_>>()}),
    )
    .await?;
    tx.commit().await?;
    TemplateSummary::own(row)
}

/// `POST /api/v1/app-templates`: make a template of your own. The body has the format of
/// `GET /api/v1/app-templates/{id}`; its `id` is ignored and a new one given.
pub async fn create(
    State(st): State<AppState>,
    Json(t): Json<AppTemplate>,
) -> ApiResult<(StatusCode, Json<TemplateSummary>)> {
    refuse_scoped()?;
    let made = store(&st, t, "app_template.created").await?;
    Ok((StatusCode::CREATED, Json(made)))
}

#[derive(Serialize)]
pub struct Imported {
    template: TemplateSummary,
    /// Fields of the file this server doesn't know and left out, as paths.
    ignored: Vec<String>,
}

/// `POST /api/v1/app-templates/import`: add a template from a file (the answer of
/// `GET /api/v1/app-templates/{id}`, of this or another server). Always a new template; refused
/// unless every feed it names is a feed preset or a feed this server has.
pub async fn import(
    State(st): State<AppState>,
    Json(file): Json<Value>,
) -> ApiResult<(StatusCode, Json<Imported>)> {
    refuse_scoped()?;
    match file.get("app_template_format").and_then(Value::as_u64) {
        Some(n) if n == u64::from(FORMAT) => {}
        Some(n) => {
            return bad(format!(
                "app_template_format {n}: this server reads format {FORMAT}"
            ))
        }
        None => return bad("not an application template: `app_template_format` is missing"),
    }
    let t: AppTemplate = serde_json::from_value(file.clone())
        .map_err(|e| ApiError::BadRequest(format!("the template doesn't fit: {e}")))?;
    let mut ignored = Vec::new();
    unknown_fields("", &file, &json!(t), &mut ignored);
    ignored.truncate(50);
    let template = store(&st, t, "app_template.imported").await?;
    Ok((StatusCode::CREATED, Json(Imported { template, ignored })))
}

/// The fields of `file` that aren't in `read`; empty and null ones are not worth a word.
fn unknown_fields(path: &str, file: &Value, read: &Value, out: &mut Vec<String>) {
    match (file, read) {
        (Value::Object(f), Value::Object(r)) => {
            for (k, v) in f {
                let at = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match r.get(k) {
                    Some(x) => unknown_fields(&at, v, x, out),
                    None => {
                        let empty = v.is_null()
                            || v.as_str() == Some("")
                            || v.as_array().is_some_and(Vec::is_empty);
                        if !empty {
                            out.push(at);
                        }
                    }
                }
            }
        }
        (Value::Array(f), Value::Array(r)) => {
            for (i, (v, x)) in f.iter().zip(r).enumerate() {
                unknown_fields(&format!("{path}[{i}]"), v, x, out);
            }
        }
        _ => {}
    }
}

/// `PUT /api/v1/app-templates/{id}`: replace a template of your own; `If-Match` with its
/// `revision` refuses a stale change (`412`). Groups it was applied to stay as they are.
pub async fn update(
    State(st): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(mut t): Json<AppTemplate>,
) -> ApiResult<Json<TemplateSummary>> {
    refuse_scoped()?;
    refuse_builtin(&st, &id)?;
    let expect = crate::web_apps::if_match(&headers)?;
    let before = parsed(
        db::get(&st.pool, st.tenant_id, &id)
            .await?
            .ok_or(ApiError::NotFound)?,
    )?;
    check(&st, &t, Some(&id)).await?;
    t.id = id.clone();
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let row = db::update(
        &mut tx,
        st.tenant_id,
        &id,
        &t.name,
        &json!(t),
        expect,
        &actor,
    )
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => name_taken(&t.name),
        _ => ApiError::Db(e),
    })?
    .ok_or(ApiError::NotFound)?
    .map_err(|now| {
        ApiError::PreconditionFailed(format!(
            "the template was changed meanwhile (revision {now}); load it again"
        ))
    })?;
    let gone = |a: &AppTemplate, b: &AppTemplate| -> Vec<String> {
        a.apps
            .iter()
            .filter(|x| !b.apps.iter().any(|y| y.key == x.key))
            .map(|x| x.key.clone())
            .collect()
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app_template.updated",
        &format!("app_template:{id}"),
        json!({"name": t.name, "revision": row.revision, "added": gone(&t, &before),
               "removed": gone(&before, &t)}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(TemplateSummary::own(row)?))
}

/// `DELETE /api/v1/app-templates/{id}`: delete a template of your own. What it put on groups
/// stays: tracked apps, policies, and apps still waiting for their first version.
pub async fn delete(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    refuse_scoped()?;
    refuse_builtin(&st, &id)?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let name = db::delete(&mut tx, st.tenant_id, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app_template.deleted",
        &format!("app_template:{id}"),
        json!({"name": name}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

fn refuse_builtin(st: &AppState, id: &str) -> ApiResult<()> {
    if templates(st).iter().any(|t| t.id == id) {
        return Err(ApiError::Conflict(
            "a built-in template can't be changed: copy it and change the copy".into(),
        ));
    }
    Ok(())
}

// ---------- groups it was applied to ----------

/// An app in a difference.
#[derive(Serialize)]
pub struct AppName {
    key: String,
    name: String,
}

impl From<&TemplateApp> for AppName {
    fn from(a: &TemplateApp) -> AppName {
        AppName {
            key: a.key.clone(),
            name: a.name.clone(),
        }
    }
}

/// How a group differs from an own template since it was last applied there.
#[derive(Serialize)]
pub struct GroupDifference {
    group_id: Uuid,
    group_name: String,
    /// The template's revision when it was applied, and now.
    revision: i64,
    current_revision: i64,
    applied_by: String,
    applied_at: DateTime<Utc>,
    /// Apps the template didn't have then: applying again adds them.
    added: Vec<AppName>,
    /// Apps with another package or feed since: applying again adds that package; the one the
    /// group has stays in its policy.
    changed: Vec<AppName>,
    /// Apps no longer in the template: the group keeps them until they are taken out of its
    /// policy.
    removed: Vec<AppName>,
    /// Apps the template had then and the group didn't get (left out, a preview, not in a feed).
    left_out: Vec<AppName>,
}

/// `GET /api/v1/app-templates/{id}/groups`: the groups an own template was applied to, and what
/// has changed in it since. Built-in templates keep no such record (`404`).
pub async fn groups(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<GroupDifference>>> {
    let row = db::get(&st.pool, st.tenant_id, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let revision = row.revision;
    let t = parsed(row)?;
    let names: BTreeMap<Uuid, String> = groups::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|g| (g.id, g.name))
        .collect();
    let scope = crate::rbac::scope();
    let mut out = Vec::new();
    for a in db::applied(&st.pool, st.tenant_id, &id).await? {
        let visible = scope.as_ref().is_none_or(|s| s.contains(&a.group_id));
        let Some(group_name) = names.get(&a.group_id).filter(|_| visible) else {
            continue;
        };
        let had = apps_of(&a)?;
        let seen: Vec<String> =
            serde_json::from_value(a.seen).map_err(|e| ApiError::Internal(e.into()))?;
        let d = difference(&t.apps, &had, &seen);
        out.push(GroupDifference {
            group_id: a.group_id,
            group_name: group_name.clone(),
            revision: a.revision,
            current_revision: revision,
            applied_by: a.applied_by,
            applied_at: a.applied_at,
            added: d.added,
            changed: d.changed,
            removed: d.removed,
            left_out: d.left_out,
        });
    }
    Ok(Json(out))
}

struct Difference {
    added: Vec<AppName>,
    changed: Vec<AppName>,
    removed: Vec<AppName>,
    left_out: Vec<AppName>,
}

/// `now`: the template's apps; `had`: the apps the group got; `seen`: every key it had then.
fn difference(now: &[TemplateApp], had: &[TemplateApp], seen: &[String]) -> Difference {
    let of = |key: &str| had.iter().find(|h| h.key == key);
    let pick = |f: &dyn Fn(&TemplateApp) -> bool| -> Vec<AppName> {
        now.iter().filter(|a| f(a)).map(AppName::from).collect()
    };
    Difference {
        added: pick(&|a| of(&a.key).is_none() && !seen.contains(&a.key)),
        changed: pick(&|a| of(&a.key).is_some_and(|h| !same_packages(h, a))),
        left_out: pick(&|a| of(&a.key).is_none() && seen.contains(&a.key)),
        removed: had
            .iter()
            .filter(|h| !now.iter().any(|a| a.key == h.key))
            .map(AppName::from)
            .collect(),
    }
}

/// Whether applying either would track the same packages from the same feeds.
fn same_packages(a: &TemplateApp, b: &TemplateApp) -> bool {
    a.windows == b.windows && a.linux == b.linux && a.feeds == b.feeds && a.runtimes == b.runtimes
}

fn apps_of(a: &db::Applied) -> ApiResult<Vec<TemplateApp>> {
    serde_json::from_value(a.apps.clone()).map_err(|e| ApiError::Internal(e.into()))
}

/// Keep what a template was when it was applied to a group (`app_templates::apply`): the apps
/// `taken` now, and those of earlier applications that weren't taken again.
pub(crate) async fn keep_applied(
    conn: &mut PgConnection,
    st: &AppState,
    t: &AppTemplate,
    revision: i64,
    group_id: Uuid,
    taken: &BTreeSet<&str>,
    actor: &str,
) -> ApiResult<()> {
    let earlier = match db::applied_to(conn, st.tenant_id, &t.id, group_id).await? {
        Some(a) => apps_of(&a)?,
        None => vec![],
    };
    let mut apps: Vec<&TemplateApp> = t
        .apps
        .iter()
        .filter(|a| taken.contains(a.key.as_str()))
        .collect();
    apps.extend(earlier.iter().filter(|a| !taken.contains(a.key.as_str())));
    let row = db::Applied {
        template_id: t.id.clone(),
        group_id,
        revision,
        category: t.category.clone(),
        apps: json!(apps),
        seen: json!(t.apps.iter().map(|a| &a.key).collect::<Vec<_>>()),
        applied_by: actor.to_string(),
        applied_at: Utc::now(),
    };
    db::record_applied(conn, st.tenant_id, &row).await?;
    Ok(())
}

/// How an own template's waiting app goes into its policy (store category, runtime), from what
/// the template was when it was applied. `None`: that has another package under this key now.
pub(crate) async fn offered_as(
    st: &AppState,
    item: &items::Item,
) -> ApiResult<Option<(Option<String>, Option<mdm_core::runtimes::Runtime>)>> {
    let mut conn = st.pool.acquire().await?;
    let applied = db::applied_to(&mut conn, st.tenant_id, &item.template_id, item.group_id).await?;
    drop(conn);
    let source = app_updates::any_source(&st.pool, st.tenant_id, item.source_id).await?;
    let (Some(applied), Some(source)) = (applied, source) else {
        return Ok(None);
    };
    let apps = apps_of(&applied)?;
    let kind = FeedKind::parse(&source.feed_kind);
    for p in apps.iter().flat_map(|a| {
        a.packages()
            .into_iter()
            .map(|p| (a.key.as_str(), p))
            .collect::<Vec<_>>()
    }) {
        let (app_key, p) = p;
        let key = p.runtime.map_or(app_key, |r| r.key.as_str());
        if key == item.app_key
            && p.source.takes(kind)
            && p.id.eq_ignore_ascii_case(&source.package_id)
            && p.variant() == source.variant
        {
            let category = Some(applied.category.as_str())
                .filter(|c| *c != "other")
                .map(|c| crate::app_templates::store_category(c).to_string());
            return Ok(Some((category, p.runtime.map(|r| r.runtime.clone()))));
        }
    }
    Ok(None)
}

// ---------- drafts ----------

/// What to make a draft from: exactly one of `template`, `sources` and `group_id`.
#[derive(Deserialize)]
pub struct DraftFrom {
    /// A template to copy, built-in or own.
    #[serde(default)]
    template: Option<String>,
    /// Tracked apps (`GET /api/v1/app-updates/sources`).
    #[serde(default)]
    sources: Option<Vec<Uuid>>,
    /// The apps this group's App Store offers now.
    #[serde(default)]
    group_id: Option<Uuid>,
    /// The draft's name.
    #[serde(default)]
    name: Option<String>,
}

#[derive(Serialize)]
pub struct Draft {
    /// The template to look over, change and send to `POST /api/v1/app-templates`.
    template: AppTemplate,
    /// Apps that can't be in a template, and why.
    skipped: Vec<Skipped>,
}

#[derive(Serialize)]
pub struct Skipped {
    name: String,
    /// `upload` (not from a feed), `feed_kind` (a kind of feed templates don't use) or `variant`
    /// (one line of a package, such as an older version).
    reason: &'static str,
}

/// `POST /api/v1/app-templates/draft`: a template made from another one, from tracked apps or
/// from a group's App Store, to look over first. Nothing is stored.
pub async fn draft(State(st): State<AppState>, Json(b): Json<DraftFrom>) -> ApiResult<Json<Draft>> {
    refuse_scoped()?;
    let mut skipped = Vec::new();
    let mut template = match (b.template, b.sources, b.group_id) {
        (Some(id), None, None) => crate::app_templates::find(&st, &id).await?.0,
        (None, Some(ids), None) => {
            if ids.is_empty() || ids.len() > MAX_APPS {
                return bad(format!("sources: 1 to {MAX_APPS}"));
            }
            let all = app_updates::sources(&st.pool, st.tenant_id).await?;
            let mut chosen = Vec::new();
            for id in &ids {
                match all.iter().find(|s| s.id == *id) {
                    Some(s) => chosen.push(s.clone()),
                    None => return bad(format!("sources: no tracked app {id}")),
                }
            }
            from_sources(&st, &chosen, &mut skipped).await?
        }
        (None, None, Some(group)) => {
            if !crate::rbac::grants("policy.view") {
                return Err(ApiError::Forbidden {
                    code: "forbidden",
                    message: "reading a group's apps needs policy.view",
                });
            }
            let known = groups::list(&st.pool, st.tenant_id).await?;
            if !known.iter().any(|g| g.id == group) {
                return Err(ApiError::NotFound);
            }
            let chosen = store_apps(&st, group, &mut skipped).await?;
            from_sources(&st, &chosen, &mut skipped).await?
        }
        _ => return bad("one of template, sources and group_id"),
    };
    template.id = String::new();
    if let Some(name) = b.name {
        template.name = name;
    }
    Ok(Json(Draft { template, skipped }))
}

/// The tracked apps behind the App Store entries a group's Windows and Linux devices get.
async fn store_apps(
    st: &AppState,
    group: Uuid,
    skipped: &mut Vec<Skipped>,
) -> ApiResult<Vec<app_updates::Source>> {
    let all = app_updates::sources(&st.pool, st.tenant_id).await?;
    let mut out: Vec<app_updates::Source> = Vec::new();
    let mut without = BTreeSet::new();
    for platform in [Platform::Windows, Platform::Linux] {
        for s in crate::effective::group_settings(st, Some(group), platform).await? {
            if s.type_name() != "desktop.store_app" {
                continue;
            }
            let app: Option<Uuid> = s.value["mdm"]["app_id"]
                .as_str()
                .and_then(|x| x.parse().ok());
            match app.and_then(|a| all.iter().find(|x| x.app_id == a)) {
                Some(x) if out.iter().any(|o| o.id == x.id) => {}
                Some(x) => out.push(x.clone()),
                None => {
                    without.insert(s.value["name"].as_str().unwrap_or(&s.id).to_string());
                }
            }
        }
    }
    skipped.extend(without.into_iter().map(|name| Skipped {
        name,
        reason: "upload",
    }));
    Ok(out)
}

/// A template of tracked apps. What the built-in templates say about a package (name, licence,
/// link, the same app on the other platform) is taken over; the rest is left for the admin.
async fn from_sources(
    st: &AppState,
    sources: &[app_updates::Source],
    skipped: &mut Vec<Skipped>,
) -> ApiResult<AppTemplate> {
    let presets = mdm_feeds::presets::all();
    let feeds = app_updates::feeds(&st.pool, st.tenant_id).await?;
    let builtin = templates(st);
    let mut apps: Vec<TemplateApp> = Vec::new();
    for s in sources {
        let skip = |reason| Skipped {
            name: s.name.clone(),
            reason,
        };
        let Some(src) = Source::of(FeedKind::parse(&s.feed_kind)) else {
            skipped.push(skip("feed_kind"));
            continue;
        };
        if !s.variant.is_empty() {
            skipped.push(skip("variant"));
            continue;
        }
        let feed = feeds
            .iter()
            .find(|f| f.id == s.feed_id)
            .and_then(|f| presets.iter().find(|p| is_preset(f, p)))
            .map_or_else(|| s.feed_name.clone(), |p| p.id.clone());
        let known = builtin.iter().flat_map(|t| &t.apps).find(|a| {
            a.packages().iter().any(|p| {
                p.runtime.is_none() && p.source == src && p.id.eq_ignore_ascii_case(&s.package_id)
            })
        });
        add_package(&mut apps, known, src, &s.package_id, &s.name, &feed);
    }
    Ok(AppTemplate {
        app_template_format: FORMAT,
        id: String::new(),
        name: String::new(),
        category: "other".into(),
        licensing: "other".into(),
        description: String::new(),
        apps,
    })
}

/// Put one package into the draft: with the same app on the other platform where a built-in
/// template (`known`) says they belong together, otherwise as an app of its own.
fn add_package(
    apps: &mut Vec<TemplateApp>,
    known: Option<&TemplateApp>,
    src: Source,
    package: &str,
    name: &str,
    feed: &str,
) {
    let is_free = |a: &TemplateApp| src.platform() != "windows" || a.windows.is_none();
    // The same package from another feed only adds the feed.
    let same = |a: &TemplateApp| {
        a.packages()
            .iter()
            .any(|p| p.source == src && p.id.eq_ignore_ascii_case(package))
    };
    let at = apps.iter().position(same).or_else(|| {
        let k = known?;
        apps.iter().position(|a| a.key == k.key && is_free(a))
    });
    let at = at.unwrap_or_else(|| {
        let wanted = match known {
            Some(k) => k.key.clone(),
            None => match slug(package, 32) {
                s if s.is_empty() => "app".to_string(),
                s => s,
            },
        };
        let mut key = wanted.clone();
        let mut n = 2;
        while apps.iter().any(|a| a.key == key) {
            key = format!("{wanted}-{n}");
            n += 1;
        }
        // The tracked name may be longer than a template's.
        let own_name: String = name.chars().filter(|c| !c.is_control()).take(100).collect();
        apps.push(TemplateApp {
            key,
            name: known.map_or(own_name, |k| k.name.clone()),
            homepage: known.map_or_else(String::new, |k| k.homepage.clone()),
            homepage_linux: known.and_then(|k| k.homepage_linux.clone()),
            licence: known.map_or_else(String::new, |k| k.licence.clone()),
            licence_kind: known.map_or_else(|| "other".into(), |k| k.licence_kind.clone()),
            group: known.map_or_else(String::new, |k| k.group.clone()),
            windows: None,
            linux: None,
            feeds: vec![],
            runtimes: vec![],
            maturity: known.and_then(|k| k.maturity.clone()),
            note: known.and_then(|k| k.note.clone()),
        });
        apps.len() - 1
    });
    let a = &mut apps[at];
    if !same(a) {
        let id = package.to_string();
        match src {
            Source::Winget => {
                a.windows = Some(WindowsRef {
                    winget: Some(id),
                    chocolatey: None,
                })
            }
            Source::Chocolatey => {
                a.windows = Some(WindowsRef {
                    winget: None,
                    chocolatey: Some(id),
                })
            }
            Source::Apt => a.linux.get_or_insert_with(LinuxRef::default).apt.push(id),
            Source::Dnf => a.linux.get_or_insert_with(LinuxRef::default).dnf.push(id),
        }
    }
    if !a.feeds.iter().any(|f| f == feed) {
        a.feeds.push(feed.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(app: Value) -> AppTemplate {
        serde_json::from_value(json!({
            "app_template_format": 1, "name": "Ours", "category": "other", "licensing": "other",
            "description": "", "apps": [app]
        }))
        .unwrap()
    }

    fn found(t: &AppTemplate) -> String {
        let feeds = [Known {
            name: "Our packages",
            kind: FeedKind::NugetV2,
        }];
        problems(t, &mdm_feeds::presets::all(), &feeds).join("; ")
    }

    fn app(more: Value) -> Value {
        let mut a = json!({"key": "tool", "name": "Tool", "homepage": "", "licence": "",
                           "licence_kind": "other", "group": "",
                           "windows": {"chocolatey": "our-tool"}});
        for (k, v) in more.as_object().unwrap() {
            a[k] = v.clone();
        }
        a
    }

    #[test]
    fn a_small_template_is_fine_and_every_built_in_one_can_be_copied() {
        assert_eq!(found(&template(app(json!({})))), "");
        assert_eq!(
            found(&template(app(json!({"feeds": ["Our packages"]})))),
            ""
        );
        for t in crate::app_templates::embedded().iter() {
            assert_eq!(found(t), "", "{}", t.id);
        }
    }

    #[test]
    fn what_a_file_must_not_bring() {
        for (more, want) in [
            // A feed this server doesn't have, by name or address.
            (json!({"feeds": ["Elsewhere"]}), "no feed `Elsewhere`"),
            (
                json!({"feeds": ["https://packages.example/api/v2"]}),
                "no feed `https:",
            ),
            // A feed of another kind than its packages.
            (json!({"feeds": ["debian-13"]}), "none of its packages"),
            (json!({"homepage": "http://example.org"}), "homepage"),
            (json!({"homepage": "https://a:b@example.org/"}), "homepage"),
            (json!({"homepage": "javascript:alert(1)"}), "homepage"),
            (json!({"key": "Tool"}), "app key"),
            (json!({"name": "a\nb"}), "name"),
            (json!({"windows": {"winget": "../x"}}), "package"),
            (
                json!({"windows": {"winget": "A.B", "chocolatey": "b"}}),
                "winget or a Chocolatey",
            ),
            (json!({"windows": null}), "no package"),
            (json!({"licence_kind": "stolen"}), "licence_kind"),
        ] {
            let got = found(&template(app(more.clone())));
            assert!(got.contains(want), "{more}: {got}");
        }
        let mut t = template(app(json!({})));
        t.app_template_format = 2;
        t.licensing = "open_source".into();
        t.category = "nowhere".into();
        let got = found(&t);
        for want in ["format 1", "not open source", "category"] {
            assert!(got.contains(want), "{got}");
        }
    }

    #[test]
    fn unknown_fields_are_named() {
        let mut file = json!(template(app(json!({}))));
        file["apps"][0]["feed_url"] = json!("https://packages.example/");
        file["later"] = json!(1);
        file["empty"] = json!(null);
        let t: AppTemplate = serde_json::from_value(file.clone()).unwrap();
        let mut out = Vec::new();
        unknown_fields("", &file, &json!(t), &mut out);
        out.sort();
        assert_eq!(out, ["apps[0].feed_url", "later"]);
    }

    #[test]
    fn slugs() {
        assert_eq!(slug("Finance team: apps!", 32), "finance-team-apps");
        assert_eq!(slug("  --", 32), "");
        assert_eq!(slug("财务", 32), "");
        assert_eq!(slug("abc def", 4), "abc");
    }

    #[test]
    fn differences_since_it_was_applied() {
        let one = |key: &str, pkg: &str| -> TemplateApp {
            serde_json::from_value(app(json!({"key": key, "windows": {"winget": pkg}}))).unwrap()
        };
        let had = [one("a", "A.A"), one("b", "B.B"), one("gone", "G.G")];
        let seen: Vec<String> = ["a", "b", "gone", "skipped"].map(String::from).into();
        let now = [
            one("a", "A.A"),
            one("b", "B.New"),
            one("skipped", "S.S"),
            one("new", "N.N"),
        ];
        let d = difference(&now, &had, &seen);
        let keys = |v: &[AppName]| v.iter().map(|a| a.key.clone()).collect::<Vec<_>>();
        assert_eq!(keys(&d.added), ["new"]);
        assert_eq!(keys(&d.changed), ["b"]);
        assert_eq!(keys(&d.removed), ["gone"]);
        assert_eq!(keys(&d.left_out), ["skipped"]);
    }

    #[test]
    fn packages_of_one_app_meet_in_a_draft() {
        let known: TemplateApp = serde_json::from_value(app(json!({
            "key": "vlc", "name": "VLC", "licence": "GPL-2.0-or-later",
            "windows": {"winget": "VideoLAN.VLC"}, "linux": {"apt": ["vlc"]}
        })))
        .unwrap();
        let mut apps = Vec::new();
        let k = Some(&known);
        add_package(&mut apps, k, Source::Winget, "VideoLAN.VLC", "x", "winget");
        add_package(&mut apps, k, Source::Apt, "vlc", "vlc", "debian-13");
        add_package(&mut apps, k, Source::Apt, "vlc", "vlc", "debian-12");
        add_package(&mut apps, None, Source::Dnf, "gcc-c++", "g++", "Ours");
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].name, "VLC");
        assert_eq!(apps[0].feeds, ["winget", "debian-13", "debian-12"]);
        assert_eq!(apps[0].linux.as_ref().unwrap().apt, ["vlc"]);
        assert_eq!(
            (apps[1].key.as_str(), apps[1].name.as_str()),
            ("gcc-c", "g++")
        );
        assert_eq!(apps[1].licence_kind, "other");
    }
}
