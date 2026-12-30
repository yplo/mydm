// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Application templates (PLAN.md, "Application templates (pre-approved app bundles)"): ready-made
//! sets of free apps (`schema/app-templates`, embedded) that an admin applies to a device group.
//! Applying looks each app up in the site's own feeds, tracks it with automatic approval (new
//! versions still wait out the quarantine and the malware scan), links copies already installed
//! on the group's devices, and records it; once its first version is approved the engine adds it
//! to the template's policy as `desktop.store_app@1` and assigns that policy to the group, so
//! users find it in the App Store. Nothing new reaches devices: older agents already know the
//! setting type.
//!
//! Templates an admin made (`own_app_templates.rs`) are listed, read and applied here like the
//! built-in ones; what a group got from one is kept as it was applied, so changing or deleting the
//! template changes nothing for the group.

use crate::AppState;
use axum::{
    extract::{Path, State},
    Json,
};
use mdm_db::{
    app_discovery, app_templates as db, app_updates, audit, groups, own_app_templates as own_db,
    policies,
};
use mdm_feeds::FeedKind;
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use uuid::Uuid;

/// An app the inventory reports: (app key, name, publisher).
type Installed = (String, String, Option<String>);

/// Priority of a template's policy in its group (store entries never conflict with settings).
const PRIORITY: i32 = 10;
const SYSTEM: &str = "system";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppTemplate {
    pub app_template_format: u32,
    /// The file name of a built-in template; `own-...` for one an admin made.
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub category: String,
    /// `open_source` (every app OSI-licensed), `freeware` (free of charge) or, for own templates,
    /// `other` (licences of any kind).
    pub licensing: String,
    pub description: String,
    pub apps: Vec<TemplateApp>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TemplateApp {
    pub key: String,
    pub name: String,
    pub homepage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage_linux: Option<String>,
    pub licence: String,
    pub licence_kind: String,
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<WindowsRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<LinuxRef>,
    /// Feeds to take the app from, in order: IDs of feed presets, or names of this server's
    /// feeds. They count for packages of their kind; empty = any feed of the kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feeds: Vec<String>,
    /// The app is a shared runtime: these packages are installed (`desktop.runtime@1`), each on
    /// the releases it names, instead of being offered in the App Store.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtimes: Vec<TemplateRuntime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maturity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One package of a runtime (docs/design/runtime-templates.md): where it comes from and which
/// devices it is for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TemplateRuntime {
    /// Unique over all built-in templates; the setting is `tpl-<key>`.
    pub key: String,
    pub name: String,
    pub source: Source,
    pub package: String,
    /// Feed presets to take it from, in order. The same package name means another build on
    /// another distribution, so a Linux package always names them; empty = any feed of the kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feeds: Vec<String>,
    /// The tracked line when it isn't the plain package (`app_sources.variant`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub variant: String,
    /// `prefs` of the tracked app (processor, `version_below`, installed name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefs: Option<Value>,
    pub runtime: mdm_core::runtimes::Runtime,
}

/// A package to track for a template app.
pub(crate) struct Package<'a> {
    pub(crate) source: Source,
    pub(crate) id: &'a str,
    pub(crate) runtime: Option<&'a TemplateRuntime>,
}

impl Package<'_> {
    pub(crate) fn variant(&self) -> &str {
        self.runtime.map_or("", |r| &r.variant)
    }
}

/// One of the two; the built-in templates name winget packages only.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WindowsRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winget: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chocolatey: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LinuxRef {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apt: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dnf: Vec<String>,
}

/// The kind of feed a package comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Winget,
    Chocolatey,
    Apt,
    Dnf,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Source::Winget => "winget",
            Source::Chocolatey => "chocolatey",
            Source::Apt => "apt",
            Source::Dnf => "dnf",
        }
    }
    pub(crate) fn platform(self) -> &'static str {
        match self {
            Source::Winget | Source::Chocolatey => "windows",
            Source::Apt | Source::Dnf => "linux",
        }
    }
    /// The source a feed of this kind is; `None` for kinds templates don't use.
    pub(crate) fn of(kind: FeedKind) -> Option<Source> {
        [Source::Winget, Source::Chocolatey, Source::Apt, Source::Dnf]
            .into_iter()
            .find(|s| s.takes(kind))
    }
    pub(crate) fn takes(self, kind: FeedKind) -> bool {
        match self {
            Source::Winget => matches!(kind, FeedKind::WingetGithub | FeedKind::WingetRest),
            Source::Chocolatey => matches!(kind, FeedKind::NugetV2 | FeedKind::NugetV3),
            Source::Apt => kind == FeedKind::Apt,
            Source::Dnf => kind == FeedKind::Rpm,
        }
    }
    /// How the inventory names a Linux package (`deb:<name>`, `rpm:<name>`).
    fn app_key(self, package: &str) -> Option<String> {
        match self {
            Source::Winget | Source::Chocolatey => None,
            Source::Apt => Some(format!("deb:{package}")),
            Source::Dnf => Some(format!("rpm:{package}")),
        }
    }
}

impl TemplateApp {
    /// Every (feed kind, package) the app needs.
    pub(crate) fn packages(&self) -> Vec<Package<'_>> {
        let plain = |source, id| Package {
            source,
            id,
            runtime: None,
        };
        let mut out = Vec::new();
        if let Some(w) = &self.windows {
            out.extend(w.winget.iter().map(|p| plain(Source::Winget, p)));
            out.extend(w.chocolatey.iter().map(|p| plain(Source::Chocolatey, p)));
        }
        if let Some(l) = &self.linux {
            out.extend(l.apt.iter().map(|p| plain(Source::Apt, p)));
            out.extend(l.dnf.iter().map(|p| plain(Source::Dnf, p)));
        }
        out.extend(self.runtimes.iter().map(|r| Package {
            source: r.source,
            id: &r.package,
            runtime: Some(r),
        }));
        out
    }
    fn runs_on(&self, platform: &str) -> bool {
        self.packages()
            .iter()
            .any(|p| p.source.platform() == platform)
    }
    /// The name without what the brackets say about other platforms or the suite
    /// ("Notepad++ (Linux: Geany)" -> "Notepad++").
    pub(crate) fn base_name(&self) -> &str {
        self.name.split(" (").next().unwrap_or(&self.name).trim()
    }
}

impl AppTemplate {
    pub(crate) fn installs(&self) -> bool {
        self.apps.iter().any(|a| !a.runtimes.is_empty())
    }
}

/// The embedded templates, parsed once (a broken file fails the `every_template_is_valid` test).
pub fn embedded() -> Arc<Vec<AppTemplate>> {
    static ALL: OnceLock<Arc<Vec<AppTemplate>>> = OnceLock::new();
    ALL.get_or_init(|| {
        Arc::new(
            crate::policy::APP_TEMPLATES
                .iter()
                .filter_map(|(id, text)| match serde_json::from_str::<AppTemplate>(text) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        tracing::error!(template = id, error = %e, "application template not loaded");
                        None
                    }
                })
                .collect(),
        )
    })
    .clone()
}

/// The built-in templates.
pub(crate) fn templates(st: &AppState) -> Arc<Vec<AppTemplate>> {
    st.app_templates.clone().unwrap_or_else(embedded)
}

/// A template by ID, with its revision when an admin made it.
pub(crate) async fn find(st: &AppState, id: &str) -> ApiResult<(AppTemplate, Option<i64>)> {
    if crate::own_app_templates::is_own(id) {
        let row = own_db::get(&st.pool, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?;
        let revision = row.revision;
        return Ok((crate::own_app_templates::parsed(row)?, Some(revision)));
    }
    templates(st)
        .iter()
        .find(|t| t.id == id)
        .cloned()
        .map(|t| (t, None))
        .ok_or(ApiError::NotFound)
}

/// The site's feed made from a preset: the same address (and suite, for apt), whatever it is
/// called now.
pub(crate) fn is_preset(f: &app_updates::Feed, p: &mdm_feeds::presets::Preset) -> bool {
    let url = |u: &str| u.trim_end_matches('/').to_ascii_lowercase();
    f.kind == p.kind
        && url(&f.url) == url(&p.url)
        && f.options["suite"].as_str() == p.options["suite"].as_str()
}

#[derive(Serialize)]
pub struct TemplateSummary {
    id: String,
    name: String,
    category: String,
    licensing: String,
    description: String,
    /// Apps in the template, then how many run on each system and how many are previews.
    apps: usize,
    windows: usize,
    linux: usize,
    preview: usize,
    /// Its apps are runtimes: installed on the group's devices, not offered in the App Store.
    installs: bool,
    /// An admin made it; a built-in template can only be copied.
    own: bool,
    /// Own templates: the revision (`If-Match` when changing it), and who changed it last.
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl TemplateSummary {
    fn of(t: &AppTemplate) -> TemplateSummary {
        let count = |f: &dyn Fn(&TemplateApp) -> bool| t.apps.iter().filter(|a| f(a)).count();
        TemplateSummary {
            apps: t.apps.len(),
            windows: count(&|a| a.runs_on("windows")),
            linux: count(&|a| a.runs_on("linux")),
            preview: count(&|a| a.maturity.is_some()),
            installs: t.installs(),
            id: t.id.clone(),
            name: t.name.clone(),
            category: t.category.clone(),
            licensing: t.licensing.clone(),
            description: t.description.clone(),
            own: false,
            revision: None,
            updated_by: None,
            updated_at: None,
        }
    }

    pub(crate) fn own(row: own_db::OwnTemplate) -> ApiResult<TemplateSummary> {
        let (revision, by, at) = (row.revision, row.updated_by.clone(), row.updated_at);
        Ok(TemplateSummary {
            own: true,
            revision: Some(revision),
            updated_by: Some(by),
            updated_at: Some(at),
            ..TemplateSummary::of(&crate::own_app_templates::parsed(row)?)
        })
    }
}

/// `GET /api/v1/app-templates`: every template with its counts (not the app lists), the built-in
/// ones first.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Vec<TemplateSummary>>> {
    let mut out: Vec<TemplateSummary> = templates(&st).iter().map(TemplateSummary::of).collect();
    for row in own_db::list(&st.pool, st.tenant_id).await? {
        out.push(TemplateSummary::own(row)?);
    }
    Ok(Json(out))
}

/// `GET /api/v1/app-templates/{id}`: the template with every app. The answer is also the file to
/// share it with (`POST /api/v1/app-templates/import`).
pub async fn get(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<AppTemplate>> {
    Ok(Json(find(&st, &id).await?.0))
}

#[derive(Debug, Default, Deserialize)]
pub struct FeedChoice {
    #[serde(default)]
    winget: Vec<Uuid>,
    #[serde(default)]
    chocolatey: Vec<Uuid>,
    #[serde(default)]
    apt: Vec<Uuid>,
    #[serde(default)]
    dnf: Vec<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct Apply {
    group_id: Uuid,
    /// The app keys to take; default every app without a `maturity` (alpha and beta apps are
    /// opt-in, `with_preview`).
    #[serde(default)]
    apps: Option<Vec<String>>,
    #[serde(default)]
    with_preview: bool,
    /// Which feeds to look in, per kind, in order; default every enabled feed of that kind.
    #[serde(default)]
    feeds: FeedChoice,
    #[serde(default)]
    dry_run: bool,
    /// Only the packages for these platforms (`windows`, `linux`); default both.
    #[serde(default)]
    platforms: Option<Vec<String>>,
    /// Quarantine and watch time for the apps this adds (default: the server settings), as on
    /// `POST /api/v1/app-updates/sources`.
    #[serde(default)]
    quarantine_days: Option<i32>,
    #[serde(default)]
    min_watch_hours: Option<i32>,
}

#[derive(Serialize)]
pub struct TemplateApplied {
    template: String,
    group_id: Uuid,
    /// The policy that offers the apps; null in a dry run.
    policy_id: Option<Uuid>,
    dry_run: bool,
    /// Apps per outcome.
    pub(crate) outcomes: BTreeMap<String, usize>,
    /// Installed copies linked to the catalog.
    linked: usize,
    /// Apps that had an approved version and are offered now.
    offered: usize,
    /// What happened to each app.
    results: Vec<Value>,
}

/// `POST /api/v1/app-templates/{id}/apply`: put a template's apps on a device group.
pub async fn apply(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(b): Json<Apply>,
) -> ApiResult<Json<TemplateApplied>> {
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "tracked apps are for every group: not for a caller scoped to some groups",
        });
    }
    for perm in ["policy.publish", "group.assign"] {
        if !crate::rbac::grants(perm) {
            return Err(ApiError::Forbidden {
                code: "forbidden",
                message: "applying a template also publishes and assigns a policy: needs policy.publish and group.assign",
            });
        }
    }
    let (t, revision) = find(&st, &id).await?;
    let group_name = groups::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|g| g.id == b.group_id)
        .map(|g| g.name)
        .ok_or(ApiError::NotFound)?;
    let chosen: Vec<&TemplateApp> = match &b.apps {
        Some(keys) => {
            if keys.is_empty() || keys.len() > 200 {
                return Err(ApiError::BadRequest("apps: 1 to 200 keys".into()));
            }
            let mut out = Vec::new();
            for k in keys {
                out.push(t.apps.iter().find(|a| &a.key == k).ok_or_else(|| {
                    ApiError::BadRequest(format!("apps: `{k}` is not in this template"))
                })?);
            }
            out
        }
        None => t
            .apps
            .iter()
            .filter(|a| b.with_preview || a.maturity.is_none())
            .collect(),
    };

    // The feeds to look in, per kind, in the caller's order (default: enabled ones by name).
    let all_feeds = app_updates::feeds(&st.pool, st.tenant_id).await?;
    let mut feeds: BTreeMap<Source, Vec<app_updates::Feed>> = BTreeMap::new();
    for (src, given) in [
        (Source::Winget, &b.feeds.winget),
        (Source::Chocolatey, &b.feeds.chocolatey),
        (Source::Apt, &b.feeds.apt),
        (Source::Dnf, &b.feeds.dnf),
    ] {
        let list = if given.is_empty() {
            let mut v: Vec<_> = all_feeds
                .iter()
                .filter(|f| f.enabled && src.takes(FeedKind::parse(&f.kind)))
                .cloned()
                .collect();
            v.sort_by_key(|f| f.name.to_lowercase());
            v
        } else {
            let mut v = Vec::new();
            for g in given {
                let f = all_feeds.iter().find(|f| f.id == *g).ok_or_else(|| {
                    ApiError::BadRequest(format!("feeds.{}: no feed {g}", src.name()))
                })?;
                if !src.takes(FeedKind::parse(&f.kind)) {
                    return Err(ApiError::BadRequest(format!(
                        "feeds.{}: `{}` is a {} feed",
                        src.name(),
                        f.name,
                        f.kind
                    )));
                }
                v.push(f.clone());
            }
            v
        };
        feeds.insert(src, list);
    }
    let indexed: BTreeSet<Uuid> = mdm_db::feed_packages::states(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|s| s.packages > 0)
        .map(|s| s.feed_id)
        .collect();
    let tracked = app_updates::sources(&st.pool, st.tenant_id).await?;
    let blocks = app_discovery::blocklist(&st.pool, st.tenant_id).await?;
    let linked: BTreeSet<(String, String)> = app_discovery::links(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|l| (l.platform, l.app_key))
        .collect();
    let mut installed: BTreeMap<&str, Vec<Installed>> = BTreeMap::new();
    for p in ["windows", "linux"] {
        installed.insert(
            p,
            db::installed_in_group(&st.pool, st.tenant_id, b.group_id, p).await?,
        );
    }

    let actor = crate::rbac::actor();
    let mut results = Vec::new();
    // The apps a package was found for (own templates: what the group got).
    let mut taken: BTreeSet<&str> = BTreeSet::new();
    // (source id, app key) to record, and (platform, app key, source id, name, publisher) links.
    let mut to_record: Vec<(Uuid, String)> = Vec::new();
    let mut to_link: Vec<(String, String, Uuid, String, Option<String>)> = Vec::new();
    let mut link_taken: BTreeSet<(String, String)> = linked.clone();
    let mut added = 0;
    let presets = mdm_feeds::presets::all();
    for app in &chosen {
        let packages = app.packages();
        for p in packages {
            let (src, pkg) = (p.source, p.id);
            let name = p.runtime.map_or(&app.name, |r| &r.name);
            if b.platforms
                .as_ref()
                .is_some_and(|p| !p.iter().any(|x| x == src.platform()))
            {
                continue;
            }
            let mut r = json!({"key": app.key, "name": name, "platform": src.platform(),
                               "source": src.name(), "package_id": pkg});
            let named: &[String] = match p.runtime {
                Some(r) => &r.feeds,
                None => &app.feeds,
            };
            let (candidates, missing) = feeds_for(src, named, &feeds[&src], &all_feeds, &presets);
            if candidates.is_empty() {
                r["result"] = json!("no_feed");
                if !missing.is_empty() {
                    r["error"] = json!(format!("needs the feed {}", missing.join(" or ")));
                }
                results.push(r);
                continue;
            }
            // The first feed whose index lists the package; failing that, the first feed with
            // no index yet (staging reports a missing package on the tracked app).
            let mut pick: Option<(&app_updates::Feed, bool)> = None;
            let mut unindexed: Option<&app_updates::Feed> = None;
            for f in candidates {
                if indexed.contains(&f.id) {
                    if db::feed_has(&st.pool, st.tenant_id, f.id, pkg).await? {
                        pick = Some((f, true));
                        break;
                    }
                } else if unindexed.is_none() {
                    unindexed = Some(f);
                }
            }
            let Some((feed, checked)) = pick.or(unindexed.map(|f| (f, false))) else {
                r["result"] = json!("not_in_feed");
                results.push(r);
                continue;
            };
            r["feed_id"] = json!(feed.id);
            r["feed_name"] = json!(feed.name);
            r["checked"] = json!(checked);
            if let Some(bl) = app_discovery::blocked_by(&blocks, feed.id, pkg) {
                r["result"] = json!("blocked");
                r["pattern"] = json!(bl.pattern);
                results.push(r);
                continue;
            }
            let existing = tracked.iter().find(|s| {
                s.feed_id == feed.id
                    && s.variant == p.variant()
                    && s.package_id.eq_ignore_ascii_case(pkg)
            });
            let source_id = match existing {
                Some(s) => {
                    r["result"] = json!("already_tracked");
                    r["source_id"] = json!(s.id);
                    Some(s.id)
                }
                None if b.dry_run => {
                    r["result"] = json!("added");
                    None
                }
                None => {
                    // Named after the app (and, for an app of several Linux packages, the
                    // package), approved automatically after the quarantine.
                    let multi = app
                        .linux
                        .as_ref()
                        .is_some_and(|l| l.apt.len() > 1 || l.dnf.len() > 1);
                    let name = match (p.runtime, src) {
                        (Some(r), _) => r.name.clone(),
                        (_, Source::Winget | Source::Chocolatey) => app.base_name().to_string(),
                        _ if multi => format!("{} ({pkg})", app.base_name()),
                        _ => linux_name(app, pkg),
                    };
                    let mut nb = json!({"feed_id": feed.id, "package_id": pkg,
                        "name": name, "approval": "automatic"});
                    if let Some(r) = p.runtime {
                        nb["variant"] = json!(r.variant);
                        if let Some(prefs) = &r.prefs {
                            nb["prefs"] = prefs.clone();
                        }
                    }
                    if let Some(d) = b.quarantine_days {
                        nb["quarantine_days"] = json!(d);
                    }
                    if let Some(h) = b.min_watch_hours {
                        nb["min_watch_hours"] = json!(h);
                    }
                    let nb = serde_json::from_value(nb)
                        .map_err(|e| ApiError::Internal(anyhow::anyhow!("new source: {e}")))?;
                    match crate::app_updates::track_source(&st, nb).await {
                        Ok(s) => {
                            added += 1;
                            r["result"] = json!("added");
                            r["source_id"] = json!(s.id);
                            Some(s.id)
                        }
                        Err(ApiError::BadRequest(m)) | Err(ApiError::Conflict(m)) => {
                            r["result"] = json!("invalid");
                            r["error"] = json!(m);
                            results.push(r);
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
            };
            // Copies already on the group's devices: linked to the tracked app, so they show as
            // installed and are kept current instead of getting a second copy.
            let mut links = 0;
            for (key, name, publisher) in &installed[src.platform()] {
                // A runtime is found by the agent in the registry, whoever brought it.
                if p.runtime.is_some() {
                    break;
                }
                if link_taken.contains(&(src.platform().to_string(), key.clone())) {
                    continue;
                }
                let hit = match src.app_key(pkg) {
                    Some(k) => *key == k,
                    None => windows_match(app, pkg, name, publisher.as_deref()),
                };
                if hit {
                    links += 1;
                    link_taken.insert((src.platform().to_string(), key.clone()));
                    if let Some(sid) = source_id {
                        to_link.push((
                            src.platform().to_string(),
                            key.clone(),
                            sid,
                            name.clone(),
                            publisher.clone(),
                        ));
                    }
                }
            }
            r["installed_linked"] = json!(links);
            if let Some(sid) = source_id {
                to_record.push((sid, p.runtime.map_or(&app.key, |r| &r.key).clone()));
                taken.insert(&app.key);
            }
            results.push(r);
        }
    }

    let mut policy_id = None;
    if !b.dry_run && !to_record.is_empty() {
        let mut tx = st.pool.begin().await?;
        // One policy per template and group, made on the first apply and reused after.
        let pid = match db::policy_for(&st.pool, st.tenant_id, b.group_id, &t.id).await? {
            Some(p) => p,
            None => {
                let name = format!("Apps: {} ({group_name})", t.name);
                let existing = policies::list(&st.pool, st.tenant_id)
                    .await?
                    .into_iter()
                    .find(|p| p.name == name);
                match existing {
                    Some(p) => p.id,
                    None => {
                        let p = policies::create(
                            &mut tx,
                            st.tenant_id,
                            &name,
                            Some(&format!(
                                "Apps from the application template \"{}\", {} {group_name}. Made by applying the template; its apps are added as their first versions are approved.",
                                t.name,
                                if t.installs() {
                                    "installed on the devices of"
                                } else {
                                    "offered in the App Store of"
                                }
                            )),
                            &actor,
                        )
                        .await?;
                        audit::append(
                            &mut tx,
                            st.tenant_id,
                            &actor,
                            "policy.create",
                            &format!("policy:{}", p.id),
                            json!({"name": name, "app_template": t.id}),
                        )
                        .await?;
                        p.id
                    }
                }
            }
        };
        for (sid, key) in &to_record {
            db::record(
                &mut tx,
                st.tenant_id,
                b.group_id,
                *sid,
                pid,
                &t.id,
                key,
                &actor,
            )
            .await?;
        }
        for (platform, key, sid, name, publisher) in &to_link {
            app_discovery::link(
                &mut tx,
                st.tenant_id,
                &app_discovery::Link {
                    platform: platform.clone(),
                    app_key: key.clone(),
                    source_id: *sid,
                    name: name.clone(),
                    publisher: publisher.clone(),
                    created_by: actor.clone(),
                    created_at: chrono::Utc::now(),
                },
            )
            .await?;
        }
        if let Some(revision) = revision {
            crate::own_app_templates::keep_applied(
                &mut tx, &st, &t, revision, b.group_id, &taken, &actor,
            )
            .await?;
        }
        let counts = outcome_counts(&results);
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "app_template.applied",
            &format!("device_group:{}", b.group_id),
            json!({"template": t.id, "policy_id": pid, "outcomes": counts,
                   "linked": to_link.len(), "apps": chosen.iter().map(|a| &a.key).collect::<Vec<_>>()}),
        )
        .await?;
        tx.commit().await?;
        if added > 0 {
            crate::app_approve::after_add(&st).await;
            // Wake staging so the new packages are checked now, not at its next tick.
            sqlx::query("SELECT pg_notify('mdm_feed_lookup', $1)")
                .bind(st.tenant_id.to_string())
                .execute(&st.pool)
                .await?;
        }
        policy_id = Some(pid);
    }
    // Apps tracked before (and already approved) are offered at once.
    let offered = if b.dry_run {
        0
    } else {
        offer_approved(&st).await?
    };
    Ok(Json(TemplateApplied {
        template: t.id.clone(),
        group_id: b.group_id,
        policy_id,
        dry_run: b.dry_run,
        outcomes: outcome_counts(&results),
        linked: to_link.len(),
        offered,
        results,
    }))
}

/// `GET /api/v1/device-groups/{id}/app-templates`: what templates put on the group and where each
/// app stands (`waiting`, `offered`, `failed`).
pub async fn group_items(
    State(st): State<AppState>,
    Path(group_id): Path<Uuid>,
) -> ApiResult<Json<Vec<db::Item>>> {
    Ok(Json(db::for_group(&st.pool, st.tenant_id, group_id).await?))
}

fn outcome_counts(results: &[Value]) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for r in results {
        if let Some(o) = r["result"].as_str() {
            *m.entry(o.to_string()).or_default() += 1;
        }
    }
    m
}

/// The tracked app's name for a Linux package: the Linux app's own name where the template names
/// one ("WinMerge (Linux: Meld)" -> "Meld"), otherwise the app's name.
fn linux_name(app: &TemplateApp, pkg: &str) -> String {
    let rest = app
        .name
        .split_once('(')
        .map(|(_, r)| r.trim_end_matches(')'));
    if let Some(r) = rest {
        for part in r.split(';') {
            if let Some((who, alt)) = part.split_once(':') {
                if who.contains("Linux") || who.contains("Debian") || who.contains("Ubuntu") {
                    let alt = alt.trim();
                    // "ImHex (Debian, Ubuntu: Okteta)" names the apt app only; dnf has ImHex.
                    if who.contains("Linux") || pkg.eq_ignore_ascii_case(alt) {
                        return alt.to_string();
                    }
                }
            }
        }
    }
    app.base_name().to_string()
}

/// Whether a Windows app the inventory reports is this template app: winget's own guess from the
/// installed name and publisher names the package, or every word of the app's name is in the
/// installed name (versions and architectures ignored).
fn windows_match(app: &TemplateApp, winget: &str, name: &str, publisher: Option<&str>) -> bool {
    if mdm_feeds::matching::winget_candidates(name, publisher)
        .iter()
        .any(|c| c.eq_ignore_ascii_case(winget))
    {
        return true;
    }
    let want = mdm_feeds::matching::words(app.base_name());
    let have = mdm_feeds::matching::words(name);
    !want.is_empty() && want.is_subset(&have) && have.len() <= want.len() + 2
}

/// Offer every waiting template app whose tracked app now has an approved version: add it to the
/// template's policy as `desktop.store_app@1` and move the group to the policy's new version
/// (assigning the policy the first time). Run by the app-update engine and after applying.
/// Returns how many apps were offered.
pub async fn offer_approved(st: &AppState) -> ApiResult<usize> {
    let waiting = db::waiting(&st.pool, st.tenant_id).await?;
    let mut offered = 0;
    // Per (group, policy): every app first, then one assignment with the policy's final version.
    let mut touched: BTreeSet<(Uuid, Uuid)> = BTreeSet::new();
    for item in &waiting {
        let approved = app_updates::upstream_versions(&st.pool, st.tenant_id, item.source_id)
            .await?
            .into_iter()
            .any(|u| u.status == "approved" && u.setting.is_some());
        if !approved {
            continue;
        }
        // How to put the app into the policy; own templates as they were when applied.
        let Some(how) = how_to_offer(st, item).await? else {
            let mut conn = st.pool.acquire().await?;
            db::mark(
                &mut conn,
                st.tenant_id,
                item.group_id,
                item.source_id,
                "failed",
                Some("the template was applied again with another package for this app"),
            )
            .await?;
            continue;
        };
        let setting_id = free_setting_id(st, item.policy_id, how.setting_id).await?;
        let res = crate::app_discovery::add_app_setting(
            st,
            item.source_id,
            item.policy_id,
            if how.runtime.is_some() {
                "runtime"
            } else {
                "store"
            },
            Some(setting_id),
            how.category.as_deref(),
            how.runtime.as_ref(),
            false,
            &Default::default(),
            SYSTEM,
        )
        .await;
        let mut conn = st.pool.acquire().await?;
        match res {
            // Already in the policy (an admin added it): nothing to change but the assignment.
            Ok(_) | Err(ApiError::Conflict(_)) => {
                db::mark(
                    &mut conn,
                    st.tenant_id,
                    item.group_id,
                    item.source_id,
                    "offered",
                    None,
                )
                .await?;
                touched.insert((item.group_id, item.policy_id));
                offered += 1;
            }
            Err(ApiError::BadRequest(m)) => {
                db::mark(
                    &mut conn,
                    st.tenant_id,
                    item.group_id,
                    item.source_id,
                    "failed",
                    Some(&m),
                )
                .await?;
            }
            Err(ApiError::NotFound) => {
                let why = "the template's policy or the tracked app was deleted";
                db::mark(
                    &mut conn,
                    st.tenant_id,
                    item.group_id,
                    item.source_id,
                    "failed",
                    Some(why),
                )
                .await?;
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), source = %item.source_id, "template app not offered");
            }
        }
    }
    for (group_id, policy_id) in touched {
        assign(st, group_id, policy_id).await?;
    }
    Ok(offered)
}

/// The feeds a package may come from, in the order the template names them; without any of its
/// kind, the site's order. Also the names of those this server doesn't have or doesn't use.
fn feeds_for<'a>(
    src: Source,
    named: &[String],
    site: &'a [app_updates::Feed],
    all: &[app_updates::Feed],
    presets: &[mdm_feeds::presets::Preset],
) -> (Vec<&'a app_updates::Feed>, Vec<String>) {
    let mut found: Vec<&app_updates::Feed> = Vec::new();
    let mut missing = Vec::new();
    // Whether a named feed is (or may be) of this kind; feeds of other kinds say nothing here.
    let mut limits = false;
    for n in named {
        let (hits, name): (Vec<&app_updates::Feed>, &str) =
            if let Some(p) = presets.iter().find(|p| p.id == *n) {
                if !src.takes(FeedKind::parse(&p.kind)) {
                    continue;
                }
                let hits = site.iter().filter(|f| is_preset(f, p)).collect();
                (hits, p.name.as_str())
            } else {
                if all
                    .iter()
                    .any(|f| f.name == *n && !src.takes(FeedKind::parse(&f.kind)))
                {
                    continue;
                }
                (site.iter().filter(|f| f.name == *n).collect(), n.as_str())
            };
        limits = true;
        if hits.is_empty() {
            missing.push(name.to_string());
        }
        for f in hits {
            if !found.iter().any(|x| x.id == f.id) {
                found.push(f);
            }
        }
    }
    if limits {
        (found, missing)
    } else {
        (site.iter().collect(), vec![])
    }
}

/// How a waiting template app goes into its policy.
struct Offer {
    setting_id: String,
    category: Option<String>,
    /// A runtime is installed where its release fits; everything else is offered.
    runtime: Option<mdm_core::runtimes::Runtime>,
}

/// `None`: an own template was applied again with another package under the same key, so what this
/// one was is no longer known.
async fn how_to_offer(st: &AppState, item: &db::Item) -> ApiResult<Option<Offer>> {
    if crate::own_app_templates::is_own(&item.template_id) {
        return Ok(crate::own_app_templates::offered_as(st, item).await?.map(
            |(category, runtime)| Offer {
                // Built-in templates share app keys on purpose; own ones may use a key for
                // another app, so theirs name the template too.
                setting_id: format!("tpl-{}-{}", item.template_id, item.app_key),
                category,
                runtime,
            },
        ));
    }
    let all = templates(st);
    let template = all.iter().find(|t| t.id == item.template_id);
    Ok(Some(Offer {
        setting_id: format!("tpl-{}", item.app_key),
        category: template.map(|t| store_category(&t.category).to_string()),
        runtime: template
            .into_iter()
            .flat_map(|t| &t.apps)
            .flat_map(|a| &a.runtimes)
            .find(|r| r.key == item.app_key)
            .map(|r| r.runtime.clone()),
    }))
}

/// An ID the policy's newest version has no setting with. An app has one tracked package per
/// platform and sometimes several (`clang`, `lld`, `llvm`), all under one key.
async fn free_setting_id(st: &AppState, policy_id: Uuid, base: String) -> ApiResult<String> {
    let latest = policies::versions(&st.pool, st.tenant_id, policy_id)
        .await?
        .into_iter()
        .next();
    let settings = match latest {
        Some(v) => crate::app_updates::payload_of(&v.envelope)?.settings,
        None => vec![],
    };
    let mut id = base.clone();
    let mut n = 2;
    while settings.iter().any(|s| s.id == id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    Ok(id)
}

/// The categories templates are filed under. Own templates also have `other`: their apps keep
/// the category they have in the catalog.
pub const CATEGORIES: &[&str] = &[
    "ai",
    "containers",
    "development",
    "engineering",
    "entertainment",
    "games",
    "graphics",
    "it_admin",
    "media",
    "office",
    "runtimes",
    "science",
];

/// The store category (`desktop.store_app@1` `category`, shown to people as written) of a
/// template category: English words the stores' icons map to their kind
/// (`mdm_core::store_icons::kind_for`); unknown ids as they are.
pub fn store_category(id: &str) -> &str {
    match id {
        "office" => "Office",
        "development" => "Development",
        "graphics" => "Graphics",
        "media" => "Audio and video",
        "engineering" => "Engineering",
        "it_admin" => "IT and administration",
        "science" => "Science",
        "games" => "Games",
        "entertainment" => "Entertainment",
        "ai" => "AI and machine learning",
        "runtimes" => "Runtimes",
        "containers" => "Development",
        other => other,
    }
}

/// Point the group at the policy's newest version, adding the assignment if it is new.
async fn assign(st: &AppState, group_id: Uuid, policy_id: Uuid) -> ApiResult<()> {
    let Some(latest) = policies::versions(&st.pool, st.tenant_id, policy_id)
        .await?
        .into_iter()
        .next()
    else {
        return Ok(());
    };
    let mut tx = st.pool.begin().await?;
    if !groups::exists(&mut tx, st.tenant_id, group_id).await? {
        return Ok(());
    }
    let current = policies::assignments(&mut tx, st.tenant_id, group_id).await?;
    if current
        .iter()
        .any(|a| a.policy_id == policy_id && a.version == latest.version)
    {
        return Ok(());
    }
    let mut items: Vec<(Uuid, i64, i32)> = current
        .iter()
        .map(|a| (a.policy_id, a.version, a.priority))
        .collect();
    match items.iter_mut().find(|i| i.0 == policy_id) {
        Some(i) => i.1 = latest.version,
        None => items.push((policy_id, latest.version, PRIORITY)),
    }
    crate::policy::sign_group_assignments(st, &mut tx, group_id, &items, SYSTEM).await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every shipped template parses, its id is its file name, keys are unique, every app has an
    /// https link and at least one platform, and an open-source template holds only open-source
    /// licences.
    #[test]
    fn every_template_is_valid() {
        let all = embedded();
        assert_eq!(
            all.len(),
            crate::policy::APP_TEMPLATES.len(),
            "a template failed to parse"
        );
        assert!(all.len() >= 10);
        for (file, _) in crate::policy::APP_TEMPLATES {
            let t = all
                .iter()
                .find(|t| t.id == *file)
                .unwrap_or_else(|| panic!("{file}: id differs from the file name"));
            assert_eq!(t.app_template_format, 1, "{file}");
            assert!(
                ["open_source", "freeware"].contains(&t.licensing.as_str()),
                "{file}"
            );
            // Own templates (own_app_templates.rs) have this prefix, so they never collide.
            assert!(!crate::own_app_templates::is_own(&t.id), "{file}");
            assert!(CATEGORIES.contains(&t.category.as_str()), "{file}");
            assert!(
                !t.name.is_empty() && !t.description.is_empty() && !t.apps.is_empty(),
                "{file}"
            );
            let mut keys = BTreeSet::new();
            for a in &t.apps {
                check_runtimes(file, a);
                assert!(keys.insert(&a.key), "{file}: {} twice", a.key);
                assert!(a.homepage.starts_with("https://"), "{file}: {}", a.key);
                if let Some(h) = &a.homepage_linux {
                    assert!(h.starts_with("https://"), "{file}: {}", a.key);
                }
                assert!(
                    !a.packages().is_empty(),
                    "{file}: {} has no platform",
                    a.key
                );
                assert!(
                    ["open_source", "freeware"].contains(&a.licence_kind.as_str()),
                    "{file}: {}",
                    a.key
                );
                assert!(
                    !a.group.is_empty() && !a.licence.is_empty(),
                    "{file}: {}",
                    a.key
                );
                if let Some(m) = &a.maturity {
                    assert!(["alpha", "beta"].contains(&m.as_str()), "{file}: {}", a.key);
                }
                if t.licensing == "open_source" {
                    assert_eq!(
                        a.licence_kind, "open_source",
                        "{file}: {} is not open source",
                        a.key
                    );
                    assert!(!a.licence.starts_with("LicenseRef-"), "{file}: {}", a.key);
                }
                if a.licence_kind == "open_source" {
                    assert!(!a.licence.contains("LicenseRef-"), "{file}: {}", a.key);
                }
            }
        }
    }

    /// Runtime keys are unique over every template (they name settings); the rest is what own
    /// templates are held to as well.
    fn check_runtimes(file: &str, a: &TemplateApp) {
        let presets = mdm_feeds::presets::all();
        for r in &a.runtimes {
            let same = embedded()
                .iter()
                .flat_map(|t| t.apps.clone())
                .flat_map(|a| a.runtimes)
                .filter(|x| x.key == r.key)
                .count();
            assert_eq!(same, 1, "{file}: {} twice", r.key);
            let problem = crate::own_app_templates::runtime_problem(r, &presets);
            assert_eq!(problem, None, "{file}: {}", r.key);
        }
    }

    /// Every template's category reads as words that map to a store icon kind of its own
    /// (no template falls back to the general apps icon).
    #[test]
    fn template_categories_have_store_icons() {
        for t in embedded().iter() {
            let c = store_category(&t.category);
            assert_ne!(
                mdm_core::store_icons::kind_for(Some(c)),
                "apps",
                "{}: {c}",
                t.id
            );
        }
        assert_eq!(
            mdm_core::store_icons::kind_for(Some(store_category("ai"))),
            "ai"
        );
    }

    fn app(name: &str) -> TemplateApp {
        TemplateApp {
            key: "k".into(),
            name: name.into(),
            homepage: "https://example.org/".into(),
            homepage_linux: None,
            licence: "MIT".into(),
            licence_kind: "open_source".into(),
            group: "g".into(),
            windows: None,
            linux: None,
            feeds: vec![],
            runtimes: vec![],
            maturity: None,
            note: None,
        }
    }

    #[test]
    fn linux_names_follow_the_template() {
        assert_eq!(linux_name(&app("WinMerge (Linux: Meld)"), "meld"), "Meld");
        assert_eq!(
            linux_name(&app("LibreOffice"), "libreoffice"),
            "LibreOffice"
        );
        assert_eq!(
            linux_name(&app("TortoiseGit (Linux: RabbitVCS)"), "rabbitvcs-nautilus"),
            "RabbitVCS"
        );
        // The apt app is named for Debian and Ubuntu; dnf has the app itself.
        let imhex = app("ImHex (Debian, Ubuntu: Okteta)");
        assert_eq!(linux_name(&imhex, "okteta"), "Okteta");
        assert_eq!(linux_name(&imhex, "imhex"), "ImHex");
        assert_eq!(
            linux_name(&app("Build essentials (Windows: MSYS2)"), "gcc"),
            "Build essentials"
        );
    }

    #[test]
    fn installed_windows_apps_are_recognised() {
        let npp = app("Notepad++ (Linux: Geany)");
        assert!(windows_match(
            &npp,
            "Notepad++.Notepad++",
            "Notepad++ (64-bit x64)",
            Some("Notepad++ Team")
        ));
        let vlc = app("VLC media player");
        assert!(windows_match(
            &vlc,
            "VideoLAN.VLC",
            "VLC media player",
            Some("VideoLAN")
        ));
        // TortoiseGit carries its version in its name, and is not Git itself.
        let tortoise = app("TortoiseGit (Linux: RabbitVCS)");
        let tortoise_installed = "TortoiseGit 2.19.1.0 (64 bit)";
        assert!(windows_match(
            &tortoise,
            "TortoiseGit.TortoiseGit",
            tortoise_installed,
            Some("TortoiseGit")
        ));
        assert!(!windows_match(
            &app("Git"),
            "Git.Git",
            tortoise_installed,
            Some("TortoiseGit")
        ));
        // A different product that shares a word is not the app.
        let code = app("Visual Studio Code");
        assert!(!windows_match(
            &code,
            "Microsoft.VisualStudioCode",
            "Microsoft Visual Studio Installer",
            Some("Microsoft Corporation")
        ));
        assert!(!windows_match(
            &vlc,
            "VideoLAN.VLC",
            "Adobe Acrobat Reader",
            Some("Adobe")
        ));
    }
}
