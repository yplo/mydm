// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What an app needs (docs/design/app-dependencies.md): links each need of a Chocolatey or winget
//! version to a tracked app, says what is missing, tracks it, and makes the components
//! (`mdm.components`) devices install before the app. Everything is worked out when it is asked
//! for, from what the feed stated (`resolved.dependencies`); nothing here is stored, so a need is
//! met as soon as the other app is tracked and approved.

use crate::{app_family, app_updates as updates, AppState};
use axum::{
    extract::{Path, State},
    Json,
};
use mdm_db::{app_discovery, app_updates as db};
use mdm_feeds::{
    deps::{self, Change, Need},
    hold, version, FeedKind,
};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use uuid::Uuid;

/// Components in one setting, and how deep needs of needs are followed.
pub const MAX_COMPONENTS: usize = 64;
const MAX_DEPTH: usize = 8;
/// Apps one tracked app may bring in by itself.
const MAX_FOLLOWED: usize = 30;

/// Whether a version of an app may be used here (deployment phases of a group).
type May<'a> = &'a dyn Fn(&db::Source, &str) -> bool;

/// Whether a feed's dependencies are packages MyDM links one by one. Linux packages come as a set
/// staging works out from the signed index.
fn links_one_by_one(kind: &str) -> bool {
    matches!(
        FeedKind::parse(kind),
        FeedKind::NugetV2 | FeedKind::NugetV3 | FeedKind::WingetGithub | FeedKind::WingetRest
    )
}

/// What a version needs; `None` when nobody recorded it (converted before MyDM kept it, or not
/// converted yet).
pub fn recorded(v: &db::Upstream) -> Option<Vec<Need>> {
    let list = v.resolved.as_ref()?.get("dependencies")?.as_array()?;
    let list: Vec<String> = list
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect();
    Some(deps::needs(&list))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NeedState {
    /// Tracked, and an approved version fits.
    Ready,
    /// Tracked, but no approved version fits yet.
    Waiting,
    /// Known only by name.
    Untracked,
    /// Untracked and on the blocklist.
    Blocked,
    /// An admin said devices have it another way.
    NotNeeded,
}

/// Every tracked app with its approved versions, newest first, for linking needs to apps.
pub struct Index {
    sources: Vec<db::Source>,
    approved: HashMap<Uuid, Vec<db::Upstream>>,
    open: HashMap<Uuid, Vec<db::Upstream>>,
}

/// What [`Index::components`] found.
#[derive(Debug, Default)]
pub struct Components {
    pub list: Vec<Value>,
    /// Package IDs no approved version was found for.
    pub missing: Vec<String>,
}

impl Index {
    pub async fn load(st: &AppState) -> ApiResult<Index> {
        let sources = db::sources(&st.pool, st.tenant_id).await?;
        let all = db::open_and_approved(&st.pool, st.tenant_id).await?;
        Ok(Index::new(sources, all))
    }

    pub fn new(sources: Vec<db::Source>, all: Vec<db::Upstream>) -> Index {
        let mut approved: HashMap<Uuid, Vec<db::Upstream>> = HashMap::new();
        let mut open: HashMap<Uuid, Vec<db::Upstream>> = HashMap::new();
        for v in all {
            let to = if v.status == "approved" {
                &mut approved
            } else {
                &mut open
            };
            to.entry(v.source_id).or_default().push(v);
        }
        for l in approved.values_mut().chain(open.values_mut()) {
            l.sort_by(|a, b| version::compare(&b.version, &a.version));
        }
        Index {
            sources,
            approved,
            open,
        }
    }

    /// The engine approved a version in this round: what needs it can go on at once.
    pub fn now_approved(&mut self, v: &db::Upstream) {
        if let Some(l) = self.open.get_mut(&v.source_id) {
            l.retain(|x| x.version != v.version);
        }
        let l = self.approved.entry(v.source_id).or_default();
        l.push(v.clone());
        l.sort_by(|a, b| version::compare(&b.version, &a.version));
    }

    fn approved(&self, id: Uuid) -> &[db::Upstream] {
        self.approved.get(&id).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn newest_approved(&self, id: Uuid) -> Option<&db::Upstream> {
        self.approved(id).first()
    }

    /// Tracked apps that can meet a need, best first: the package itself on the same feed, the
    /// same package on another feed of that kind, then the same known app elsewhere
    /// (`schema/app-families/known.json`). The flag says whether versions count the same way.
    fn candidates(&self, of: &db::Source, need: &Need) -> Vec<(&db::Source, bool)> {
        let kind = FeedKind::parse(&of.feed_kind);
        let known = app_family::known_key(kind, &need.id);
        let mut out: Vec<(u8, &db::Source)> = self
            .sources
            .iter()
            // A line held at an older release (`variant`, the Windows 7 runtimes) is for the
            // devices it was made for, never what an app on any PC needs.
            .filter(|s| s.id != of.id && s.variant.is_empty() && links_one_by_one(&s.feed_kind))
            .filter_map(|s| {
                let k = FeedKind::parse(&s.feed_kind);
                let same_id =
                    s.package_id.eq_ignore_ascii_case(&need.id) && app_family::same_place(k, kind);
                let rank = if same_id && s.feed_id == of.feed_id {
                    0
                } else if same_id {
                    1
                } else if known.is_some() && app_family::known_key(k, &s.package_id) == known {
                    2
                } else {
                    return None;
                };
                Some((rank, s))
            })
            .collect();
        out.sort_by_key(|(r, s)| (*r, s.created_at));
        out.into_iter().map(|(r, s)| (s, r < 2)).collect()
    }

    /// The tracked app for a need and its newest approved version that fits and `may` be used.
    /// Another feed's package has its own version numbers, so only the minimum counts there.
    fn find(
        &self,
        of: &db::Source,
        need: &Need,
        may: May,
    ) -> Option<(&db::Source, Option<&db::Upstream>)> {
        let c = self.candidates(of, need);
        let wide = Need {
            max: None,
            ..need.clone()
        };
        for (s, same) in &c {
            let range = if *same { need } else { &wide };
            let hit = self.approved(s.id).iter().find(|v| {
                v.setting.is_some()
                    && v.sha256.is_some()
                    && hold::still_offered(v.listed, v.moderated_ok)
                    && range.fits(&v.version)
                    && may(s, &v.version)
            });
            if hit.is_some() {
                return Some((s, hit));
            }
        }
        c.first().map(|(s, _)| (*s, None))
    }

    fn met(&self, of: &db::Source, need: &Need, may: May) -> bool {
        matches!(self.find(of, need, may), Some((_, Some(_))))
    }

    fn ignored(of: &db::Source, need: &Need) -> bool {
        of.ignored_dependencies
            .iter()
            .any(|i| i.eq_ignore_ascii_case(&need.id))
    }

    fn state(
        &self,
        of: &db::Source,
        need: &Need,
        blocks: &[app_discovery::Block],
    ) -> (NeedState, Option<&db::Source>, Option<&db::Upstream>) {
        if Index::ignored(of, need) {
            return (NeedState::NotNeeded, None, None);
        }
        match self.find(of, need, &|_, _| true) {
            Some((s, Some(v))) => (NeedState::Ready, Some(s), Some(v)),
            Some((s, None)) => (NeedState::Waiting, Some(s), None),
            None if app_discovery::blocked_by(blocks, of.feed_id, &need.id).is_some() => {
                (NeedState::Blocked, None, None)
            }
            None => (NeedState::Untracked, None, None),
        }
    }

    /// Package IDs that hold an automatic step to `v`: unmet, and new compared with `before` (the
    /// version devices get now). A gap that was there before holds nothing, and neither does
    /// anything when nobody recorded what `before` needed; with no version before, every unmet
    /// need holds.
    pub fn holds(
        &self,
        src: &db::Source,
        v: &db::Upstream,
        before: Option<&db::Upstream>,
        may: May,
    ) -> Vec<String> {
        if !links_one_by_one(&src.feed_kind) {
            return vec![];
        }
        let Some(needs) = recorded(v) else {
            return vec![];
        };
        let old = match before.map(recorded) {
            Some(None) => return vec![],
            Some(Some(o)) => o,
            None => vec![],
        };
        needs
            .iter()
            .filter(|n| !Index::ignored(src, n))
            .filter(|n| deps::change(n, &old) != Change::Same)
            .filter(|n| !self.met(src, n, may))
            .map(|n| n.id.clone())
            .collect()
    }

    /// The components of a version, in the order devices install them (a component's own needs
    /// before it). `held`: the components the policy has now; one of them is kept when its app has
    /// nothing better to offer (its version was rejected or withdrawn since). `None` when the
    /// version needs nothing MyDM links, or nobody recorded it.
    pub fn components(
        &self,
        src: &db::Source,
        v: &db::Upstream,
        held: &[Value],
        may: May,
    ) -> Option<Components> {
        if !links_one_by_one(&src.feed_kind) || recorded(v)?.is_empty() {
            return None;
        }
        let mut walk = Walk {
            ix: self,
            held,
            may,
            seen: HashSet::from([src.id]),
            msix: is_msix(v),
            out: Components::default(),
        };
        walk.collect(src, v, 0);
        Some(walk.out)
    }

    /// The apps whose newest version needs this one.
    fn needed_by(&self, app: &db::Source) -> Vec<&db::Source> {
        self.sources
            .iter()
            .filter(|s| s.id != app.id && links_one_by_one(&s.feed_kind))
            .filter(|s| {
                self.needs(s).iter().any(|n| {
                    self.find(s, n, &|_, _| true)
                        .is_some_and(|(x, _)| x.id == app.id)
                })
            })
            .collect()
    }

    /// Tracked apps that need the same package in a version this app can't use, so the two don't
    /// go together on one device: their ranges exclude each other, or the newest approved
    /// version one of them gets is above what the other allows (devices keep the newer one).
    fn conflicts(&self, src: &db::Source) -> Vec<Conflict> {
        let kind = FeedKind::parse(&src.feed_kind);
        let mine = self.needs(src);
        let above = |of: &db::Source, need: &Need, limit: &Need| {
            limit.max.is_some()
                && matches!(self.find(of, need, &|_, _| true), Some((s, Some(v)))
                if s.package_id.eq_ignore_ascii_case(&limit.id)
                    && !limit.fits(&v.version)
                    && limit.min.as_ref().is_none_or(|m| {
                        version::compare(&v.version, &m.version).is_gt()
                    }))
        };
        let mut out = Vec::new();
        for o in &self.sources {
            if o.id == src.id
                || !links_one_by_one(&o.feed_kind)
                || !app_family::same_place(FeedKind::parse(&o.feed_kind), kind)
            {
                continue;
            }
            for theirs in self.needs(o) {
                let Some(n) = mine.iter().find(|n| n.id.eq_ignore_ascii_case(&theirs.id)) else {
                    continue;
                };
                if n.excludes(&theirs) || above(o, &theirs, n) || above(src, n, &theirs) {
                    out.push(Conflict {
                        source_id: o.id,
                        app_id: o.app_id,
                        name: o.name.clone(),
                        package_id: n.id.clone(),
                        range: n.range.clone(),
                        other_range: theirs.range.clone(),
                    });
                }
            }
        }
        out
    }

    /// Pairs of apps among `apps` (catalog app IDs) that need the same package in versions that
    /// don't go together, each pair once; only pairs with an app in `touching` when given
    /// (readiness, `readiness.rs`: apps of one policy against what its groups already have).
    pub fn conflicts_among(
        &self,
        apps: &BTreeSet<Uuid>,
        touching: Option<&BTreeSet<Uuid>>,
    ) -> Vec<AppConflict> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for s in self.sources.iter().filter(|s| apps.contains(&s.app_id)) {
            for c in self.conflicts(s) {
                if !apps.contains(&c.app_id) || c.app_id == s.app_id {
                    continue;
                }
                if touching.is_some_and(|t| !t.contains(&s.app_id) && !t.contains(&c.app_id)) {
                    continue;
                }
                let key = (
                    s.app_id.min(c.app_id),
                    s.app_id.max(c.app_id),
                    c.package_id.to_lowercase(),
                );
                if seen.insert(key) {
                    out.push(AppConflict {
                        app_id: s.app_id,
                        name: s.name.clone(),
                        other_app_id: c.app_id,
                        other_name: c.name,
                        package_id: c.package_id,
                        range: c.range,
                        other_range: c.other_range,
                    });
                }
            }
        }
        out
    }

    /// The version that matters for what is missing: the newest one waiting, else the newest
    /// approved.
    fn current(&self, id: Uuid) -> Option<&db::Upstream> {
        let open = self.open.get(&id).and_then(|l| l.first());
        match (open, self.newest_approved(id)) {
            (Some(o), Some(a)) if version::compare(&o.version, &a.version).is_lt() => Some(a),
            (Some(o), _) => Some(o),
            (None, a) => a,
        }
    }

    /// What the current version needs, without what an admin marked as not needed.
    fn needs(&self, src: &db::Source) -> Vec<Need> {
        if !links_one_by_one(&src.feed_kind) {
            return vec![];
        }
        let mut n = self.current(src.id).and_then(recorded).unwrap_or_default();
        n.retain(|n| !Index::ignored(src, n));
        n
    }

    /// How many needs of the current version are not met (for the tracked apps list).
    pub fn unmet(&self, src: &db::Source) -> usize {
        self.needs(src)
            .iter()
            .filter(|n| !self.met(src, n, &|_, _| true))
            .count()
    }

    /// Order for the engine: apps that need nothing first, so what they unblock goes on in the
    /// same round.
    pub fn by_need(&self) -> Vec<db::Source> {
        let mut l: Vec<(usize, &db::Source)> = self
            .sources
            .iter()
            .map(|s| (self.depth(s, &mut HashSet::new()), s))
            .collect();
        l.sort_by_key(|(d, _)| *d);
        l.into_iter().map(|(_, s)| s.clone()).collect()
    }

    fn depth(&self, s: &db::Source, seen: &mut HashSet<Uuid>) -> usize {
        if seen.len() > MAX_DEPTH || !seen.insert(s.id) {
            return 0;
        }
        self.needs(s)
            .iter()
            .filter_map(|n| self.find(s, n, &|_, _| true))
            .map(|(x, _)| 1 + self.depth(x, seen))
            .max()
            .unwrap_or(0)
    }
}

struct Walk<'a> {
    ix: &'a Index,
    held: &'a [Value],
    may: May<'a>,
    seen: HashSet<Uuid>,
    /// Only an MSIX app can bring MSIX packages along: agents install the parts of other apps
    /// as MSI or EXE.
    msix: bool,
    out: Components,
}

impl Walk<'_> {
    fn collect(&mut self, src: &db::Source, v: &db::Upstream, depth: usize) {
        let ix = self.ix;
        for need in recorded(v).unwrap_or_default() {
            if Index::ignored(src, &need) {
                continue;
            }
            let Some((s, hit)) = ix.find(src, &need, self.may) else {
                self.out.missing.push(need.id);
                continue;
            };
            if hit.is_some_and(is_msix) && !self.msix {
                self.out.missing.push(need.id);
                continue;
            }
            if !self.seen.insert(s.id) {
                // Already taken for another need: the higher minimum counts.
                raise(&mut self.out.list, s.app_id, &need);
                continue;
            }
            let id = s.app_id.to_string();
            let now = self
                .held
                .iter()
                .find(|c| c["mdm"]["app_id"].as_str() == Some(id.as_str()));
            if let Some(u) = hit.filter(|_| depth + 1 < MAX_DEPTH) {
                self.collect(s, u, depth + 1);
            }
            let entry = match (hit, now) {
                // Never back to an older package than the policy has.
                (Some(u), Some(h)) => {
                    let new = component(s, u, &need);
                    if older(&new, h) {
                        h.clone()
                    } else {
                        new
                    }
                }
                (Some(u), None) => component(s, u, &need),
                (None, Some(h)) => h.clone(),
                (None, None) => {
                    self.out.missing.push(need.id);
                    continue;
                }
            };
            if self.out.list.len() >= MAX_COMPONENTS {
                self.out.missing.push(need.id);
            } else {
                self.out.list.push(entry);
            }
        }
    }
}

fn is_msix(v: &db::Upstream) -> bool {
    v.setting.as_ref().is_some_and(crate::msix_apps::is_msix)
}

fn older(a: &Value, b: &Value) -> bool {
    match (a["version"].as_str(), b["version"].as_str()) {
        (Some(a), Some(b)) => version::compare(a, b).is_lt(),
        _ => false,
    }
}

fn raise(list: &mut [Value], app: Uuid, need: &Need) {
    let Some(min) = need.min.as_ref().map(|b| b.version.as_str()) else {
        return;
    };
    let id = app.to_string();
    for c in list
        .iter_mut()
        .filter(|c| c["mdm"]["app_id"].as_str() == Some(id.as_str()))
    {
        let have = c["at_least"].as_str().unwrap_or("0");
        if version::compare(min, have).is_gt() {
            if let Some(m) = at_least(min, c["version"].as_str()) {
                c["at_least"] = json!(m);
            }
        }
    }
}

/// The oldest version that will do, in the numbers Windows lists. A minimum above the package's
/// own listed version means the feed counts differently from Windows: the package's version then.
fn at_least(min: &str, listed: Option<&str>) -> Option<String> {
    let usable = !min.is_empty()
        && min.len() <= 64
        && min
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".+~:_-".contains(c));
    match listed {
        Some(l) if usable && version::compare(min, l).is_gt() => Some(l.to_string()),
        _ => usable.then(|| min.to_string()),
    }
}

/// The name Windows lists, without the version some installers put behind it
/// ("… Redistributable (x64) - 14.44.35211"), so another version is recognised too.
fn without_version(name: &str, listed: Option<&str>) -> String {
    let t = name.trim();
    let Some((head, last)) = t.rsplit_once(' ') else {
        return t.to_string();
    };
    let v = last.trim_start_matches(['v', 'V']);
    let versionish = v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars().all(|c| c.is_ascii_digit() || c == '.')
        && (v.contains('.') || listed == Some(v));
    let head = head.trim_end_matches([' ', '-', '–']);
    if versionish && !head.is_empty() {
        head.to_string()
    } else {
        t.to_string()
    }
}

/// Names the Visual C++ runtime is listed under: Microsoft renamed it several times, and a device
/// may have any of them.
fn runtime_names(src: &db::Source) -> Vec<String> {
    let key = app_family::known_key(FeedKind::parse(&src.feed_kind), &src.package_id);
    let arch = match key.as_deref() {
        Some("vcredist-x64") => "x64",
        Some("vcredist-x86") => "x86",
        Some("vcredist-arm64") => "Arm64",
        _ => return vec![],
    };
    ["v14", "2015-2022", "2015-2019", "2017", "2015"]
        .iter()
        .map(|y| format!("Microsoft Visual C++ {y} Redistributable ({arch})"))
        .collect()
}

/// One entry of `mdm.components`: the approved version's setting without the parts that only make
/// sense for an app of its own.
fn component(src: &db::Source, v: &db::Upstream, need: &Need) -> Value {
    let s = v.setting.clone().unwrap_or_default();
    let mut c = json!({"name": src.name});
    for k in [
        "name",
        "format",
        "version",
        "product_code",
        "install_args",
        "msi_properties",
        // A `desktop.runtime@1` package: the agent finds the runtime as its own plugin does
        // (docs/design/runtime-templates.md).
        "runtime",
        "arch",
        "release",
    ] {
        if let Some(x) = s.get(k) {
            c[k] = x.clone();
        }
    }
    // Found by its family, as Windows names it (docs/design/msix-apps.md).
    if let Some(f) = s.get("package_family_name") {
        c["format"] = json!(mdm_core::msix_app::FORMAT);
        c["package_family_name"] = f.clone();
    }
    let listed = s["version"].as_str();
    if let Some(m) = need.min.as_ref().and_then(|b| at_least(&b.version, listed)) {
        c["at_least"] = json!(m);
    }
    let mut names = runtime_names(src);
    if names.is_empty() {
        let given = [
            s["display_name"].as_str(),
            s["name"].as_str(),
            Some(src.name.as_str()),
        ];
        for n in given.into_iter().flatten() {
            let n: String = without_version(n, listed).chars().take(200).collect();
            if !n.is_empty() && !names.contains(&n) {
                names.push(n);
            }
        }
    }
    c["detect"] = json!({"display_names": names, "match": "prefix"});
    c["mdm"] = json!({});
    for k in ["sha256", "size", "architectures", "app_id"] {
        if let Some(x) = s["mdm"].get(k) {
            c["mdm"][k] = x.clone();
        }
    }
    c
}

/// Put the components into a setting value. An empty list says MyDM looks after them (nothing is
/// approved yet); no list means the version needs nothing.
pub fn put(value: &mut Value, c: Option<Components>) {
    let Some(m) = value.get_mut("mdm").and_then(Value::as_object_mut) else {
        return;
    };
    match c {
        Some(c) => {
            m.insert("components".into(), json!(c.list));
        }
        None => {
            m.remove("components");
        }
    }
}

/// The components a setting value has.
pub fn held(value: &Value) -> Option<&Vec<Value>> {
    value.pointer("/mdm/components").and_then(Value::as_array)
}

/// The packages of a Linux app's sets (`mdm.package_sets`).
pub fn set_hashes(value: &Value) -> impl Iterator<Item = &Value> {
    let sets = value.pointer("/mdm/package_sets").and_then(Value::as_array);
    sets.into_iter()
        .flatten()
        .filter_map(|s| s["packages"].as_array())
        .flatten()
        .map(|p| &p["sha256"])
}

// ---------- tracking ----------

/// Where a missing package is tracked from: the app's own feed, or winget for a known app whose
/// Chocolatey package runs scripts MyDM can't convert (the Visual C++ runtimes).
fn place_to_track<'a>(
    feeds: &'a [db::Feed],
    src: &db::Source,
    need: &Need,
) -> Option<(&'a db::Feed, String)> {
    let kind = FeedKind::parse(&src.feed_kind);
    if matches!(kind, FeedKind::NugetV2 | FeedKind::NugetV3) {
        let winget = app_family::known_key(kind, &need.id).and_then(|k| app_family::winget_id(&k));
        let order = crate::feed_order::order_of(feeds);
        let feed = feeds
            .iter()
            .filter(|f| {
                f.enabled
                    && matches!(
                        FeedKind::parse(&f.kind),
                        FeedKind::WingetGithub | FeedKind::WingetRest
                    )
            })
            .min_by_key(|f| order.get(&f.id));
        if let (Some(id), Some(f)) = (winget, feed) {
            return Some((f, id));
        }
    }
    feeds
        .iter()
        .find(|f| f.id == src.feed_id)
        .map(|f| (f, need.id.clone()))
}

#[derive(Debug, Clone, Serialize)]
pub struct Tracked {
    /// The need as the app's feed names it.
    pub package_id: String,
    pub source_id: Uuid,
    pub app_id: Uuid,
    pub feed_name: String,
    /// The package that is tracked: another one than `package_id` for a known app on winget.
    pub tracked_as: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotTracked {
    pub package_id: String,
    pub reason: String,
}

#[derive(Debug, Default, Serialize)]
pub struct TrackAnswer {
    pub tracked: Vec<Tracked>,
    pub skipped: Vec<NotTracked>,
}

/// Track the missing needs of an app's current version (`only`: those, else all), with the app's
/// approval mode and quarantine.
async fn track_missing(
    st: &AppState,
    ix: &Index,
    src: &db::Source,
    only: Option<&[String]>,
) -> ApiResult<TrackAnswer> {
    let mut out = TrackAnswer::default();
    let feeds = db::feeds(&st.pool, st.tenant_id).await?;
    let blocks = app_discovery::blocklist(&st.pool, st.tenant_id).await?;
    let root = src.dependency_of.unwrap_or(src.id);
    let mut brought = ix
        .sources
        .iter()
        .filter(|s| s.dependency_of == Some(root))
        .count();
    for need in ix.needs(src) {
        if only.is_some_and(|o| !o.iter().any(|x| x.eq_ignore_ascii_case(&need.id)))
            || ix.state(src, &need, &blocks).0 != NeedState::Untracked
        {
            continue;
        }
        let skipped = |reason: String| NotTracked {
            package_id: need.id.clone(),
            reason,
        };
        if only.is_none() && brought >= MAX_FOLLOWED {
            out.skipped.push(skipped(format!(
                "this app already brought in {MAX_FOLLOWED} others: track it yourself if it is right"
            )));
            continue;
        }
        let Some((feed, package)) = place_to_track(&feeds, src, &need) else {
            out.skipped.push(skipped("the feed is gone".into()));
            continue;
        };
        let new = updates::NewSource::dependency(feed.id, &package, src);
        match updates::track_source(st, new).await {
            Ok(s) => {
                let mut conn = st.pool.acquire().await?;
                db::set_dependency_of(&mut conn, st.tenant_id, s.id, root).await?;
                brought += 1;
                out.tracked.push(Tracked {
                    package_id: need.id.clone(),
                    source_id: s.id,
                    app_id: s.app_id,
                    feed_name: s.feed_name,
                    tracked_as: s.package_id,
                });
            }
            Err(ApiError::Conflict(m) | ApiError::BadRequest(m)) => out.skipped.push(skipped(m)),
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Engine step: track what apps with `track_dependencies` need. What they need in turn follows in
/// the next rounds, once staging has read it. Returns how many were added.
pub async fn follow(st: &AppState) -> ApiResult<usize> {
    let mut ix = Index::load(st).await?;
    let follow: Vec<db::Source> = ix
        .sources
        .iter()
        .filter(|s| s.track_dependencies && ix.unmet(s) > 0)
        .cloned()
        .collect();
    let mut n = 0;
    for src in &follow {
        let added = track_missing(st, &ix, src, None).await?.tracked.len();
        if added > 0 {
            n += added;
            // The next app may need the same package.
            ix = Index::load(st).await?;
        }
    }
    if n > 0 {
        crate::app_approve::after_add(st).await;
    }
    Ok(n)
}

// ---------- API ----------

#[derive(Debug, Serialize)]
pub struct NeedView {
    pub package_id: String,
    /// The range as the feed wrote it, e.g. `[1.0,2.0)`; absent: any version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range: Option<String>,
    pub name: String,
    pub state: NeedState,
    /// Compared with the version before.
    pub change: Change,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<Uuid>,
    /// The approved version devices get.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The newest version waiting for a decision or its quarantine, with its status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_status: Option<String>,
    /// The last error of the feed for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Automatic approval waits for this one.
    pub holds: bool,
}

#[derive(Debug, Serialize)]
pub struct VersionNeeds {
    pub version: String,
    /// False: nobody recorded what this version needs, which doesn't mean it needs nothing.
    pub recorded: bool,
    pub needs: Vec<NeedView>,
    /// Packages the version before needed and this one doesn't.
    pub removed: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct NeededBy {
    pub source_id: Uuid,
    pub app_id: Uuid,
    pub name: String,
}

/// Another tracked app that needs the same package in a version this one can't use.
#[derive(Debug, Serialize)]
pub struct Conflict {
    pub source_id: Uuid,
    pub app_id: Uuid,
    pub name: String,
    pub package_id: String,
    /// What this app needs.
    pub range: Option<String>,
    /// What the other one needs.
    pub other_range: Option<String>,
}

/// Two apps of one policy or device that need the same package in versions that exclude each
/// other ([`Index::conflicts_among`]).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AppConflict {
    pub app_id: Uuid,
    pub name: String,
    pub other_app_id: Uuid,
    pub other_name: String,
    pub package_id: String,
    /// What the first app needs.
    pub range: Option<String>,
    /// What the other one needs.
    pub other_range: Option<String>,
}

/// The catalog apps that app settings name in `mdm.app_id`.
pub fn apps_of(settings: &[mdm_core::policy::Setting]) -> BTreeSet<Uuid> {
    settings
        .iter()
        .filter_map(|s| s.value.get("mdm")?.get("app_id")?.as_str()?.parse().ok())
        .collect()
}

#[derive(Debug, Serialize)]
pub struct VersionPackages {
    pub version: String,
    /// False: staging hasn't worked them out, so devices use their own repositories.
    pub recorded: bool,
    /// Staging was asked to work them out again and hasn't yet.
    pub requested: bool,
    pub sets: Vec<ReleasePackages>,
}

/// What a version needs on one distribution release.
#[derive(Debug, Serialize)]
pub struct ReleasePackages {
    /// `noble`, `bookworm`, `el9`, `f45`.
    pub release: String,
    pub packages: Vec<SetPackage>,
    /// Bytes of all packages; a device downloads only those it lacks.
    pub size: u64,
    /// Needs no feed for this release has: devices get them from their own repositories.
    pub missing: Vec<String>,
    pub problems: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SetPackage {
    pub name: String,
    pub version: String,
    pub size: u64,
}

#[derive(Debug, Serialize)]
pub struct GroupGap {
    pub group_id: Uuid,
    pub group_name: String,
}

#[derive(Debug, Serialize)]
pub struct Dependencies {
    /// Whether MyDM links this feed's dependencies to tracked apps (Chocolatey and winget).
    pub supported: bool,
    pub track_dependencies: bool,
    pub ignored: Vec<String>,
    /// The version the summary is about: the newest one waiting, else the newest approved.
    pub current: Option<String>,
    /// Newest first.
    pub versions: Vec<VersionNeeds>,
    pub needed_by: Vec<NeededBy>,
    /// Apps that shouldn't be on the same devices as this one (Chocolatey and winget). Only a
    /// warning: many apps run with a newer version than they state.
    pub conflicts: Vec<Conflict>,
    /// apt, dnf and Alpine: the packages devices get with each version, so they need no repository.
    /// Empty for other feeds.
    pub packages: Vec<VersionPackages>,
    /// Groups that have the app without components it could have (added before this feature, or
    /// before a dependency was approved). They get them with the next version, or now with
    /// `POST …/rollout` and `components_only`.
    pub groups_without: Vec<GroupGap>,
}

/// `GET /api/v1/app-updates/sources/{id}/dependencies`: what each version of a tracked app needs,
/// whether it is there, and which tracked apps need this one.
pub async fn get(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Dependencies>> {
    let src = db::any_source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let ix = Index::load(&st).await?;
    let blocks = app_discovery::blocklist(&st.pool, st.tenant_id).await?;
    let supported = links_one_by_one(&src.feed_kind);
    let mut versions = Vec::new();
    let mut groups_without = Vec::new();
    let mut packages = Vec::new();
    if matches!(
        FeedKind::parse(&src.feed_kind),
        FeedKind::Apt | FeedKind::Rpm | FeedKind::Alpine
    ) {
        let asked = db::packages_waiting(&st.pool, st.tenant_id, id).await?;
        let mut rows = db::upstream_versions(&st.pool, st.tenant_id, id).await?;
        rows.retain(|v| v.setting.is_some());
        rows.sort_by(|a, b| version::compare(&b.version, &a.version));
        packages = rows.iter().map(|v| package_view(v, &asked)).collect();
    }
    if supported {
        let mut rows = db::upstream_versions(&st.pool, st.tenant_id, id).await?;
        rows.sort_by(|a, b| version::compare(&b.version, &a.version));
        for (i, v) in rows.iter().enumerate() {
            let before = rows[i + 1..].iter().find_map(recorded);
            versions.push(view(&ix, &src, v, before.as_deref(), &blocks));
        }
        groups_without = updates::groups_without_components(&st, id)
            .await?
            .into_iter()
            .map(|(group_id, group_name)| GroupGap {
                group_id,
                group_name,
            })
            .collect();
    }
    Ok(Json(Dependencies {
        supported,
        track_dependencies: src.track_dependencies,
        ignored: src.ignored_dependencies.clone(),
        current: ix.current(id).map(|v| v.version.clone()),
        conflicts: ix.conflicts(&src),
        versions,
        needed_by: ix
            .needed_by(&src)
            .into_iter()
            .map(|s| NeededBy {
                source_id: s.id,
                app_id: s.app_id,
                name: s.name.clone(),
            })
            .collect(),
        packages,
        groups_without,
    }))
}

fn package_view(v: &db::Upstream, asked: &[String]) -> VersionPackages {
    use mdm_core::linux_pkg::PackageSet;
    let of = |v: Option<&Value>| v.cloned().unwrap_or_default();
    let setting = v.setting.as_ref();
    let sets: Vec<PackageSet> =
        serde_json::from_value(of(setting.map(|s| &s["mdm"]["package_sets"]))).unwrap_or_default();
    let resolved = v.resolved.as_ref();
    let notes: Option<Vec<mdm_feeds::PackageSetNote>> =
        serde_json::from_value(of(resolved.map(|r| &r["package_sets"]))).unwrap_or_default();
    VersionPackages {
        version: v.version.clone(),
        recorded: notes.is_some(),
        requested: asked.contains(&v.version),
        sets: notes
            .unwrap_or_default()
            .into_iter()
            .map(|n| {
                let list = sets.iter().find(|s| s.release == n.release);
                let packages: Vec<SetPackage> = list
                    .map(|s| s.packages.as_slice())
                    .unwrap_or_default()
                    .iter()
                    .map(|p| SetPackage {
                        name: p.name.clone(),
                        version: p.version.clone(),
                        size: p.size,
                    })
                    .collect();
                ReleasePackages {
                    release: n.release,
                    size: packages.iter().map(|p| p.size).sum(),
                    packages,
                    missing: n.missing,
                    problems: n.problems,
                }
            })
            .collect(),
    }
}

#[derive(Debug, Serialize)]
pub struct PackagesAnswer {
    pub version: String,
    /// Staging works them out in its next round.
    pub requested: bool,
}

/// `POST /api/v1/app-updates/sources/{id}/versions/{version}/packages`: work out again what an apt,
/// dnf or Alpine version needs, with today's repositories. For versions from before MyDM kept these
/// packages, and to bring in fixes of libraries. Needs the permission to approve, since it changes
/// what devices install with an approved version.
pub async fn rework_packages(
    State(st): State<AppState>,
    Path((id, ver)): Path<(Uuid, String)>,
) -> ApiResult<(axum::http::StatusCode, Json<PackagesAnswer>)> {
    let src = db::source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if !matches!(
        FeedKind::parse(&src.feed_kind),
        FeedKind::Apt | FeedKind::Rpm | FeedKind::Alpine
    ) {
        return Err(ApiError::BadRequest(
            "only packages of apt, dnf and Alpine repositories come with a set of packages".into(),
        ));
    }
    let mut tx = st.pool.begin().await?;
    if !db::request_packages(&mut tx, st.tenant_id, id, &ver).await? {
        return Err(ApiError::NotFound);
    }
    mdm_db::audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "app_update.packages_requested",
        &format!("app_source:{id}"),
        json!({"version": ver}),
    )
    .await?;
    sqlx::query("SELECT pg_notify('mdm_feed_lookup', 'packages')")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((
        axum::http::StatusCode::ACCEPTED,
        Json(PackagesAnswer {
            version: ver,
            requested: true,
        }),
    ))
}

fn view(
    ix: &Index,
    src: &db::Source,
    v: &db::Upstream,
    before: Option<&[Need]>,
    blocks: &[app_discovery::Block],
) -> VersionNeeds {
    let needs = recorded(v);
    let holds = match v.status.as_str() {
        "quarantined" | "ready" | "needs_review" => {
            ix.holds(src, v, ix.newest_approved(src.id), &|_, _| true)
        }
        _ => vec![],
    };
    let removed = match &needs {
        Some(now) => before
            .unwrap_or_default()
            .iter()
            .filter(|b| !now.iter().any(|n| n.id.eq_ignore_ascii_case(&b.id)))
            .map(|b| b.id.clone())
            .collect(),
        None => vec![],
    };
    let one = |n: &Need| {
        let (state, s, u) = ix.state(src, n, blocks);
        let lacking = s.filter(|_| u.is_none());
        let pending = lacking
            .and_then(|s| ix.open.get(&s.id))
            .and_then(|l| l.iter().find(|p| n.fits(&p.version)).or(l.first()));
        NeedView {
            package_id: n.id.clone(),
            range: n.range.clone(),
            name: s
                .map(|s| s.name.clone())
                .or_else(|| app_family::known_name(FeedKind::parse(&src.feed_kind), &n.id))
                .unwrap_or_else(|| n.id.clone()),
            state,
            // Without a recorded version before, there is nothing to compare with.
            change: before.map_or(Change::Same, |b| deps::change(n, b)),
            source_id: s.map(|s| s.id),
            app_id: s.map(|s| s.app_id),
            version: u.map(|u| u.version.clone()),
            pending_version: pending.map(|p| p.version.clone()),
            pending_status: pending.map(|p| p.status.clone()),
            error: lacking.and_then(|s| s.last_error.clone()),
            holds: holds.contains(&n.id),
        }
    };
    VersionNeeds {
        version: v.version.clone(),
        recorded: needs.is_some(),
        needs: needs.unwrap_or_default().iter().map(one).collect(),
        removed,
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct TrackRequest {
    /// Package IDs to track; absent: everything the current version needs and lacks.
    #[serde(default)]
    pub package_ids: Option<Vec<String>>,
}

/// `POST /api/v1/app-updates/sources/{id}/dependencies/track`: track what the app needs, with its
/// approval mode and quarantine. Nothing is installed by it: each one goes through its own
/// quarantine and approval.
pub async fn track(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<TrackRequest>>,
) -> ApiResult<Json<TrackAnswer>> {
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "tracked apps are for every group: not for a caller scoped to some groups",
        });
    }
    let b = body.map(|b| b.0).unwrap_or_default();
    if b.package_ids.as_ref().is_some_and(|p| p.len() > 100) {
        return Err(ApiError::BadRequest("package_ids: at most 100".into()));
    }
    let src = db::source(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let ix = Index::load(&st).await?;
    let out = track_missing(&st, &ix, &src, b.package_ids.as_deref()).await?;
    if !out.tracked.is_empty() {
        crate::app_approve::after_add(&st).await;
    }
    Ok(Json(out))
}

/// The versions to approve together with `v`, needs of needs first, and the package IDs that are
/// left over: for each need without a fitting approved version the newest one that only waits for
/// a decision or its quarantine. A version in review, or one that isn't there yet, is a decision
/// of its own.
pub fn to_approve(
    ix: &Index,
    src: &db::Source,
    v: &db::Upstream,
) -> (Vec<(Uuid, String)>, Vec<String>) {
    let (mut take, mut left) = (vec![], vec![]);
    approve_walk(
        ix,
        src,
        v,
        &mut HashSet::from([src.id]),
        &mut take,
        &mut left,
    );
    (take, left)
}

fn approve_walk(
    ix: &Index,
    src: &db::Source,
    v: &db::Upstream,
    seen: &mut HashSet<Uuid>,
    take: &mut Vec<(Uuid, String)>,
    left: &mut Vec<String>,
) {
    if !links_one_by_one(&src.feed_kind) || seen.len() > MAX_COMPONENTS {
        return;
    }
    for n in recorded(v).unwrap_or_default() {
        if Index::ignored(src, &n) {
            continue;
        }
        let Some((s, have)) = ix.find(src, &n, &|_, _| true) else {
            left.push(n.id);
            continue;
        };
        if !seen.insert(s.id) {
            continue;
        }
        let open = || {
            ix.open
                .get(&s.id)?
                .iter()
                .filter(|u| matches!(u.status.as_str(), "ready" | "quarantined"))
                .filter(|u| u.setting.is_some() && u.sha256.is_some())
                .filter(|u| u.review.as_array().is_none_or(|r| r.is_empty()))
                .find(|u| n.fits(&u.version) && hold::still_offered(u.listed, u.moderated_ok))
        };
        match (have, open()) {
            (Some(u), _) => approve_walk(ix, s, u, seen, take, left),
            (None, Some(u)) => {
                approve_walk(ix, s, u, seen, take, left);
                take.push((s.id, u.version.clone()));
            }
            (None, None) => left.push(n.id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listed_names_lose_their_version() {
        for (name, want) in [
            (
                "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.44.35211",
                "Microsoft Visual C++ 2015-2022 Redistributable (x64)",
            ),
            ("7-Zip 24.08 (x64)", "7-Zip 24.08 (x64)"),
            ("WinMerge v2.16.44", "WinMerge"),
            ("Office 365", "Office 365"),
            ("3.5", "3.5"),
        ] {
            assert_eq!(without_version(name, Some("14.44.35211.0")), want);
        }
        assert_eq!(without_version("Tool 12", Some("12")), "Tool");
    }

    #[test]
    fn minimum_in_windows_numbers() {
        assert_eq!(at_least("14.0", Some("14.44.1")).as_deref(), Some("14.0"));
        // The feed says 2024.1, Windows lists 5.2: any copy as new as the package will do.
        assert_eq!(at_least("2024.1", Some("5.2")).as_deref(), Some("5.2"));
        assert_eq!(at_least("1 0", Some("5")), None);
    }
}
