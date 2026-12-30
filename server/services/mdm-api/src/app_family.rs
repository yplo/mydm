// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! One app, several platforms (docs/design/app-lifecycle-and-internal-app-store.md, "One app,
//! several platforms"): which catalog apps and feed packages are the same app, so Firefox from
//! winget, Debian and F-Droid is one entry. The group is worked out when it is read: the package is
//! a known one (`schema/app-families/known.json` and the application templates), or its name
//! without publisher, version, architecture and brackets is the same. An admin's own choice
//! (`apps.family`) wins. Helm charts and container images are the exception: only the publisher's
//! own copy, named in `known.json` by its whole address, joins an app; every other copy stays an
//! entry of its own (docs/design/helm-and-container-updates.md, "One app, every form"). Groups only show apps together: each member keeps its own feed, versions,
//! approvals, policies and block list entries.

use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    Json,
};
use mdm_db::{app_discovery, app_updates, apps, audit, feed_packages};
use mdm_feeds::{matching, FeedKind};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;
use uuid::Uuid;

/// Packages read from the feeds' lists for one lookup, and packages answered at most.
const CANDIDATES: i64 = 3000;
const MAX_MATCHES: usize = 100;

/// Where a package id comes from; the same id means different things in different places.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Place {
    Winget,
    Chocolatey,
    Apt,
    Dnf,
    Apk,
    Pkg,
    Android,
    /// A Helm chart or container image, by its address in full ([`form_address`]).
    Helm,
    Oci,
}

impl Place {
    fn of(kind: FeedKind) -> Option<Place> {
        Some(match kind {
            FeedKind::WingetGithub | FeedKind::WingetRest => Place::Winget,
            FeedKind::NugetV2 | FeedKind::NugetV3 => Place::Chocolatey,
            FeedKind::Apt => Place::Apt,
            FeedKind::Rpm => Place::Dnf,
            FeedKind::Alpine => Place::Apk,
            FeedKind::Freebsd => Place::Pkg,
            FeedKind::Fdroid => Place::Android,
            FeedKind::Helm => Place::Helm,
            FeedKind::Oci => Place::Oci,
            FeedKind::Unknown => return None,
        })
    }
}

#[derive(Debug, Deserialize)]
struct KnownFile {
    app_families_format: u32,
    apps: Vec<KnownApp>,
}

#[derive(Debug, Deserialize)]
struct KnownApp {
    key: String,
    name: String,
    #[serde(default)]
    winget: Vec<String>,
    #[serde(default)]
    chocolatey: Vec<String>,
    #[serde(default)]
    apt: Vec<String>,
    #[serde(default)]
    dnf: Vec<String>,
    #[serde(default)]
    apk: Vec<String>,
    /// FreeBSD package names.
    #[serde(default)]
    pkg: Vec<String>,
    #[serde(default)]
    android: Vec<String>,
    /// The publisher's own charts: repository address without `https://`, then the chart.
    #[serde(default)]
    helm: Vec<String>,
    /// The publisher's own images: registry and repository in full, without a tag.
    #[serde(default)]
    oci: Vec<String>,
}

#[derive(Debug, Default)]
struct Known {
    /// (place, package in lower case) -> key
    by_id: HashMap<(Place, String), String>,
    /// plain name -> key
    by_name: HashMap<String, String>,
    names: BTreeMap<String, String>,
    /// The first winget ID of each app, in winget's spelling (its paths are case-sensitive).
    winget: BTreeMap<String, String>,
}

impl Known {
    fn add(&mut self, key: &str, name: &str, ids: Vec<(Place, String)>) {
        for (p, id) in ids {
            if p == Place::Winget {
                self.winget
                    .entry(key.to_string())
                    .or_insert_with(|| id.clone());
            }
            self.by_id
                .entry((p, id.to_ascii_lowercase()))
                .or_insert_with(|| key.to_string());
        }
        self.by_name
            .entry(plain(name, None))
            .or_insert_with(|| key.to_string());
        self.names
            .entry(key.to_string())
            .or_insert_with(|| name.to_string());
    }
    /// Every id of a known app, whatever feed it is in.
    fn ids(&self, key: &str) -> Vec<String> {
        let s: BTreeSet<String> = self
            .by_id
            .iter()
            .filter(|(_, k)| *k == key)
            .map(|((_, id), _)| id.clone())
            .collect();
        s.into_iter().collect()
    }
}

fn known() -> &'static Known {
    static K: OnceLock<Known> = OnceLock::new();
    K.get_or_init(|| {
        let mut k = Known::default();
        let file: KnownFile =
            serde_json::from_str(include_str!("../../../../schema/app-families/known.json"))
                .expect("schema/app-families/known.json");
        debug_assert_eq!(file.app_families_format, 1);
        for a in file.apps {
            let ids = [
                (Place::Winget, a.winget),
                (Place::Chocolatey, a.chocolatey),
                (Place::Apt, a.apt),
                (Place::Dnf, a.dnf),
                (Place::Apk, a.apk),
                (Place::Pkg, a.pkg),
                (Place::Android, a.android),
                (Place::Helm, a.helm),
                (Place::Oci, a.oci),
            ]
            .into_iter()
            .flat_map(|(p, v)| v.into_iter().map(move |id| (p, id)))
            .collect();
            k.add(&a.key, &a.name, ids);
        }
        for t in crate::app_templates::embedded().iter() {
            for a in &t.apps {
                let mut ids = vec![];
                if let Some(w) = &a.windows {
                    ids.extend(w.winget.clone().map(|id| (Place::Winget, id)));
                    ids.extend(w.chocolatey.clone().map(|id| (Place::Chocolatey, id)));
                }
                // A template may give Linux a different app (Geany for Notepad++), or an app of
                // several packages: neither says what one package is.
                if let Some(l) = a.linux.as_ref().filter(|_| a.homepage_linux.is_none()) {
                    if let [p] = l.apt.as_slice() {
                        ids.push((Place::Apt, p.clone()));
                    }
                    if let [p] = l.dnf.as_slice() {
                        ids.push((Place::Dnf, p.clone()));
                    }
                }
                k.add(&a.key, a.base_name(), ids);
            }
        }
        k
    })
}

/// The known app a package ID of a feed is, whatever its name (app_dependencies.rs).
pub fn known_key(kind: FeedKind, id: &str) -> Option<String> {
    known()
        .by_id
        .get(&(Place::of(kind)?, id.to_ascii_lowercase()))
        .cloned()
}

/// What a known app is called.
pub fn known_name(kind: FeedKind, id: &str) -> Option<String> {
    known().names.get(&known_key(kind, id)?).cloned()
}

/// A known app's package ID on winget, as winget spells it.
pub fn winget_id(key: &str) -> Option<String> {
    known().winget.get(key).cloned()
}

/// The address in full of a chart or image on a feed; `None` for other packages.
pub fn form_address(kind: FeedKind, feed_url: &str, id: &str) -> Option<String> {
    match kind {
        FeedKind::Helm => mdm_feeds::helm::address(feed_url, id),
        FeedKind::Oci => mdm_feeds::oci::address(feed_url, id),
        _ => None,
    }
}

/// Whose copy a chart or image is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WhoseCopy {
    /// The publisher's own.
    Official,
    /// Another copy of an app whose official one is known.
    Other,
    /// No official copy is listed for an app of this name.
    NotKnown,
}

/// Whose copy the chart or image at `address` is. The last word of the address only finds the app
/// to compare with; it never makes a copy official.
pub fn copy_of(kind: FeedKind, address: &str) -> Option<WhoseCopy> {
    let place = Place::of(kind).filter(|p| matches!(p, Place::Helm | Place::Oci))?;
    let k = known();
    if k.by_id.contains_key(&(place, address.to_ascii_lowercase())) {
        return Some(WhoseCopy::Official);
    }
    let last = address.rsplit('/').next().unwrap_or(address);
    let listed = k
        .by_id
        .keys()
        .any(|(p, a)| *p == place && a.rsplit('/').next() == Some(last));
    Some(if listed {
        WhoseCopy::Other
    } else {
        WhoseCopy::NotKnown
    })
}

/// The publisher's own chart of this name, where it is listed: the repository and the chart.
pub fn official_chart(chart: &str) -> Option<(String, String)> {
    let chart = chart.to_ascii_lowercase();
    let mut all: Vec<(&str, &str)> = known()
        .by_id
        .keys()
        .filter(|(p, _)| *p == Place::Helm)
        .filter_map(|(_, a)| a.rsplit_once('/'))
        .filter(|(_, c)| *c == chart)
        .collect();
    all.sort_unstable();
    all.first()
        .map(|(repository, c)| (format!("https://{repository}"), c.to_string()))
}

/// Every package ID of the known app a group key names (none for a group made from a name).
pub fn known_ids(key: &str) -> Vec<String> {
    key.strip_prefix("known:")
        .map(|k| known().ids(k))
        .unwrap_or_default()
}

/// The Linux and FreeBSD packages MyDM knows as apps: the known ones and every package of the
/// application templates (also those that don't say which app they are). Older agents report every
/// package alike, so this tells an app from a part of the system in the list of installed apps.
pub fn known_linux_packages() -> &'static [String] {
    static K: OnceLock<Vec<String>> = OnceLock::new();
    K.get_or_init(|| {
        let ids = known()
            .by_id
            .keys()
            .filter(|(p, _)| matches!(p, Place::Apt | Place::Dnf | Place::Apk | Place::Pkg))
            .map(|(_, id)| id.clone());
        let templates = crate::app_templates::embedded();
        let offered = templates
            .iter()
            .flat_map(|t| &t.apps)
            .filter_map(|a| a.linux.as_ref())
            .flat_map(|l| l.apt.iter().chain(&l.dnf))
            .map(|p| p.to_ascii_lowercase());
        let all: BTreeSet<String> = ids.chain(offered).collect();
        all.into_iter().collect()
    })
}

/// The group an app belongs to by the name devices report for it.
pub fn installed_key(name: &str, publisher: Option<&str>) -> String {
    key_of(None, "", Some(name), publisher).0
}

/// The group a feed package belongs to.
pub fn package_key(c: &feed_packages::Candidate) -> String {
    key_of(
        Place::of(FeedKind::parse(&c.feed_kind)),
        &c.package_id,
        c.name.as_deref(),
        c.publisher.as_deref(),
    )
    .0
}

/// The group a package belongs to by what its feed says, and whether MyDM knows it by its ID.
pub(crate) fn group_of(
    kind: FeedKind,
    id: &str,
    name: Option<&str>,
    publisher: Option<&str>,
) -> (String, bool) {
    key_of(Place::of(kind), id, name, publisher)
}

/// Whether two feeds use the same package IDs.
pub fn same_place(a: FeedKind, b: FeedKind) -> bool {
    Place::of(a).is_some() && Place::of(a) == Place::of(b)
}

/// Words that don't tell one app from another.
const NOISE: &[&str] = &[
    "x64",
    "x86",
    "amd64",
    "arm64",
    "win64",
    "win32",
    "64bit",
    "32bit",
    "setup",
    "installer",
    "install",
    "portable",
];

/// A name reduced to what names the app: lower case, without brackets, versions, architectures
/// and a leading publisher ("Mozilla Firefox (x64 en-US)" by Mozilla -> "firefox").
fn plain(name: &str, publisher: Option<&str>) -> String {
    let mut open = 0usize;
    let text: String = name
        .chars()
        .filter(|c| match c {
            '(' | '[' => {
                open += 1;
                false
            }
            ')' | ']' => {
                open = open.saturating_sub(1);
                false
            }
            _ => open == 0,
        })
        .collect::<String>()
        .to_lowercase();
    let is_version = |w: &str| {
        let w = w.strip_prefix('v').unwrap_or(w);
        w.contains('.') && w.chars().all(|c| c.is_ascii_digit() || c == '.')
    };
    let mut words: Vec<String> = text
        .split(|c: char| c.is_whitespace() || c == '-' || c == '_' || c == ',')
        .filter(|w| !is_version(w))
        .map(|w| {
            w.chars()
                .filter(|c| c.is_alphanumeric() || *c == '+' || *c == '#')
                .collect::<String>()
        })
        .filter(|w| !w.is_empty() && !NOISE.contains(&w.as_str()))
        .collect();
    let first = publisher
        .and_then(|p| {
            p.split(|c: char| !c.is_alphanumeric())
                .find(|w| !w.is_empty())
        })
        .map(str::to_lowercase);
    if words.len() > 1 && first.as_deref() == Some(words[0].as_str()) {
        words.remove(0);
    }
    if words.is_empty() {
        // Nothing left ("(x64)"): the name as it is.
        return name.trim().to_lowercase();
    }
    words.concat()
}

/// Whether two names mean the same app: their plain forms are equal.
pub fn plain_name(name: &str) -> String {
    plain(name, None)
}

/// The name of a package whose feed gives none: the id without what the feed adds to it.
fn name_of_id(place: Option<Place>, id: &str) -> String {
    match place {
        Some(Place::Winget) => id.split_once('.').map(|(_, n)| n).unwrap_or(id).to_string(),
        Some(Place::Chocolatey) => {
            let l = id.to_ascii_lowercase();
            let cut = [".install", ".portable"]
                .iter()
                .find(|s| l.ends_with(*s))
                .map_or(0, |s| s.len());
            id[..id.len() - cut].to_string()
        }
        _ => id.to_string(),
    }
}

/// (key, known): the group a package belongs to.
fn key_of(
    place: Option<Place>,
    id: &str,
    name: Option<&str>,
    publisher: Option<&str>,
) -> (String, bool) {
    let k = known();
    if let Some(key) = place.and_then(|p| k.by_id.get(&(p, id.to_ascii_lowercase()))) {
        return (format!("known:{key}"), true);
    }
    // Charts and images never join by name: anyone can publish an image called nginx.
    match place {
        Some(Place::Helm) => return (format!("helm:{}", id.to_ascii_lowercase()), false),
        Some(Place::Oci) => return (format!("oci:{}", id.to_ascii_lowercase()), false),
        _ => {}
    }
    let name = name
        .filter(|n| !n.trim().is_empty() && !n.eq_ignore_ascii_case(id))
        .map(str::to_string)
        .unwrap_or_else(|| name_of_id(place, id));
    let p = plain(&name, publisher);
    match k.by_name.get(&p) {
        Some(key) => (format!("known:{key}"), false),
        None => (format!("name:{p}"), false),
    }
}

/// The group an app is in, as `GET /api/v1/apps` shows it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Family {
    /// Same key = same app. Opaque: compare it, nothing else.
    pub key: String,
    /// What to call the group.
    pub name: String,
    /// An admin chose the group; otherwise the server worked it out.
    pub custom: bool,
    /// Windows apps of the same name that weren't grouped with it, since nothing says that the
    /// same maker is behind both. An admin decides (`PUT /api/v1/apps/{id}/family`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub similar: Vec<Similar>,
}

/// An app that may be the same one.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Similar {
    pub app_id: Uuid,
    pub name: String,
    /// The feeds offer both in the same version, so they probably are.
    pub likely: bool,
}

/// What the feeds' lists say about each tracked app: who makes it, and its newest version there.
pub type Facts = HashMap<Uuid, feed_packages::Listed>;

/// The [`Facts`] of the catalog's Windows apps.
pub async fn facts(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    catalog: &[apps::App],
    sources: &[app_updates::Source],
) -> sqlx::Result<Facts> {
    let windows: BTreeSet<Uuid> = catalog
        .iter()
        .filter(|a| a.platform == "windows")
        .map(|a| a.id)
        .collect();
    let asked: Vec<(Uuid, String)> = sources
        .iter()
        .filter(|s| windows.contains(&s.app_id))
        .map(|s| (s.feed_id, s.package_id.clone()))
        .collect();
    let listed = if asked.is_empty() {
        HashMap::new()
    } else {
        feed_packages::listed(pool, tenant_id, &asked).await?
    };
    Ok(sources
        .iter()
        .filter_map(|s| {
            let l = listed.get(&(s.feed_id, s.package_id.clone()))?;
            Some((s.app_id, l.clone()))
        })
        .collect())
}

/// Whether two feeds offer the same version ("0.21" and "0.21.0" are).
pub fn same_version(a: Option<&str>, b: Option<&str>) -> bool {
    matches!((a, b), (Some(a), Some(b)) if mdm_feeds::version::compare(a, b).is_eq())
}

/// The group key without what tells apps of the same name apart.
pub fn plain_key(key: &str) -> &str {
    key.split_once('~').map_or(key, |(k, _)| k)
}

/// The Windows apps of one plain name, one list per app: the same maker's copies belong together,
/// from whatever feed; copies of one kind of feed also where it names no maker. The app from
/// winget comes first, since it stays with the name's other platforms.
fn by_maker<'a>(
    apps: &[&'a apps::App],
    src: &HashMap<Uuid, &app_updates::Source>,
    facts: &Facts,
) -> Vec<Vec<&'a apps::App>> {
    let place = |a: &apps::App| {
        src.get(&a.id)
            .and_then(|s| Place::of(FeedKind::parse(&s.feed_kind)))
    };
    let makers = |a: &apps::App| -> Vec<String> {
        let listed = facts.get(&a.id).map(|l| l.makers.clone());
        listed
            .unwrap_or_default()
            .into_iter()
            .chain(a.publisher.clone())
            .collect()
    };
    let mut apps = apps.to_vec();
    apps.sort_by_key(|a| (place(a) != Some(Place::Winget), a.id));
    let mut out: Vec<Vec<&apps::App>> = vec![];
    for a in apps {
        let joins = |b: &apps::App| {
            matching::same_maker(&makers(a), &makers(b)).unwrap_or_else(|| place(a) == place(b))
        };
        match out.iter_mut().find(|g| g.iter().any(|b| joins(b))) {
            Some(g) => g.push(a),
            None => out.push(vec![a]),
        }
    }
    out
}

fn automatic(app: &apps::App, src: Option<&app_updates::Source>) -> String {
    let address;
    let (place, id) = match src {
        Some(s) => {
            let kind = FeedKind::parse(&s.feed_kind);
            address = form_address(kind, &s.feed_url, &s.package_id);
            (
                Place::of(kind),
                address.as_deref().unwrap_or(s.package_id.as_str()),
            )
        }
        None => (
            (app.platform == "android").then_some(Place::Android),
            app.identifier
                .strip_prefix(crate::play::PREFIX)
                .unwrap_or(&app.identifier),
        ),
    };
    key_of(place, id, Some(&app.name), app.publisher.as_deref()).0
}

/// The group of every catalog app. `sources` should hold untracked apps too; `facts` come from
/// [`facts`].
pub fn of(
    catalog: &[apps::App],
    sources: &[app_updates::Source],
    facts: &Facts,
) -> HashMap<Uuid, Family> {
    let src: HashMap<Uuid, &app_updates::Source> = sources.iter().map(|s| (s.app_id, s)).collect();
    let mut auto: HashMap<Uuid, String> = catalog
        .iter()
        .map(|a| (a.id, automatic(a, src.get(&a.id).copied())))
        .collect();
    // Two Windows apps that only share a name may be different ones: told apart by their maker.
    let mut named: BTreeMap<String, Vec<&apps::App>> = BTreeMap::new();
    for a in catalog {
        let key = &auto[&a.id];
        if a.platform == "windows" && a.family.is_none() && key.starts_with("name:") {
            named.entry(key.clone()).or_default().push(a);
        }
    }
    let mut similar: HashMap<Uuid, Vec<Similar>> = HashMap::new();
    for (key, apps) in &named {
        let groups = by_maker(apps, &src, facts);
        for (n, g) in groups.iter().enumerate() {
            for a in g {
                if n > 0 {
                    auto.insert(a.id, format!("{key}~{}", g[0].id));
                }
                let version = |a: &apps::App| facts.get(&a.id).and_then(|l| l.version.clone());
                let others = groups.iter().enumerate().filter(|(m, _)| *m != n);
                for b in others.flat_map(|(_, o)| o) {
                    similar.entry(a.id).or_default().push(Similar {
                        app_id: b.id,
                        name: b.name.clone(),
                        likely: same_version(version(a).as_deref(), version(b).as_deref()),
                    });
                }
            }
        }
    }
    // `app:<id>` is the group of that app: its own (an app set apart), or another one's.
    let custom = |a: &apps::App| -> Option<String> {
        let family = a.family.clone()?;
        let other = family
            .strip_prefix("app:")
            .and_then(|id| id.parse::<Uuid>().ok())
            .filter(|id| *id != a.id)
            .and_then(|id| catalog.iter().find(|b| b.id == id));
        Some(match other {
            Some(b) => b.family.clone().unwrap_or_else(|| auto[&b.id].clone()),
            None => family,
        })
    };
    let keys: Vec<(&apps::App, String)> = catalog
        .iter()
        .map(|a| (a, custom(a).unwrap_or_else(|| auto[&a.id].clone())))
        .collect();
    let mut names: HashMap<&str, &str> = HashMap::new();
    for (a, key) in &keys {
        let name = key
            .strip_prefix("known:")
            .and_then(|k| known().names.get(k))
            .map(String::as_str);
        let have = names.entry(key).or_insert(name.unwrap_or(&a.name));
        // Without a known name the shortest one is the plainest, and the same at every reading.
        if name.is_none() && (a.name.len(), a.name.as_str()) < (have.len(), *have) {
            *have = &a.name;
        }
    }
    keys.iter()
        .map(|(a, key)| {
            let f = Family {
                key: key.clone(),
                name: names[key.as_str()].to_string(),
                custom: a.family.is_some(),
                similar: similar.remove(&a.id).unwrap_or_default(),
            };
            (a.id, f)
        })
        .collect()
}

/// Body of `PUT /api/v1/apps/{id}/family`: one of the two, or neither for automatic grouping.
#[derive(Debug, Deserialize)]
pub struct SetFamily {
    /// Put the app in the group this app is in.
    #[serde(default)]
    with_app: Option<Uuid>,
    /// Give the app a group of its own.
    #[serde(default)]
    separate: bool,
}

/// `PUT /api/v1/apps/{id}/family`: group a catalog app with another one, split it off, or go back
/// to the automatic grouping. Changes only how the catalog shows it. Audited as
/// `app.family_changed`.
pub async fn set(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<SetFamily>,
) -> ApiResult<Json<Family>> {
    if b.separate && b.with_app.is_some() {
        return Err(ApiError::BadRequest(
            "give with_app or separate, not both".into(),
        ));
    }
    if b.with_app == Some(id) {
        return Err(ApiError::BadRequest(
            "an app can't be grouped with itself".into(),
        ));
    }
    let catalog = apps::list_apps(&st.pool, st.tenant_id).await?;
    if !catalog.iter().any(|a| a.id == id) {
        return Err(ApiError::NotFound);
    }
    let sources = app_updates::all_sources(&st.pool, st.tenant_id).await?;
    let facts = facts(&st.pool, st.tenant_id, &catalog, &sources).await?;
    let families = of(&catalog, &sources, &facts);
    let family = match b.with_app {
        Some(other) => {
            let f = families
                .get(&other)
                .ok_or_else(|| ApiError::BadRequest("with_app: no such app".into()))?;
            // A group worked out from a name can move to another key when more apps of that name
            // come, so the app itself is kept.
            Some(if !f.custom && f.key.starts_with("name:") {
                format!("app:{other}")
            } else {
                f.key.clone()
            })
        }
        None => b.separate.then(|| format!("app:{id}")),
    };
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !apps::set_family(&mut tx, st.tenant_id, id, family.as_deref()).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app.family_changed",
        &format!("app:{id}"),
        json!({"before": families.get(&id).map(|f| &f.key), "family": family, "with_app": b.with_app}),
    )
    .await?;
    tx.commit().await?;
    let catalog = apps::list_apps(&st.pool, st.tenant_id).await?;
    of(&catalog, &sources, &facts)
        .remove(&id)
        .map(Json)
        .ok_or(ApiError::NotFound)
}

#[derive(Debug, Deserialize)]
pub struct MatchQuery {
    feed_id: Uuid,
    package_id: String,
}

/// A package of some feed that is the same app.
#[derive(Debug, Clone, Serialize)]
pub struct Match {
    pub feed_id: Uuid,
    pub feed_name: String,
    pub feed_kind: String,
    pub platform: String,
    pub package_id: String,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    /// `asked` (the package asked about), `known` (MyDM knows the package), `maker` (the same name
    /// and maker), `likely` (the same name and version, but another maker is named: probably the
    /// same app) or `name` (only the name is the same: it can be a different app).
    #[serde(rename = "match")]
    pub matched: String,
    /// The tracked app, when this package is tracked already.
    pub source_id: Option<Uuid>,
    pub app_id: Option<Uuid>,
    /// The blocklist pattern that keeps this package from being tracked.
    pub blocked: Option<String>,
    /// The feed's place in the order of feeds of this platform, from 1; left out for Linux and
    /// FreeBSD.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub feed_order: Option<u32>,
    /// The package says it is a portable version, without an installer.
    pub portable: bool,
}

/// Answer of `GET /api/v1/app-updates/matches`.
#[derive(Debug, Serialize)]
pub struct Matches {
    pub key: String,
    pub name: String,
    pub packages: Vec<Match>,
}

/// `GET /api/v1/app-updates/matches?feed_id=&package_id=`: the same app in every enabled feed, for
/// tracking it on all platforms or some. Reads only the lists staging keeps; nothing is tracked.
/// Sure matches come first, then those by name.
pub async fn matches(
    State(st): State<AppState>,
    Query(q): Query<MatchQuery>,
) -> ApiResult<Json<Matches>> {
    let feed = app_updates::feed(&st.pool, st.tenant_id, q.feed_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let id = q.package_id.trim();
    if id.is_empty() || id.len() > 200 {
        return Err(ApiError::BadRequest(
            "package_id is 1 to 200 characters".into(),
        ));
    }
    // A feed without a list yet (or a package typed in by hand) is matched by its id.
    let asked = feed_packages::one(&st.pool, st.tenant_id, feed.id, id)
        .await?
        .unwrap_or(feed_packages::Candidate {
            feed_id: feed.id,
            feed_name: feed.name.clone(),
            feed_kind: feed.kind.clone(),
            package_id: id.to_string(),
            name: None,
            version: None,
            publisher: None,
        });
    let urls: HashMap<Uuid, String> = app_updates::feeds(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|f| (f.id, f.url))
        .collect();
    let group = |c: &feed_packages::Candidate| {
        let kind = FeedKind::parse(&c.feed_kind);
        let url = urls.get(&c.feed_id).map_or("", String::as_str);
        key_of(
            Place::of(kind),
            &form_address(kind, url, &c.package_id).unwrap_or_else(|| c.package_id.clone()),
            c.name.as_deref(),
            c.publisher.as_deref(),
        )
    };
    let (key, _) = group(&asked);
    let place = Place::of(FeedKind::parse(&asked.feed_kind));
    let own_name = asked
        .name
        .clone()
        .unwrap_or_else(|| name_of_id(place, &asked.package_id));
    let known_key = key.strip_prefix("known:");
    let name = known_key
        .and_then(|k| known().names.get(k).cloned())
        .unwrap_or(own_name);
    let ids = known_key.map(|k| known().ids(k)).unwrap_or_default();
    // The longest word of the name narrows the lists; `key_of` then decides.
    let lower = name.to_lowercase();
    let word = lower
        .split(|c: char| !(c.is_alphanumeric() || c == '+' || c == '#'))
        .max_by_key(|w| w.len())
        .unwrap_or_default();
    let found = feed_packages::candidates(&st.pool, st.tenant_id, &ids, word, CANDIDATES).await?;
    let blocks = app_discovery::blocklist(&st.pool, st.tenant_id).await?;
    let tracked: HashMap<(Uuid, String), (Uuid, Uuid)> =
        app_updates::sources(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|s| {
                (
                    (s.feed_id, s.package_id.to_ascii_lowercase()),
                    (s.id, s.app_id),
                )
            })
            .collect();
    let order = crate::feed_order::order_of(&app_updates::feeds(&st.pool, st.tenant_id).await?);
    let mut seen: BTreeSet<(Uuid, String)> = BTreeSet::new();
    let mut packages: Vec<Match> = vec![];
    let found: Vec<feed_packages::Candidate> =
        found.into_iter().filter(|c| group(c).0 == key).collect();
    let looked: Vec<(Uuid, String)> = std::iter::once(&asked)
        .chain(&found)
        .map(|c| (c.feed_id, c.package_id.clone()))
        .collect();
    let listed = feed_packages::listed(&st.pool, st.tenant_id, &looked).await?;
    let own = listed
        .get(&(asked.feed_id, asked.package_id.clone()))
        .cloned()
        .unwrap_or_default();
    let windows = |kind: &str| FeedKind::parse(kind).platform() == "windows";
    let asked_windows = windows(&asked.feed_kind);
    // How sure a package of the same name is the app asked about.
    let by_name = |c: &feed_packages::Candidate| {
        let it = listed.get(&(c.feed_id, c.package_id.clone()));
        let same = it.and_then(|l| matching::same_maker(&own.makers, &l.makers));
        // Distributions name whoever packs an app, so versions say more only between Windows feeds.
        if same == Some(true) {
            "maker"
        } else if asked_windows
            && windows(&c.feed_kind)
            && same_version(own.version.as_deref(), c.version.as_deref())
        {
            "likely"
        } else {
            "name"
        }
    };
    for (c, first) in std::iter::once((asked, true)).chain(found.into_iter().map(|c| (c, false))) {
        let (k, sure) = group(&c);
        let at = (c.feed_id, c.package_id.to_ascii_lowercase());
        if k != key || !seen.insert(at.clone()) {
            continue;
        }
        let t = tracked.get(&at);
        packages.push(Match {
            platform: FeedKind::parse(&c.feed_kind).platform().to_string(),
            portable: crate::portable::is_portable(
                FeedKind::parse(&c.feed_kind),
                &c.package_id,
                c.name.as_deref(),
            ),
            feed_order: order.get(&c.feed_id).copied(),
            matched: match (first, sure) {
                (true, _) => "asked",
                (_, true) => "known",
                _ => by_name(&c),
            }
            .to_string(),
            source_id: t.map(|t| t.0),
            app_id: t.map(|t| t.1),
            blocked: app_discovery::blocked_by(&blocks, c.feed_id, &c.package_id)
                .map(|b| b.pattern.clone()),
            name: c.name.unwrap_or_else(|| c.package_id.clone()),
            feed_id: c.feed_id,
            feed_name: c.feed_name,
            feed_kind: c.feed_kind,
            package_id: c.package_id,
            version: c.version,
            publisher: c.publisher,
        });
    }
    packages.sort_by_key(|m| {
        let sure = match m.matched.as_str() {
            "asked" => 0,
            "known" => 1,
            "maker" => 2,
            "likely" => 3,
            _ => 4,
        };
        (sure, m.portable, m.feed_order)
    });
    let packages = {
        let mut p = without_variants(packages);
        p.truncate(MAX_MATCHES);
        p
    };
    Ok(Json(Matches {
        key,
        name,
        packages,
    }))
}

/// Leaves out a feed's variants of a package that is listed anyway: winget has Firefox once per
/// language (`Mozilla.Firefox.de`), and they would bury the other platforms.
fn without_variants(packages: Vec<Match>) -> Vec<Match> {
    let sure: Vec<(Uuid, String)> = packages
        .iter()
        .filter(|m| matches!(m.matched.as_str(), "asked" | "known"))
        .map(|m| (m.feed_id, format!("{}.", m.package_id.to_lowercase())))
        .collect();
    packages
        .into_iter()
        .filter(|m| {
            let id = m.package_id.to_lowercase();
            matches!(m.matched.as_str(), "asked" | "known")
                || m.source_id.is_some()
                || !sure
                    .iter()
                    .any(|(f, base)| *f == m.feed_id && id.starts_with(base.as_str()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variants_of_a_listed_package_are_left_out() {
        let (winget, other) = (Uuid::now_v7(), Uuid::now_v7());
        let m = |feed_id, id: &str, matched: &str| Match {
            feed_id,
            feed_name: String::new(),
            feed_kind: String::new(),
            platform: "windows".into(),
            package_id: id.into(),
            name: id.into(),
            version: None,
            publisher: None,
            matched: matched.into(),
            source_id: None,
            app_id: None,
            feed_order: None,
            portable: false,
            blocked: None,
        };
        let left: Vec<String> = without_variants(vec![
            m(winget, "Mozilla.Firefox", "known"),
            m(winget, "Mozilla.Firefox.de", "name"),
            m(winget, "Mozilla.FirefoxFork", "name"),
            m(other, "mozilla.firefox.de", "name"),
            m(winget, "Mozilla.Firefox.fr", "asked"),
        ])
        .into_iter()
        .map(|m| m.package_id)
        .collect();
        assert_eq!(
            left,
            [
                "Mozilla.Firefox",
                "Mozilla.FirefoxFork",
                "mozilla.firefox.de",
                "Mozilla.Firefox.fr"
            ]
        );
    }

    fn key(p: Place, id: &str, name: Option<&str>, publisher: Option<&str>) -> String {
        key_of(Some(p), id, name, publisher).0
    }

    #[test]
    fn names_are_reduced_to_the_app() {
        assert_eq!(
            plain("Mozilla Firefox (x64 en-US)", Some("Mozilla")),
            "firefox"
        );
        assert_eq!(plain("VLC media player (Install)", None), "vlcmediaplayer");
        assert_eq!(plain("Notepad++ 8.6.2 x64", None), "notepad++");
        assert_eq!(plain("obs-studio", None), "obsstudio");
        assert_eq!(plain("7-Zip", Some("7-Zip")), "zip"); // known by its ids
        assert_eq!(plain("Zoom", Some("Zoom")), "zoom");
        // Channels are other apps.
        assert_ne!(plain("Brave Beta", None), plain("Brave", None));
        assert_eq!(plain("(x64)", None), "(x64)");
    }

    #[test]
    fn the_same_app_from_every_feed() {
        for (p, id, name, publisher) in [
            (
                Place::Winget,
                "Mozilla.Firefox",
                Some("Mozilla Firefox (en-US)"),
                Some("Mozilla"),
            ),
            (
                Place::Chocolatey,
                "Firefox",
                Some("Mozilla Firefox"),
                Some("Mozilla"),
            ),
            (Place::Apt, "firefox-esr", None, None),
            (Place::Dnf, "firefox", None, None),
            (Place::Apk, "firefox", None, None),
            (
                Place::Android,
                "org.mozilla.fennec_fdroid",
                Some("Fennec F-Droid"),
                None,
            ),
            (Place::Android, "org.mozilla.firefox", None, None),
        ] {
            assert_eq!(key(p, id, name, publisher), "known:firefox", "{id}");
        }
        // Not a known app: by name, and never by the bare name of another place's package.
        assert_eq!(key(Place::Apt, "htop", None, None), "name:htop");
        assert_eq!(key(Place::Dnf, "htop", Some("htop"), None), "name:htop");
        assert_eq!(key(Place::Winget, "aaa.Htop", None, None), "name:htop");
        // A template's Linux stand-in is its own app.
        assert_ne!(
            key(Place::Apt, "geany", None, None),
            key(
                Place::Winget,
                "Notepad++.Notepad++",
                Some("Notepad++"),
                None
            )
        );
        // `code` is Visual Studio Code in Debian's world only.
        assert_eq!(key(Place::Apt, "code", None, None), "known:vscode");
        assert_eq!(key(Place::Chocolatey, "code", None, None), "name:code");
    }

    fn app(n: u128, name: &str, publisher: Option<&str>) -> apps::App {
        apps::App {
            id: Uuid::from_u128(n),
            platform: "windows".into(),
            identifier: format!("feed:{n}"),
            name: name.into(),
            description: None,
            borrowed_description: None,
            borrowed_from: None,
            created_at: chrono::Utc::now(),
            latest_version_code: None,
            icon_sha256: None,
            substitute_icon: None,
            category: None,
            publisher: publisher.map(str::to_string),
            details_edited_by: None,
            details_edited_at: None,
            family: None,
            untracked_at: None,
        }
    }

    fn fact(version: &str, makers: &[&str]) -> feed_packages::Listed {
        feed_packages::Listed {
            version: Some(version.into()),
            makers: makers.iter().map(|m| m.to_string()).collect(),
        }
    }

    #[test]
    fn windows_apps_of_one_name_are_grouped_by_their_maker() {
        // One app as winget and Chocolatey have it (like WordCraft), a namesake, and a second copy by its maker.
        let mut catalog = vec![
            app(1, "Inkloom", None),
            app(2, "inkloom", None),
            app(3, "Inkloom", None),
            app(4, "Inkloom", Some("Learning Machines")),
        ];
        let facts: Facts = HashMap::from([
            (
                catalog[0].id,
                fact("0.21.0", &["learningmachines", "ArtCraft"]),
            ),
            (catalog[1].id, fact("0.21.0", &["storytold"])),
            (catalog[2].id, fact("7.0", &["Other Inc."])),
        ]);
        let f = of(&catalog, &[], &facts);
        let key = |f: &HashMap<Uuid, Family>, n: u128| f[&Uuid::from_u128(n)].key.clone();
        assert_eq!(key(&f, 1), "name:inkloom");
        assert_eq!(key(&f, 4), key(&f, 1));
        assert_ne!(key(&f, 2), key(&f, 1));
        assert_ne!(key(&f, 3), key(&f, 2));
        assert_eq!(plain_key(&key(&f, 2)), "name:inkloom");
        // Never joined silently: shown as probably the same, by its version.
        let of_choco: Vec<(u128, bool)> = f[&catalog[1].id]
            .similar
            .iter()
            .map(|s| (s.app_id.as_u128(), s.likely))
            .collect();
        assert_eq!(of_choco, [(1, true), (4, false), (3, false)]);
        // The admin says it is the same app: grouped, and no longer asked about.
        catalog[1].family = Some(format!("app:{}", catalog[0].id));
        let f = of(&catalog, &[], &facts);
        assert_eq!(key(&f, 2), key(&f, 1));
        assert!(f[&catalog[1].id].custom && f[&catalog[1].id].similar.is_empty());
        assert!(f[&catalog[0].id]
            .similar
            .iter()
            .all(|s| s.app_id != catalog[1].id));
        // Or that it isn't: a group of its own.
        catalog[1].family = Some(format!("app:{}", catalog[1].id));
        let f = of(&catalog, &[], &facts);
        assert_ne!(key(&f, 2), key(&f, 1));
        assert!(f[&catalog[1].id].similar.is_empty());
    }

    #[test]
    fn only_the_publishers_own_copy_joins_an_app() {
        let at = |kind, url: &str, id: &str| form_address(kind, url, id).unwrap();
        let (oci, helm) = (FeedKind::Oci, FeedKind::Helm);
        // Every spelling of the same place, and each place the publisher uses.
        for a in [
            at(oci, "https://docker.io", "gitlab/gitlab-runner"),
            at(
                oci,
                "https://registry-1.docker.io/v2/",
                "gitlab/gitlab-runner",
            ),
            at(
                oci,
                "https://registry.gitlab.com",
                "gitlab-org/gitlab-runner",
            ),
            at(
                oci,
                "https://registry.gitlab.com/gitlab-org",
                "gitlab-runner",
            ),
        ] {
            assert_eq!(
                key(Place::Oci, &a, None, None),
                "known:gitlab-runner",
                "{a}"
            );
            assert_eq!(copy_of(oci, &a), Some(WhoseCopy::Official));
        }
        let a = at(helm, "https://charts.gitlab.io/", "gitlab-runner");
        assert_eq!(key(Place::Helm, &a, None, None), "known:gitlab-runner");
        assert_eq!(
            key(Place::Apt, "gitlab-runner", None, None),
            "known:gitlab-runner"
        );
        // The same name somewhere else is another entry, also when its title says otherwise.
        for (kind, url, id) in [
            (oci, "https://docker.io", "someone/gitlab-runner"),
            (oci, "https://mirror.example", "gitlab/gitlab-runner"),
            (helm, "https://charts.example", "gitlab-runner"),
        ] {
            let a = at(kind, url, id);
            let k = key(Place::of(kind).unwrap(), &a, Some("GitLab Runner"), None);
            assert!(k.ends_with(&a), "{k}");
            assert_eq!(copy_of(kind, &a), Some(WhoseCopy::Other));
        }
        let a = at(oci, "https://docker.io", "someone/something");
        assert_eq!(copy_of(oci, &a), Some(WhoseCopy::NotKnown));
        assert_eq!(copy_of(FeedKind::Apt, "nginx"), None);
    }

    #[test]
    fn known_apps_are_listed_once() {
        let file: KnownFile =
            serde_json::from_str(include_str!("../../../../schema/app-families/known.json"))
                .unwrap();
        let mut keys = BTreeSet::new();
        for a in &file.apps {
            assert!(keys.insert(&a.key), "{} twice", a.key);
            assert!(known().names.contains_key(&a.key));
            for (p, ids) in [
                (Place::Winget, &a.winget),
                (Place::Chocolatey, &a.chocolatey),
                (Place::Apt, &a.apt),
                (Place::Dnf, &a.dnf),
                (Place::Apk, &a.apk),
                (Place::Android, &a.android),
                (Place::Helm, &a.helm),
                (Place::Oci, &a.oci),
            ] {
                for id in ids {
                    assert_eq!(
                        known().by_id.get(&(p, id.to_ascii_lowercase())),
                        Some(&a.key),
                        "{id}"
                    );
                }
            }
        }
        for t in crate::app_templates::embedded().iter() {
            for a in &t.apps {
                let w = a.windows.as_ref().and_then(|w| w.winget.as_ref());
                let w = w.map(|w| w.to_ascii_lowercase());
                if let Some(w) = w {
                    assert_eq!(
                        known().by_id.get(&(Place::Winget, w)),
                        Some(&a.key),
                        "{}: the same key in both files",
                        a.key
                    );
                }
            }
        }
    }
}
