// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! An app's files over all devices, and what approves each (docs/design/app-provenance-tracing.md,
//! "Approved files"). One set of data ([`merged`], judged by [`Covers`]) for both views, so they
//! can't differ: the app's file tree on its page, and the files per app of an app list.
//!
//! Devices decide from their own records. A file no entry covers is a deviation, which an enforced
//! allow list blocks until an admin ([`decide`]) or the learning rule approves it.

use crate::app_control::unscoped;
use crate::rbac::{actor, scope};
use crate::trace_learning::file_key;
use crate::AppState;
use axum::extract::{Path, State};
use axum::Json;
use mdm_core::app_control::{compare_versions, InstallChannel, ProgramIdentity, Rule, RuleKind};
use mdm_core::provenance::{Channel, Signed, Signer, Trace};
use mdm_db::{app_control as lists, audit, trace_learning};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

/// The most paths answered per app.
const MAX_FILES: usize = 1000;

/// What approves a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum By {
    /// It lies in the app's own folder.
    Folder,
    /// Its hash.
    Hash,
    /// Linux: it belongs, unchanged, to the installed package.
    Package,
    /// Another rule of the list: signer, path or package.
    Rule,
    /// MyDM installed it, but the device's agent doesn't say whether folder or hash decides.
    NotReported,
}

#[derive(Debug, Clone, Serialize)]
pub struct Folder {
    path: String,
    devices: u32,
    /// On how many of them every program in it is approved, not only those of the install.
    whole: u32,
}

/// One build of a file: the devices that have exactly this one.
#[derive(Debug, Clone, Serialize)]
pub struct Build {
    version: Option<String>,
    sha256: Option<String>,
    /// Who signed it, or the app's program where devices report no signer of its own (never for
    /// a file that came later); nothing when not reported.
    signer: Option<Signer>,
    channel: Channel,
    devices: u32,
    /// What approves it; nothing: no entry covers it.
    by: Option<By>,
    /// It came into the app's folder, or changed there, after the install.
    later: bool,
    /// What a device's anti-malware found in it.
    malware: Option<String>,
    /// Of an app list: an admin refused it, so it is no longer a warning. It stays blocked.
    refused: bool,
    /// What makes it the app's own where MyDM installed it.
    #[serde(skip)]
    own: Option<By>,
    #[serde(skip)]
    package: Option<String>,
    /// The program's own signer and product, where reported.
    #[serde(skip)]
    signed: Option<Signed>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppFile {
    /// Absent: a hash on the list that no device reported.
    path: Option<String>,
    builds: Vec<Build>,
}

/// A path as it is compared: Windows doesn't tell capitals apart.
fn key(windows: bool, path: &str) -> String {
    if windows {
        path.replace('/', "\\").to_lowercase()
    } else {
        path.to_string()
    }
}

/// What makes a program the app's own where this agent installed the app; `None`: nothing does, it
/// lies outside the app's folder and wasn't seen when the app was installed.
fn own(windows: bool, t: &Trace, path: &str) -> Option<By> {
    if t.channel != Channel::Mdm {
        return None;
    }
    if !windows {
        return Some(By::Package);
    }
    let Some(places) = &t.places else {
        return Some(By::NotReported);
    };
    let path = key(true, path);
    if places
        .folders
        .iter()
        .any(|f| path.starts_with(&format!("{}\\", key(true, f))))
    {
        return Some(if places.hashed { By::Hash } else { By::Folder });
    }
    (places.files > 0).then_some(By::Hash)
}

type BuildKey = (
    Option<String>,
    Option<String>,
    Option<Signer>,
    Channel,
    Option<By>,
    bool,
);

/// One app's files over all devices.
#[derive(Default)]
struct Merged {
    devices: BTreeSet<Uuid>,
    folders: BTreeMap<String, Folder>,
    files: BTreeMap<String, (String, HashMap<BuildKey, Build>)>,
    more: bool,
}

impl Merged {
    fn add(&mut self, windows: bool, device: Uuid, t: &Trace) {
        self.devices.insert(device);
        self.more |= t.programs_total.is_some();
        for f in t.places.iter().flat_map(|p| &p.folders) {
            let folder = self
                .folders
                .entry(key(windows, f))
                .or_insert_with(|| Folder {
                    path: f.clone(),
                    devices: 0,
                    whole: 0,
                });
            folder.devices += 1;
            folder.whole += u32::from(!t.places.as_ref().is_some_and(|p| p.hashed));
        }
        for p in t.programs.iter().flatten() {
            let own = own(windows, t, &p.path).filter(|_| !p.later);
            let same = (
                t.version.clone(),
                p.sha256.clone(),
                t.app_signer.clone(),
                t.channel,
                own,
                p.later,
            );
            let b = self
                .files
                .entry(key(windows, &p.path))
                .or_insert_with(|| (p.path.clone(), HashMap::new()))
                .1
                .entry(same)
                .or_insert_with(|| Build {
                    version: t.version.clone(),
                    sha256: p.sha256.clone(),
                    signer: t.app_signer.clone(),
                    channel: t.channel,
                    devices: 0,
                    by: None,
                    later: p.later,
                    malware: None,
                    refused: false,
                    own,
                    package: t
                        .app_key
                        .split_once(':')
                        .filter(|(k, _)| matches!(*k, "deb" | "rpm" | "apk"))
                        .map(|(_, n)| n.to_string()),
                    signed: None,
                });
            b.devices += 1;
            b.signed = b.signed.take().or_else(|| p.signed.clone());
            if let Some(found) = p.scan.as_ref().and_then(|s| s.found.clone()) {
                b.malware = Some(found);
            }
        }
    }

    /// The files in order of their paths, newest version first, each judged by `covers`.
    fn files(&self, app: &str, covers: &Covers) -> Vec<AppFile> {
        self.files
            .values()
            .take(MAX_FILES)
            .map(|(path, builds)| {
                let mut builds: Vec<Build> = builds.values().cloned().collect();
                for b in &mut builds {
                    b.by = covers.by(app, path, b);
                    // The app's signer says nothing about a file that came later.
                    b.signer = match &b.signed {
                        Some(s) => Some(s.publisher.clone().map_or(Signer::Unsigned, Signer::By)),
                        None if b.later => None,
                        None => b.signer.take(),
                    };
                }
                builds.sort_by(|a, b| {
                    let v = |x: &Build| x.version.clone().unwrap_or_default();
                    compare_versions(&v(b), &v(a))
                        .then(b.devices.cmp(&a.devices))
                        .then_with(|| a.sha256.cmp(&b.sha256))
                });
                AppFile {
                    path: Some(path.clone()),
                    builds,
                }
            })
            .collect()
    }

    fn more(&self) -> bool {
        self.more || self.files.len() > MAX_FILES
    }
}

/// The allow rules that can approve one app's files.
#[derive(Default)]
struct Covers {
    /// The app as MyDM installs it.
    origin: bool,
    rules: Vec<Rule>,
    /// Signers whose updates of this app are approved.
    updates: Vec<String>,
}

impl Covers {
    /// `rules`: every allow rule of the list.
    fn new<'a>(app: Uuid, rules: impl IntoIterator<Item = &'a Rule>) -> Covers {
        let mut out = Covers::default();
        for r in rules {
            if r.kind == RuleKind::Origin {
                out.origin |= by_origin(r) == Some(app);
            } else {
                if r.self_update && r.app_id == Some(app) {
                    out.updates.extend(r.publisher.clone());
                }
                out.rules.push(r.clone());
            }
        }
        out
    }

    fn by(&self, app: &str, path: &str, b: &Build) -> Option<By> {
        let (publisher, product) = match (&b.signed, &b.signer) {
            (Some(s), _) => (s.publisher.clone(), s.product.clone()),
            (None, Some(Signer::By(s))) if !b.later => (Some(s.clone()), Some(app.into())),
            _ => (None, Some(app.into())),
        };
        // Devices report no signature for libraries: they go with the app's own.
        let updated = b.signed.is_none()
            && matches!(&b.signer, Some(Signer::By(p))
                if self.updates.iter().any(|u| u.eq_ignore_ascii_case(p)));
        let p = ProgramIdentity {
            path: Some(path.into()),
            sha256: b.sha256.clone(),
            file_name: path.rsplit(['\\', '/']).next().map(String::from),
            signed: publisher.is_some(),
            publisher,
            product,
            version: b.version.clone(),
            package: b.package.clone(),
            package_version: b.version.clone(),
            package_verified: b.package.is_some(),
            ..Default::default()
        };
        let matching = |hash: bool| {
            self.rules
                .iter()
                .any(|r| (r.kind == RuleKind::Hash) == hash && r.matches(&p))
        };
        if matching(true) {
            Some(By::Hash)
        } else if self.origin && b.own.is_some() {
            b.own
        } else {
            (updated || matching(false)).then_some(By::Rule)
        }
    }
}

fn by_origin(r: &Rule) -> Option<Uuid> {
    r.app_id.filter(|_| {
        r.kind == RuleKind::Origin && r.channel.is_none_or(|c| c == InstallChannel::Mdm)
    })
}

/// What the devices the caller may see report about these apps, copies that updated themselves or
/// came from elsewhere included.
async fn merged(
    st: &AppState,
    platform: &str,
    apps: &[Uuid],
) -> sqlx::Result<HashMap<Uuid, Merged>> {
    let mut out: HashMap<Uuid, Merged> = HashMap::new();
    if apps.is_empty() {
        return Ok(out);
    }
    let keys = trace_learning::known_keys(&st.pool, st.tenant_id, apps).await?;
    trace_learning::each_trace(
        &st.pool,
        st.tenant_id,
        platform,
        apps,
        &keys,
        scope(),
        |device, app, t| {
            out.entry(app)
                .or_default()
                .add(platform == "windows", device, &t)
        },
    )
    .await?;
    Ok(out)
}

/// The signed programs (`.exe`) MyDM's own installs of an app hold, over the devices the caller
/// may see: (path, publisher, product, devices). For `crate::app_elevation`'s choice of programs.
pub(crate) async fn signed_programs(
    st: &AppState,
    id: Uuid,
) -> sqlx::Result<Vec<(String, String, String, u32)>> {
    let m = merged(st, "windows", &[id])
        .await?
        .remove(&id)
        .unwrap_or_default();
    let mut out = vec![];
    for (path, builds) in m.files.values() {
        if !path.to_lowercase().ends_with(".exe") {
            continue;
        }
        for b in builds.values() {
            if b.later || b.channel != Channel::Mdm {
                continue;
            }
            if let Some(Signed {
                publisher: Some(p),
                product: Some(q),
            }) = &b.signed
            {
                out.push((path.clone(), p.clone(), q.clone(), b.devices));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn deviations(files: &[AppFile]) -> usize {
    files
        .iter()
        .flat_map(|f| &f.builds)
        .filter(|b| b.by.is_none() && !b.refused)
        .count()
}

#[derive(Debug, Serialize)]
pub struct AppFiles {
    /// Devices that name the app's programs.
    devices: usize,
    /// The app's own folders on Windows.
    folders: Vec<Folder>,
    files: Vec<AppFile>,
    /// The app has more files than the devices report, or than are listed.
    more_files: bool,
    /// Allow lists with an entry for the app. `by` says what approves a file on any of them; with
    /// no list it means nothing.
    lists: Vec<String>,
    /// How many builds no entry covers; 0 without a list.
    deviations: usize,
}

/// `GET /api/v1/apps/{id}/files`: the app's programs over all devices the caller may see, merged
/// by path, each with its versions and what approves it.
pub async fn app(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<AppFiles>> {
    let (name, platform): (String, String) =
        sqlx::query_as("SELECT name, platform FROM apps WHERE tenant_id = $1 AND id = $2")
            .bind(st.tenant_id)
            .bind(id)
            .fetch_optional(&st.pool)
            .await?
            .ok_or(ApiError::NotFound)?;
    let mut names = vec![];
    let mut rules: Vec<Rule> = vec![];
    let all = lists::lists(&st.pool, st.tenant_id, Some(&platform)).await?;
    let mut conn = st.pool.acquire().await?;
    for l in all.into_iter().filter(|l| l.kind == "allow") {
        let own: Vec<Rule> = lists::entries(&mut conn, l.id)
            .await?
            .iter()
            .filter(|e| e.action == "allow")
            .flat_map(|e| std::iter::once(&e.rule.0).chain(&e.links.0))
            .cloned()
            .collect();
        if own.iter().any(|r| r.app_id == Some(id)) {
            names.push(l.name);
            rules.extend(own);
        }
    }
    drop(conn);
    let m = merged(&st, &platform, &[id])
        .await?
        .remove(&id)
        .unwrap_or_default();
    let files = m.files(&name, &Covers::new(id, &rules));
    Ok(Json(AppFiles {
        devices: m.devices.len(),
        folders: m.folders.values().cloned().collect(),
        deviations: if names.is_empty() {
            0
        } else {
            deviations(&files)
        },
        files,
        more_files: m.more(),
        lists: names,
    }))
}

/// What a list says about one app, or one entry that belongs to no catalog app.
#[derive(Debug, Serialize)]
pub struct Allowed {
    app_id: Option<Uuid>,
    name: String,
    /// `allow` or `block`
    action: String,
    /// Every entry is in the list's newest published version.
    published: bool,
    /// The rules of its entries, linked identities included.
    rules: Vec<Rule>,
    /// Devices that name the app's programs.
    devices: usize,
    folders: Vec<Folder>,
    files: Vec<AppFile>,
    more_files: bool,
    /// Builds no entry of the list covers: an enforced allow list blocks them.
    deviations: usize,
}

#[derive(Debug, Serialize)]
pub struct AllowedAnswer {
    items: Vec<Allowed>,
}

/// `GET /api/v1/app-lists/{id}/files`: the files of each app on the list and what approves them,
/// from the same data as the app's own file tree; other entries with their rules.
pub async fn list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<AllowedAnswer>> {
    let mut conn = st.pool.acquire().await?;
    let list = lists::get_list(&mut conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let entries = lists::entries(&mut conn, id).await?;
    let published = lists::version(&mut conn, st.tenant_id, id, None)
        .await?
        .map(|(_, v)| v.entries.0)
        .unwrap_or_default();
    let learnt = trace_learning::rows(&mut conn, id).await?;
    let refused: BTreeSet<String> = lists::decisions(&mut conn, id)
        .await?
        .into_iter()
        .filter(|d| d.state == "ignored")
        .map(|d| d.identity_key)
        .collect();
    drop(conn);

    let mut items: Vec<Allowed> = vec![];
    let mut allow: Vec<Rule> = vec![];
    for e in &entries {
        let rules: Vec<Rule> = std::iter::once(e.rule.0.clone())
            .chain(e.links.0.iter().cloned())
            .collect();
        if e.action == "allow" {
            allow.extend(rules.iter().cloned());
        }
        let live = e.to_entries().iter().all(|x| published.contains(x));
        let app_id = rules[0].app_id;
        match items
            .iter_mut()
            .find(|i| app_id.is_some() && i.app_id == app_id && i.action == e.action)
        {
            Some(i) => {
                i.published &= live;
                i.rules.extend(rules);
            }
            None => items.push(Allowed {
                app_id,
                name: e.name.clone(),
                action: e.action.clone(),
                published: live,
                rules,
                devices: 0,
                folders: vec![],
                files: vec![],
                more_files: false,
                deviations: 0,
            }),
        }
    }

    let allowing = list.kind == "allow";
    let apps: Vec<Uuid> = items
        .iter()
        .filter(|i| allowing && i.action == "allow")
        .filter_map(|i| i.app_id)
        .collect();
    let names: HashMap<Uuid, String> = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, name FROM apps WHERE tenant_id = $1 AND id = ANY($2)",
    )
    .bind(st.tenant_id)
    .bind(&apps)
    .fetch_all(&st.pool)
    .await?
    .into_iter()
    .collect();
    let merged = merged(&st, &list.platform, &apps).await?;
    for i in &mut items {
        if let Some(app) = i.app_id.filter(|_| allowing && i.action == "allow") {
            if let Some(n) = names.get(&app) {
                i.name = n.clone();
            }
            if let Some(m) = merged.get(&app) {
                i.files = m.files(&i.name, &Covers::new(app, &allow));
                for b in i.files.iter_mut().flat_map(|f| &mut f.builds) {
                    b.refused = b.by.is_none()
                        && b.sha256
                            .as_ref()
                            .is_some_and(|s| refused.contains(&file_key(app, s)));
                }
                i.folders = m.folders.values().cloned().collect();
                i.devices = m.devices.len();
                i.more_files = m.more();
                i.deviations = deviations(&i.files);
            }
        }
        // Hashes on the list that no device reports now.
        let reported: BTreeSet<String> = i
            .files
            .iter()
            .flat_map(|f| &f.builds)
            .filter_map(|b| b.sha256.as_ref().map(|s| s.to_lowercase()))
            .collect();
        let missing: Vec<AppFile> = i
            .rules
            .iter()
            .filter(|r| r.kind == RuleKind::Hash)
            .filter_map(|r| r.sha256.as_ref())
            .filter(|sha| !reported.contains(&sha.to_lowercase()))
            .map(|sha| {
                let seen = learnt.iter().find_map(|r| {
                    let p = r.programs.0.iter().find(|p| p.sha256 == *sha)?;
                    Some((p.path.clone(), r.version.clone()))
                });
                AppFile {
                    path: seen.as_ref().map(|s| s.0.clone()),
                    builds: vec![Build {
                        version: seen.map(|s| s.1),
                        sha256: Some(sha.clone()),
                        signer: None,
                        channel: Channel::Unknown,
                        devices: 0,
                        by: Some(By::Hash),
                        later: false,
                        malware: None,
                        refused: false,
                        own: None,
                        package: None,
                        signed: None,
                    }],
                }
            })
            .collect();
        i.files.extend(missing);
    }
    Ok(Json(AllowedAnswer { items }))
}

#[derive(Debug, Deserialize)]
pub struct DecideBody {
    app_id: Uuid,
    /// SHA-256 of files devices report for the app.
    files: Vec<String>,
    /// `approved` or `refused`
    state: String,
}

#[derive(Debug, Serialize)]
pub struct DecideAnswer {
    /// How many files the decision changed.
    files: usize,
}

/// `POST /api/v1/app-lists/{id}/files`: approve files of an app that no entry covers (an entry with
/// their hashes joins the list's draft), or refuse them (they stay blocked, and are never learnt).
pub async fn decide(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<DecideBody>,
) -> ApiResult<Json<DecideAnswer>> {
    unscoped()?;
    if !matches!(b.state.as_str(), "approved" | "refused") {
        return Err(ApiError::BadRequest(
            "state must be approved or refused".into(),
        ));
    }
    let mut conn = st.pool.acquire().await?;
    let list = lists::get_list(&mut conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    drop(conn);
    if list.kind != "allow" {
        return Err(ApiError::BadRequest(
            "only an allow list approves files".into(),
        ));
    }
    let app = mdm_db::apps::get_app(&st.pool, st.tenant_id, b.app_id)
        .await?
        .filter(|a| a.platform == list.platform)
        .ok_or(ApiError::NotFound)?;
    // Only what a device reports for this very app can be decided.
    let wanted: BTreeSet<String> = b.files.iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut reported: BTreeMap<String, String> = BTreeMap::new();
    if let Some(m) = merged(&st, &list.platform, &[app.id]).await?.get(&app.id) {
        for (path, builds) in m.files.values() {
            for sha in builds.values().filter_map(|b| b.sha256.as_ref()) {
                reported.insert(sha.to_ascii_lowercase(), path.clone());
            }
        }
    }
    if wanted.is_empty() || wanted.iter().any(|s| !reported.contains_key(s)) {
        return Err(ApiError::BadRequest(
            "name files that a device reports for this app".into(),
        ));
    }
    let me = actor();
    let mut tx = st.pool.begin().await?;
    crate::app_approve::lock(&mut tx, id).await?;
    let entries = lists::entries(&mut tx, id).await?;
    if !entries.iter().any(|e| e.rule.0.app_id == Some(app.id)) {
        return Err(ApiError::Conflict("the app isn't on this list".into()));
    }
    let on_list: BTreeSet<String> = entries
        .iter()
        .filter(|e| e.action == "allow")
        .flat_map(|e| std::iter::once(&e.rule.0).chain(&e.links.0))
        .filter_map(|r| r.sha256.as_ref().map(|s| s.to_ascii_lowercase()))
        .collect();
    let files: Vec<&String> = wanted.iter().filter(|s| !on_list.contains(*s)).collect();
    let approved = b.state == "approved";
    if files.len() < wanted.len() && !approved {
        return Err(ApiError::Conflict(
            "a file is approved by an entry of the list; remove that entry instead".into(),
        ));
    }
    let rules: Vec<Rule> = files
        .iter()
        .map(|s| Rule {
            app_id: Some(app.id),
            ..Rule::hash(s)
        })
        .collect();
    for (s, r) in files.iter().zip(&rules) {
        r.validate(true).map_err(ApiError::BadRequest)?;
        let (state, rule) = if approved {
            ("approved", Some(r))
        } else {
            ("ignored", None)
        };
        let key = file_key(app.id, s);
        lists::decide(&mut tx, st.tenant_id, id, &key, state, rule, "file", &me).await?;
    }
    if let Some((first, links)) = rules.split_first().filter(|_| approved) {
        let name = format!("{}: files", app.name);
        lists::add_with_links(&mut tx, id, &name, first, links, "file", &me).await?;
    }
    let named: Vec<_> = files
        .iter()
        .map(|s| serde_json::json!({"path": reported[*s], "sha256": s}))
        .collect();
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.files_decide",
        &format!("app_list:{id}"),
        serde_json::json!({"app_id": app.id, "name": app.name, "state": b.state, "files": named}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(DecideAnswer { files: files.len() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const APP: Uuid = Uuid::from_u128(7);

    fn trace(channel: &str, places: Value) -> Trace {
        let mut t = json!({"app_key": "win:A", "version": "1", "channel": channel, "programs": [
            {"path": "C:\\Program Files\\A\\a.exe", "sha256": "a".repeat(64)},
            {"path": "C:\\Tools\\b.exe", "sha256": "b".repeat(64)}]});
        if !places.is_null() {
            t["places"] = places;
        }
        serde_json::from_value(t).unwrap()
    }

    fn kinds(windows: bool, t: &Trace, rules: &[Rule]) -> Vec<Option<By>> {
        let mut m = Merged::default();
        m.add(windows, Uuid::from_u128(1), t);
        m.files("A", &Covers::new(APP, rules))
            .iter()
            .map(|f| f.builds[0].by)
            .collect()
    }

    #[test]
    fn each_file_says_what_approves_it() {
        let origin: Rule =
            serde_json::from_value(json!({"kind": "origin", "app_id": APP})).unwrap();
        let with_hash = [origin.clone(), Rule::hash(&"b".repeat(64))];
        let origin = [origin];
        let folder = "c:\\program files\\a";
        let all = trace("mdm", json!({"folders": [folder], "files": 3}));
        assert_eq!(
            kinds(true, &all, &origin),
            [Some(By::Folder), Some(By::Hash)]
        );
        // Its installer wasn't watched: what lies elsewhere isn't approved.
        let only = trace("mdm", json!({"folders": [folder], "files": 0}));
        assert_eq!(kinds(true, &only, &origin), [Some(By::Folder), None]);
        // Only the files of the install: each by its hash, and not what came later.
        let mut hashed = trace(
            "mdm",
            json!({"folders": [folder], "files": 3, "hashed": true}),
        );
        assert_eq!(kinds(true, &hashed, &origin), [Some(By::Hash); 2]);
        hashed.programs.as_mut().unwrap()[0].later = true;
        assert_eq!(kinds(true, &hashed, &origin), [None, Some(By::Hash)]);
        // An older agent names the programs, not what makes them the app's.
        let old = trace("mdm", Value::Null);
        assert_eq!(kinds(true, &old, &origin), [Some(By::NotReported); 2]);
        assert_eq!(kinds(false, &old, &origin), [Some(By::Package); 2]);
        assert_eq!(kinds(true, &all, &[]), [None; 2]);
        // It updated itself: only what another entry names.
        let updated = trace("user_installer", Value::Null);
        assert_eq!(kinds(true, &updated, &origin), [None; 2]);
        assert_eq!(kinds(true, &updated, &with_hash), [None, Some(By::Hash)]);
        // Allowed to update itself: what is signed like the app's own programs.
        let rule = mdm_core::app_control::self_update_rule(APP, "A Ltd", "A").unwrap();
        let mut t = updated;
        t.app_signer = Some(Signer::By("A Ltd".into()));
        t.programs.as_mut().unwrap()[1].signed = Some(Signed {
            publisher: Some("B Ltd".into()),
            product: Some("A".into()),
        });
        assert_eq!(kinds(true, &t, &[rule]), [Some(By::Rule), None]);
        // A later file isn't shown, or taken, as signed like the app.
        let p = t.programs.as_mut().unwrap();
        p[0].later = true;
        p[1].signed = Some(Signed::default());
        let a_ltd = Rule::publisher("A Ltd", None);
        assert_eq!(kinds(true, &t, &[a_ltd]), [None, None]);
        let mut m = Merged::default();
        m.add(true, Uuid::from_u128(1), &t);
        let signers: Vec<_> = m
            .files("A", &Covers::default())
            .into_iter()
            .map(|f| f.builds[0].signer.clone())
            .collect();
        assert_eq!(signers, [None, Some(Signer::Unsigned)]);
    }

    #[test]
    fn the_same_path_is_one_file_whatever_its_capitals() {
        let t = trace("mdm", Value::Null);
        let mut other = t.clone();
        other.version = Some("2".into());
        other.programs.as_mut().unwrap()[0].path = "c:\\program files\\a\\A.EXE".into();
        let mut m = Merged::default();
        m.add(true, Uuid::from_u128(1), &t);
        m.add(true, Uuid::from_u128(2), &other);
        let files = m.files("A", &Covers::default());
        assert_eq!(files.len(), 2);
        let versions: Vec<_> = files[0]
            .builds
            .iter()
            .map(|b| b.version.as_deref())
            .collect();
        assert_eq!(versions, [Some("2"), Some("1")]);
    }
}
