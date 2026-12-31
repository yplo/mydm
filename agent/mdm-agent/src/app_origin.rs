// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Which installed apps this agent installed itself, and for which catalog app
//! (docs/design/app-provenance-tracing.md, "Step 1: install-origin trust in app control").
//!
//! The app plugins write an `origin` into their record when their own installer run succeeded
//! ([`Installed`]); [`update`] collects those after every round in `app-origins.json` (the state
//! directory, which only SYSTEM or root can write). A record stays while that same version is
//! installed, also after the setting that installed it is gone. It is used twice:
//! - app control: [`Origins::of`] says where a starting program came from, for `origin` rules;
//! - the inventory's app list: [`annotate`] marks the apps with the catalog app.
//!
//! What proves the origin of a program:
//! - Linux: it belongs, unchanged (the package database's checksum), to the package and version
//!   the agent installed;
//! - Windows: it was in the app's own folder right after the install (crate::app_files), or the
//!   app's installer wrote it elsewhere (crate::install_trace), and it is unchanged since: path and
//!   hash are in `app-traces.json`. Only folders of its own below Program Files count (registry),
//!   where standard users can't write. Where the folder couldn't be looked through completely, every
//!   program in it counts.
//!
//! Anything unclear has no origin ("not reported"), and app control falls back to the signer.

use crate::app_files::Found;
use crate::install_trace::Traced;
use crate::sys::Sys;
use chrono::{DateTime, Utc};
use mdm_core::app_control::{InstallChannel, Origin, ProgramIdentity};
use mdm_core::policy::MergedPolicy;
use mdm_core::provenance::Signed;
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use uuid::Uuid;

pub const FILE: &str = "app-origins.json";
/// The programs each app's install wrote; its own file, since an app can have thousands.
pub const TRACES: &str = "app-traces.json";
/// Apps the agent installed that were updated by something else since.
pub const FORMER: &str = "app-former.json";
/// How often an app's folders are looked through for changes.
const LOOK_MINUTES: i64 = 60;

/// One install's trace: for that version and package only.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AppTrace {
    pub version: Option<String>,
    pub sha256: Option<String>,
    pub files: Vec<Traced>,
    /// `files` holds every program that was in the app's folders after the install, so only those
    /// are the app's. False: not looked yet, or it couldn't all be read; the folder counts then.
    #[serde(default)]
    pub hashed: bool,
    /// What is in the folders now.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub now: Vec<Found>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub looked_at: Option<DateTime<Utc>>,
    /// Signer and product of its programs, by SHA-256.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signed: BTreeMap<String, Signed>,
}

impl AppTrace {
    fn due(&self, at: DateTime<Utc>) -> bool {
        self.looked_at
            .is_none_or(|l| (at - l).num_minutes().abs() >= LOOK_MINUTES)
    }

    /// Programs added to the folders or changed there since the install.
    pub fn later(&self) -> Vec<&Traced> {
        self.later_found().into_iter().map(|f| &f.file).collect()
    }

    pub fn later_found(&self) -> Vec<&Found> {
        if !self.hashed {
            return vec![];
        }
        let known: BTreeSet<(String, &str)> = self
            .files
            .iter()
            .map(|f| (lower(&f.path), f.sha256.as_str()))
            .collect();
        self.now
            .iter()
            .filter(|f| !known.contains(&(lower(&f.file.path), f.file.sha256.as_str())))
            .collect()
    }

    /// Looks through the folders: the first time to approve what is there, later to find changes.
    /// With `started`, when the installer began, a program that lay there before and that it left
    /// alone is approved only if it was the app's already (`known`): an update must not approve
    /// what somebody put into the folder.
    fn look(
        &mut self,
        folders: &[String],
        at: DateTime<Utc>,
        started: Option<DateTime<Utc>>,
        known: &[Traced],
    ) {
        if folders.is_empty() || self.version.is_none() || !self.due(at) {
            return;
        }
        let first = self.looked_at.is_none();
        self.looked_at = Some(at);
        let Some(found) = crate::app_files::scan(folders, &self.now) else {
            return;
        };
        if first {
            let old = started
                .map(|s| crate::app_files::untouched(&found, s))
                .unwrap_or_default();
            let known: BTreeSet<(String, &str)> = known
                .iter()
                .chain(&self.files)
                .map(|f| (lower(&f.path), f.sha256.as_str()))
                .collect();
            let came: Vec<Traced> = found
                .iter()
                .map(|f| &f.file)
                .filter(|f| {
                    !old.contains(f.path.as_str())
                        || known.contains(&(lower(&f.path), f.sha256.as_str()))
                })
                .cloned()
                .collect();
            self.files.retain(|f| !inside(&f.path, folders));
            self.files.extend(came);
            self.hashed = true;
        }
        if self.hashed {
            self.now = found;
        }
        // Files as they are now, and what the install wrote outside the folders.
        let mut all: Vec<Traced> = self.now.iter().map(|f| f.file.clone()).collect();
        all.extend(
            self.files
                .iter()
                .filter(|f| !inside(&f.path, folders))
                .cloned(),
        );
        crate::app_files::sign(&mut self.signed, &all);
    }

    /// Has the files the approval doesn't cover scanned for malware.
    fn scan(&mut self, sys: &dyn Sys, folders: &[String], at: DateTime<Utc>) {
        let open: BTreeSet<String> = self.later().iter().map(|f| lower(&f.path)).collect();
        crate::app_files::malware_scan(sys, folders, &mut self.now, &open, at);
    }
}

/// An app the agent installed that something else updated: its folders are still looked through,
/// so admins see, and lists can learn, all programs of the new version.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Former {
    pub app: Installed,
    /// The programs approved with the agent's own install.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<Traced>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub now: Vec<Found>,
    /// The last look found everything.
    #[serde(default)]
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub looked_at: Option<DateTime<Utc>>,
    /// As in [`AppTrace`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signed: BTreeMap<String, Signed>,
}

fn inside(path: &str, folders: &[String]) -> bool {
    let path = lower(path);
    folders
        .iter()
        .any(|f| path.starts_with(&format!("{}\\", lower(f))))
}

/// One app this agent installed (or upgraded) from the content store.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Installed {
    pub app_id: Uuid,
    /// msi, exe, deb, rpm, apk, pkg, archive (`product_code` names its entry in the registry),
    /// msix (`product_code` is its package family name)
    pub format: String,
    /// As the OS reports it; `None` until the first round that sees it (a restart was pending).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    /// Windows: names in Apps and features (with `display_prefix` only their beginning).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub display_names: Vec<String>,
    #[serde(default)]
    pub display_prefix: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<DateTime<Utc>>,
    /// Windows: the folders it was installed to ([`app_folder`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<String>,
    /// Windows: small libraries its installer unpacked and removed again. Allowed only for
    /// apps that may update themselves; kept after something else updated the app.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub helpers: Vec<Traced>,
    /// Windows: when its installer started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<DateTime<Utc>>,
}

impl Installed {
    /// Windows: whether this entry of the app list is the app, whatever its version.
    pub fn is(&self, app_key: &str, name: &str) -> bool {
        self.named(name)
            || self
                .product_code
                .as_deref()
                .is_some_and(|c| app_key.eq_ignore_ascii_case(&format!("win:{c}")))
    }

    pub fn named(&self, name: &str) -> bool {
        self.display_names
            .iter()
            .any(|d| mdm_core::installed_name::is(d, self.display_prefix, name))
    }
}

/// What the agent knows about where programs came from, for app control.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Origins {
    pub platform: Option<Platform>,
    pub apps: Vec<Installed>,
    /// Packages in the content cache that held settings install: file path and catalog app. An
    /// installer runs before anything is installed, and an enforced list must not stop it.
    pub packages: Vec<(String, Uuid)>,
    /// Programs the installs wrote (Windows).
    pub traces: BTreeMap<Uuid, Vec<Traced>>,
    /// Apps whose traces hold every program of their folders: the folder alone proves nothing.
    pub hashed: BTreeSet<Uuid>,
    /// Helper libraries per app ([`Installed::helpers`]), also of apps updated since.
    pub helpers: BTreeMap<Uuid, Vec<Traced>>,
    /// Programs in app folders that no install explains: an approval by hash needs their digests.
    pub unexplained: Vec<Traced>,
}

/// The same version; one app without a version is found as an empty one by the plugins.
fn same(a: Option<&str>, b: Option<&str>) -> bool {
    a.unwrap_or_default().trim() == b.unwrap_or_default().trim()
}

fn lower(p: &str) -> String {
    p.replace('/', "\\").to_lowercase()
}

impl Origins {
    /// The stored records plus the cached packages of the held settings.
    pub fn load(dir: &Path, platform: Platform, merged: &MergedPolicy) -> Origins {
        let content = crate::content::dir(dir);
        let mut packages = vec![];
        let parts = merged
            .settings
            .iter()
            .flat_map(|m| crate::plugins::applications::components::of(&m.setting.value).iter());
        for v in merged
            .settings
            .iter()
            .map(|m| &m.setting.value)
            .chain(parts)
        {
            let (Some(app), Some(format), Some(sha)) = (
                catalog_app(v),
                v["format"].as_str(),
                v.pointer("/mdm/sha256").and_then(Value::as_str),
            ) else {
                continue;
            };
            let file = content.join(format!("{sha}.{format}"));
            if file.is_file() {
                packages.push((file.to_string_lossy().to_string(), app));
            }
        }
        packages.sort();
        packages.dedup();
        let traces = read_traces(dir);
        let former = read_former(dir);
        let apps: Vec<Installed> = read(dir).into_values().collect();
        Origins {
            platform: Some(platform),
            helpers: former
                .values()
                .map(|f| &f.app)
                .chain(&apps)
                .filter(|a| !a.helpers.is_empty())
                .map(|a| (a.app_id, a.helpers.clone()))
                .collect(),
            apps,
            packages,
            hashed: traces
                .iter()
                .filter(|(_, t)| t.hashed)
                .map(|(id, _)| *id)
                .collect(),
            unexplained: traces
                .values()
                .flat_map(|t| t.later().into_iter().cloned())
                .chain(
                    former
                        .into_values()
                        .flat_map(|f| f.now.into_iter().map(|x| x.file)),
                )
                .collect(),
            traces: traces.into_iter().map(|(id, t)| (id, t.files)).collect(),
        }
    }

    /// Where a program came from; `None` = not known.
    pub fn of(&self, p: &ProgramIdentity) -> Option<Origin> {
        let mdm = |app: Uuid| {
            Some(Origin {
                channel: InstallChannel::Mdm,
                app_id: Some(app),
            })
        };
        let other = |channel| {
            Some(Origin {
                channel,
                app_id: None,
            })
        };
        match self.platform? {
            Platform::Windows => {
                if p.package_family.is_some() {
                    return None;
                }
                let path = lower(p.path.as_deref()?);
                if let Some((_, app)) = self.packages.iter().find(|(f, _)| lower(f) == path) {
                    return mdm(*app);
                }
                // A folder inside another app's: the deeper one is the program's own.
                if let Some((_, app)) = self
                    .apps
                    .iter()
                    .flat_map(|a| a.folders.iter().map(move |f| (lower(f), a.app_id)))
                    .filter(|(f, _)| path.starts_with(&format!("{f}\\")))
                    .max_by_key(|(f, _)| f.len())
                {
                    if !self.hashed.contains(&app) {
                        return mdm(app);
                    }
                    // Too large or in use when it started: unknown, not "from elsewhere".
                    p.sha256.as_deref()?;
                }
                // Written by the app's installer, wherever it lies, and unchanged since.
                if let Some(sha) = p.sha256.as_deref() {
                    if let Some((app, _)) = self.traces.iter().find(|(_, files)| {
                        files
                            .iter()
                            .any(|t| t.sha256.eq_ignore_ascii_case(sha) && lower(&t.path) == path)
                    }) {
                        return mdm(*app);
                    }
                }
                // Installed by the agent, but where isn't known: this may be it.
                if self.apps.iter().any(|a| {
                    a.folders.is_empty() && p.product.as_deref().is_some_and(|n| a.named(n))
                }) {
                    return None;
                }
                other(InstallChannel::Other)
            }
            Platform::Linux => {
                let Some(pkg) = p.package.as_deref() else {
                    // Alpine's package database isn't read when a program starts.
                    return if self.apps.iter().any(|a| a.format == "apk") {
                        None
                    } else {
                        other(InstallChannel::Other)
                    };
                };
                if let Some(a) = self.apps.iter().find(|a| {
                    a.package_name.as_deref() == Some(pkg)
                        && a.version.is_some()
                        && a.version == p.package_version
                }) {
                    if p.package_verified {
                        return mdm(a.app_id);
                    }
                }
                other(if p.package_verified && p.repo_key.is_some() {
                    InstallChannel::Repository
                } else {
                    InstallChannel::Other
                })
            }
            _ => None,
        }
    }

    /// Windows: what an allowed catalog app may run from, for the OS's own policies: its folders
    /// (unless their programs are known by hash) and its cached packages.
    pub fn places(&self, app: Uuid) -> (Vec<String>, Vec<String>) {
        (
            self.apps
                .iter()
                .filter(|a| a.app_id == app && !self.hashed.contains(&app))
                .flat_map(|a| a.folders.iter().cloned())
                .collect(),
            self.packages
                .iter()
                .filter(|(_, a)| *a == app)
                .map(|(f, _)| f.clone())
                .collect(),
        )
    }

    /// Windows: the programs that app's installer wrote outside its folders, for hash rules.
    pub fn traced(&self, app: Uuid) -> impl Iterator<Item = &Traced> {
        let folders: Vec<String> = self
            .places(app)
            .0
            .iter()
            .map(|f| format!("{}\\", lower(f)))
            .collect();
        self.traces
            .get(&app)
            .into_iter()
            .flatten()
            .filter(move |t| !folders.iter().any(|f| lower(&t.path).starts_with(f)))
    }
}

/// The catalog app a setting installs (`mdm.app_id`).
pub fn catalog_app(value: &Value) -> Option<Uuid> {
    value.pointer("/mdm/app_id")?.as_str()?.parse().ok()
}

/// The `origin` a plugin keeps in its record from the round before: still true while the same
/// version is installed. `installed_version` is what the plugin found now; `fresh` is the origin
/// the setting would give, for records of agents that didn't write one yet.
pub fn carried(prev: Option<&Value>, installed: Option<&str>, fresh: Option<Installed>) -> Value {
    let (Some(prev), Some(now)) = (prev, installed) else {
        return Value::Null;
    };
    match prev.get("origin") {
        Some(o) => {
            let Ok(mut o) = serde_json::from_value::<Installed>(o.clone()) else {
                return Value::Null;
            };
            if o.version.as_deref().is_some_and(|v| v != now) {
                return Value::Null;
            }
            o.version = Some(now.to_string());
            json!(o)
        }
        None if prev["installed_by_agent"] == json!(true)
            && prev["installed_version"].as_str() == Some(now) =>
        {
            fresh.map_or(Value::Null, |f| {
                json!(Installed {
                    version: Some(now.to_string()),
                    ..f
                })
            })
        }
        None => Value::Null,
    }
}

fn read(dir: &Path) -> BTreeMap<Uuid, Installed> {
    std::fs::read(dir.join(FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn read_traces(dir: &Path) -> BTreeMap<Uuid, AppTrace> {
    std::fs::read(dir.join(TRACES))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// The agent's own install record of a catalog app (docs/design/app-elevation.md).
pub fn installed_of(dir: &Path, app: Uuid) -> Option<Installed> {
    read(dir).remove(&app)
}

/// The trace of that install: its programs by path and hash, their signatures, the folder now.
pub fn trace_of(dir: &Path, app: Uuid) -> Option<AppTrace> {
    read_traces(dir).remove(&app)
}

fn read_former(dir: &Path) -> BTreeMap<Uuid, Former> {
    std::fs::read(dir.join(FORMER))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

thread_local! {
    static OWN: std::cell::RefCell<BTreeSet<Uuid>> = const { std::cell::RefCell::new(BTreeSet::new()) };
}

/// Before the settings are applied: the apps this agent installed, by any setting, also those that
/// something else updated since. For settings that leave other copies alone ([`is_own`]).
pub fn remember_own(dir: &Path) {
    let mut own: BTreeSet<Uuid> = read(dir).into_keys().collect();
    own.extend(read_former(dir).into_keys());
    OWN.with(|o| *o.borrow_mut() = own);
}

/// Whether this agent installed the catalog app, as far as [`remember_own`] knows.
pub fn is_own(app: Uuid) -> bool {
    OWN.with(|o| o.borrow().contains(&app))
}

#[cfg(test)]
pub fn remember_own_for_test(apps: &[Uuid]) {
    OWN.with(|o| *o.borrow_mut() = apps.iter().copied().collect());
}

/// Apps the agent installed that something else updated.
pub fn former(dir: &Path) -> Vec<Former> {
    read_former(dir).into_values().collect()
}

fn update_former(
    dir: &Path,
    sys: &dyn Sys,
    before: &BTreeMap<Uuid, Installed>,
    traces: &BTreeMap<Uuid, AppTrace>,
    now: &BTreeMap<Uuid, Installed>,
    at: DateTime<Utc>,
) -> Vec<String> {
    let old = read_former(dir);
    let mut all = old.clone();
    for (id, a) in before {
        if !now.contains_key(id) && !a.folders.is_empty() {
            all.insert(
                *id,
                Former {
                    app: a.clone(),
                    files: traces.get(id).map(|t| t.files.clone()).unwrap_or_default(),
                    ..Default::default()
                },
            );
        }
    }
    // Gone from the disk, or installed by the agent again.
    all.retain(|id, f| {
        !now.contains_key(id) && f.app.folders.iter().any(|d| Path::new(d).is_dir())
    });
    for f in all.values_mut() {
        if f.looked_at
            .is_some_and(|l| (at - l).num_minutes().abs() < LOOK_MINUTES)
        {
            continue;
        }
        f.looked_at = Some(at);
        let there: Vec<String> = f
            .app
            .folders
            .iter()
            .filter(|d| Path::new(d).is_dir())
            .cloned()
            .collect();
        let found = crate::app_files::scan(&there, &f.now);
        f.complete = found.is_some();
        if let Some(found) = found {
            f.now = found;
            let all: Vec<Traced> = f.now.iter().map(|x| x.file.clone()).collect();
            crate::app_files::sign(&mut f.signed, &all);
            let open = f.now.iter().map(|x| lower(&x.file.path)).collect();
            crate::app_files::malware_scan(sys, &there, &mut f.now, &open, at);
        }
    }
    if all == old {
        return vec![];
    }
    save(dir, FORMER, &all)
}

fn save<T: Serialize>(dir: &Path, name: &str, what: &T) -> Vec<String> {
    let write = || -> std::io::Result<()> {
        let tmp = dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec(what)?)?;
        std::fs::rename(&tmp, dir.join(name))
    };
    match write() {
        Ok(()) => vec![],
        Err(e) => vec![format!("install origins not saved ({name}): {e}")],
    }
}

/// Keeps the traces of the installs that are still there, and takes over new ones.
fn update_traces(
    dir: &Path,
    sys: &dyn Sys,
    now: &BTreeMap<Uuid, Installed>,
    at: DateTime<Utc>,
) -> Vec<String> {
    let before = read_traces(dir);
    let former = read_former(dir);
    let mut out: BTreeMap<Uuid, AppTrace> = BTreeMap::new();
    for (id, a) in now {
        if let Some(files) = a.sha256.as_deref().and_then(crate::install_trace::take) {
            out.insert(
                *id,
                AppTrace {
                    version: a.version.clone(),
                    sha256: a.sha256.clone(),
                    files,
                    ..Default::default()
                },
            );
        } else if let Some(t) = before.get(id).filter(|t| t.sha256 == a.sha256) {
            // Without a version until a restart finished the install.
            if t.version.is_none() || t.version == a.version {
                out.insert(
                    *id,
                    AppTrace {
                        version: a.version.clone(),
                        ..t.clone()
                    },
                );
            }
        }
        if !a.folders.is_empty() && a.version.is_some() {
            let t = out.entry(*id).or_insert_with(|| AppTrace {
                version: a.version.clone(),
                sha256: a.sha256.clone(),
                ..Default::default()
            });
            let known = (before.get(id).map(|t| &t.files))
                .or_else(|| former.get(id).map(|f| &f.files))
                .map(Vec::as_slice)
                .unwrap_or_default();
            t.look(&a.folders, at, a.started, known);
            t.scan(sys, &a.folders, at);
        }
    }
    if out == before {
        return vec![];
    }
    save(dir, TRACES, &out)
}

/// After a round: takes the plugins' origins over, keeps the others while that version is still
/// installed, and finds the folders of new ones (Windows). Returns problems for the report.
pub fn update(dir: &Path, sys: &dyn Sys, applied: &BTreeMap<String, Value>) -> Vec<String> {
    let before = read(dir);
    let mut now: BTreeMap<Uuid, Installed> = BTreeMap::new();
    for rec in applied.values() {
        // The app, and what was installed for it.
        let parts = rec["components"].as_object().into_iter().flatten();
        for o in std::iter::once(&rec["origin"]).chain(parts.map(|(_, c)| &c["origin"])) {
            if let Ok(o) = serde_json::from_value::<Installed>(o.clone()) {
                now.insert(o.app_id, o);
            }
        }
    }
    for a in now.values_mut() {
        let Some(sha) = a.sha256.as_deref() else {
            continue;
        };
        a.helpers = crate::install_trace::take_helpers(sha)
            .or_else(|| {
                let old = before.get(&a.app_id)?;
                (old.sha256 == a.sha256).then(|| old.helpers.clone())
            })
            .unwrap_or_default();
        a.started = crate::install_trace::take_started(sha).or_else(|| {
            let old = before.get(&a.app_id)?;
            (old.sha256 == a.sha256).then_some(old.started)?
        });
    }
    for (id, old) in &before {
        match now.get_mut(id) {
            // The folders found earlier, as long as it is the same install.
            Some(n) if n.version == old.version && n.sha256 == old.sha256 => {
                n.folders = old.folders.clone();
            }
            Some(_) => {}
            None => {
                let installed = crate::plugins::applications::installed_version(sys, old);
                if installed.is_some() && installed == old.version {
                    now.insert(*id, old.clone());
                }
            }
        }
    }
    if sys.platform() == Platform::Windows
        && now
            .values()
            .any(|a| a.folders.is_empty() && a.version.is_some())
    {
        let entries = uninstall_entries();
        for a in now
            .values_mut()
            .filter(|a| a.folders.is_empty() && a.version.is_some())
        {
            a.folders = folders(a, &entries);
            if a.folders.is_empty() {
                if let Some(code) = &a.product_code {
                    a.folders = common_folders(&component_files(code));
                }
            }
        }
    }
    let at = Utc::now();
    let traces = read_traces(dir);
    let mut problems = update_traces(dir, sys, &now, at);
    if sys.platform() == Platform::Windows {
        problems.extend(update_former(dir, sys, &before, &traces, &now, at));
    }
    if now != before {
        problems.extend(save(dir, FILE, &now));
    }
    problems
}

/// Programs no install explains, and whether the malware scan found something in them. When this
/// changes the inventory goes out at once: an admin decides about a blocked program.
pub fn deviations(dir: &Path) -> BTreeSet<(String, String, bool)> {
    let one = |f: &Found| {
        let found = f.scan.as_ref().is_some_and(|s| s.found.is_some());
        (lower(&f.file.path), f.file.sha256.clone(), found)
    };
    read_traces(dir)
        .values()
        .flat_map(|t| t.later_found().into_iter().map(one).collect::<Vec<_>>())
        .chain(
            read_former(dir)
                .values()
                .flat_map(|f| f.now.iter().map(one)),
        )
        .collect()
}

/// What this agent installed, each with its programs (Windows).
pub fn installs(dir: &Path) -> BTreeMap<Uuid, (Installed, AppTrace)> {
    let mut traces = read_traces(dir);
    read(dir)
        .into_iter()
        .map(|(id, a)| (id, (a, traces.remove(&id).unwrap_or_default())))
        .collect()
}

/// Marks the apps of the inventory's app list that this agent installed with their catalog app.
pub fn annotate(sections: &mut BTreeMap<String, Value>, dir: &Path) {
    let origins = read(dir);
    let Some(list) = sections
        .get_mut(mdm_core::inventory::APPS_SECTION)
        .and_then(Value::as_array_mut)
        .filter(|_| !origins.is_empty())
    else {
        return;
    };
    for app in list {
        let key = app["app_key"].as_str().unwrap_or_default().to_string();
        let name = app["name"].as_str().unwrap_or_default().to_string();
        let version = app["version"].as_str().map(String::from);
        let hit = origins.values().find(|o| {
            same(o.version.as_deref(), version.as_deref())
                && match o.format.as_str() {
                    "msi" | "archive" if o.product_code.is_some() => o
                        .product_code
                        .as_deref()
                        .is_some_and(|c| key.eq_ignore_ascii_case(&format!("win:{c}"))),
                    "msi" | "exe" => key.starts_with("win:") && o.named(&name),
                    f => o
                        .package_name
                        .as_deref()
                        .is_some_and(|p| key == format!("{f}:{p}")),
                }
        });
        if let Some(o) = hit {
            app["origin"] = json!(Origin {
                channel: InstallChannel::Mdm,
                app_id: Some(o.app_id),
            });
        }
    }
}

// =============================================================================================
// Windows: the folder an app was installed to
// =============================================================================================

/// One entry of Apps and features.
#[derive(Debug, Clone, Default)]
pub struct UninstallEntry {
    pub key: String,
    pub name: String,
    pub version: Option<String>,
    pub install_location: Option<String>,
    pub display_icon: Option<String>,
}

/// Folders below Program Files that belong to Windows, to every app or to MyDM itself.
const SHARED: &[&str] = &[
    "common files",
    "internet explorer",
    "modifiablewindowsapps",
    "mydm",
    "windows defender",
    "windows defender advanced threat protection",
    "windows mail",
    "windows media player",
    "windows nt",
    "windows photo viewer",
    "windowsapps",
    "windowspowershell",
];

/// A folder that can stand for an app: its own, below Program Files, where standard users can't
/// write. Returned without quotes or a trailing backslash.
pub fn app_folder(raw: &str) -> Option<String> {
    let p = raw.trim().trim_matches('"').replace('/', "\\");
    let p = p.trim_end_matches('\\');
    let l = p.to_lowercase();
    let rest = l
        .strip_prefix(r"c:\program files (x86)\")
        .or_else(|| l.strip_prefix(r"c:\program files\"))?;
    let mut parts = rest.split('\\');
    let first = parts.next()?;
    if first.is_empty() || SHARED.contains(&first) {
        return None;
    }
    // No wildcards, streams, variables or ways back up: this goes into an allow rule.
    if rest.contains(['*', '?', '%', ':', '|', '<', '>', '"'])
        || rest
            .split('\\')
            .any(|s| s.is_empty() || s.ends_with(['.', ' ']))
        || rest.chars().any(char::is_control)
    {
        return None;
    }
    Some(p.to_string())
}

fn parent(file: &str) -> Option<String> {
    // DisplayIcon is a file, often with `,<index>` behind it.
    let f = file.trim().trim_matches('"');
    let f = match f.rsplit_once(',') {
        Some((a, n)) if n.trim().parse::<i32>().is_ok() => a.trim_matches('"'),
        _ => f,
    };
    f.rsplit_once('\\').map(|(d, _)| d.to_string())
}

/// The app's folder from its entries in Apps and features.
pub fn folders(a: &Installed, entries: &[UninstallEntry]) -> Vec<String> {
    let mut out: Vec<String> = entries
        .iter()
        .filter(|e| {
            let by_code = a
                .product_code
                .as_deref()
                .is_some_and(|c| e.key.eq_ignore_ascii_case(c));
            (by_code || a.named(&e.name)) && same(e.version.as_deref(), a.version.as_deref())
        })
        .filter_map(|e| {
            e.install_location
                .as_deref()
                .and_then(app_folder)
                .or_else(|| {
                    e.display_icon
                        .as_deref()
                        .and_then(parent)
                        .and_then(|d| app_folder(&d))
                })
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The folders of an MSI's programs, without those inside another one of them.
pub fn common_folders(files: &[String]) -> Vec<String> {
    let mut dirs: Vec<String> = files
        .iter()
        .filter(|f| f.to_lowercase().ends_with(".exe"))
        .filter_map(|f| parent(f))
        .filter_map(|d| app_folder(&d))
        .collect();
    dirs.sort_by_key(|d| (d.len(), d.to_lowercase()));
    let mut out: Vec<String> = vec![];
    for d in dirs {
        let l = lower(&d);
        if !out
            .iter()
            .any(|o| l == lower(o) || l.starts_with(&format!("{}\\", lower(o))))
        {
            out.push(d);
        }
    }
    out
}

/// A product code as Windows Installer's own registry keys spell it: the first three groups
/// reversed, the rest with each pair of digits swapped.
pub fn packed_code(code: &str) -> Option<String> {
    let hex: Vec<char> = code.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = String::with_capacity(32);
    for r in [0..8, 8..12, 12..16] {
        out.extend(hex[r].iter().rev());
    }
    for pair in hex[16..].chunks(2) {
        out.extend([pair[1], pair[0]]);
    }
    Some(out.to_ascii_uppercase())
}

#[cfg(windows)]
const UNINSTALL_KEYS: &[&str] = &[
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];

#[cfg(windows)]
fn uninstall_entries() -> Vec<UninstallEntry> {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let mut out = vec![];
    for path in UNINSTALL_KEYS {
        let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path) else {
            continue;
        };
        for key in root.enum_keys().flatten() {
            let Ok(k) = root.open_subkey(&key) else {
                continue;
            };
            let text = |n: &str| {
                k.get_value::<String, _>(n)
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            };
            if let Some(name) = text("DisplayName") {
                out.push(UninstallEntry {
                    name,
                    version: text("DisplayVersion"),
                    install_location: text("InstallLocation"),
                    display_icon: text("DisplayIcon"),
                    key,
                });
            }
        }
    }
    out
}

/// `DisplayIcon` of each entry, by its key (crate::app_icons).
#[cfg(windows)]
pub(crate) fn display_icons() -> Vec<(String, String)> {
    uninstall_entries()
        .into_iter()
        .filter_map(|e| Some((e.key, e.display_icon?)))
        .collect()
}

/// Files Windows Installer recorded for a per-machine product.
#[cfg(windows)]
fn component_files(code: &str) -> Vec<String> {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let Some(packed) = packed_code(code) else {
        return vec![];
    };
    let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Components",
    ) else {
        return vec![];
    };
    root.enum_keys()
        .flatten()
        .filter_map(|c| root.open_subkey(c).ok()?.get_value(&packed).ok())
        .collect()
}

#[cfg(not(windows))]
fn uninstall_entries() -> Vec<UninstallEntry> {
    vec![]
}

#[cfg(not(windows))]
fn component_files(_code: &str) -> Vec<String> {
    vec![]
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: Uuid = Uuid::from_u128(7);

    fn htop() -> Installed {
        Installed {
            app_id: APP,
            format: "deb".into(),
            version: Some("3.3.0-4".into()),
            package_name: Some("htop".into()),
            ..Default::default()
        }
    }

    fn channel(o: Option<Origin>) -> Option<InstallChannel> {
        o.map(|o| o.channel)
    }

    #[test]
    fn linux_origin_needs_the_installed_version_and_unchanged_files() {
        let o = Origins {
            platform: Some(Platform::Linux),
            apps: vec![htop()],
            ..Default::default()
        };
        let p = ProgramIdentity {
            path: Some("/usr/bin/htop".into()),
            package: Some("htop".into()),
            package_version: Some("3.3.0-4".into()),
            package_verified: true,
            ..Default::default()
        };
        assert_eq!(o.of(&p).unwrap().app_id, Some(APP));
        let changed = ProgramIdentity {
            package_verified: false,
            repo_key: Some("origin:Debian".into()),
            ..p.clone()
        };
        assert_eq!(channel(o.of(&changed)), Some(InstallChannel::Other));
        let upgraded = ProgramIdentity {
            package_version: Some("3.4.0-1".into()),
            repo_key: Some("origin:Debian".into()),
            ..p.clone()
        };
        assert_eq!(channel(o.of(&upgraded)), Some(InstallChannel::Repository));
        let loose = ProgramIdentity {
            path: Some("/home/a/htop".into()),
            ..Default::default()
        };
        assert_eq!(channel(o.of(&loose)), Some(InstallChannel::Other));
    }

    #[test]
    fn a_traced_program_is_the_apps_wherever_it_lies_until_it_changes() {
        let t = |path: &str, c: &str| Traced {
            path: path.into(),
            sha256: c.repeat(64),
            authenticode: c.repeat(64),
            authenticode_sha1: c.repeat(40),
        };
        let o = Origins {
            platform: Some(Platform::Windows),
            apps: vec![Installed {
                app_id: APP,
                folders: vec![r"C:\Program Files\App".into()],
                ..Default::default()
            }],
            packages: vec![],
            traces: BTreeMap::from([(
                APP,
                vec![
                    t(r"C:\Tools\App\app.exe", "a"),
                    t(r"C:\Program Files\App\app.exe", "b"),
                ],
            )]),
            ..Default::default()
        };
        let at = |path: &str, sha: &str| ProgramIdentity {
            path: Some(path.into()),
            sha256: Some(sha.repeat(64)),
            ..Default::default()
        };
        let app = |p| o.of(&p).unwrap().app_id;
        assert_eq!(app(at(r"c:\tools\app\APP.exe", "a")), Some(APP));
        assert_eq!(app(at(r"C:\Tools\App\app.exe", "c")), None);
        assert_eq!(app(at(r"C:\Users\a\app.exe", "a")), None);
        // Only what the folder rule doesn't cover needs a hash rule.
        let hashed: Vec<&str> = o.traced(APP).map(|t| t.path.as_str()).collect();
        assert_eq!(hashed, [r"C:\Tools\App\app.exe"]);

        // Once every program of the folder is known, only those are the app's.
        let o = Origins {
            hashed: [APP].into(),
            ..o
        };
        let app = |p| o.of(&p).unwrap().app_id;
        assert_eq!(app(at(r"C:\Program Files\App\app.exe", "b")), Some(APP));
        assert_eq!(app(at(r"C:\Program Files\App\app.exe", "c")), None);
        assert_eq!(app(at(r"C:\Program Files\App\new.exe", "b")), None);
        let no_hash = ProgramIdentity {
            path: Some(r"C:\Program Files\App\app.exe".into()),
            ..Default::default()
        };
        assert_eq!(o.of(&no_hash), None);
        assert_eq!((o.places(APP).0.len(), o.traced(APP).count()), (0, 2));
    }

    #[test]
    fn a_trace_belongs_to_one_install() {
        let sys = crate::sys::FakeSys::new(Platform::Windows);
        let dir = std::env::temp_dir().join(format!("mdm-traces-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let pkg = "trace-test-package";
        let files = vec![Traced {
            path: r"C:\Tools\a.exe".into(),
            sha256: "a".repeat(64),
            authenticode: "b".repeat(64),
            authenticode_sha1: "b".repeat(40),
        }];
        let app = |version: Option<&str>, sha: &str| {
            BTreeMap::from([(
                APP,
                Installed {
                    app_id: APP,
                    version: version.map(Into::into),
                    sha256: Some(sha.into()),
                    ..Default::default()
                },
            )])
        };
        crate::install_trace::put(pkg, files.clone());
        // A restart finishes the install: the version comes a round later.
        assert!(update_traces(&dir, &sys, &app(None, pkg), Utc::now()).is_empty());
        assert!(update_traces(&dir, &sys, &app(Some("1.0"), pkg), Utc::now()).is_empty());
        assert_eq!(read_traces(&dir)[&APP].files, files);
        // Another version of it, or another package: what the trace says no longer holds.
        for other in [
            app(Some("2.0"), pkg),
            app(Some("1.0"), "x"),
            BTreeMap::new(),
        ] {
            assert!(update_traces(&dir, &sys, &app(Some("1.0"), pkg), Utc::now()).is_empty());
            crate::install_trace::put(pkg, files.clone());
            update_traces(&dir, &sys, &app(Some("1.0"), pkg), Utc::now());
            update_traces(&dir, &sys, &other, Utc::now());
            assert!(read_traces(&dir).is_empty(), "{other:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_comes_into_the_folder_later_is_not_the_apps() {
        use crate::app_files::tests::program;
        let sys = crate::sys::FakeSys::new(Platform::Windows);
        let dir = std::env::temp_dir().join(format!("mdm-later-{}", Uuid::new_v4()));
        let folder = dir.join("App");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("app.exe"), program(1)).unwrap();
        let installed = BTreeMap::from([(
            APP,
            Installed {
                app_id: APP,
                version: Some("1.0".into()),
                sha256: Some("later-test-package".into()),
                folders: vec![folder.to_string_lossy().to_string()],
                helpers: vec![Traced {
                    path: r"C:\Program Files\MyDM\unpack\System.dll".into(),
                    sha256: "a".repeat(64),
                    authenticode: "b".repeat(64),
                    authenticode_sha1: "b".repeat(40),
                }],
                ..Default::default()
            },
        )]);
        let at = Utc::now();
        assert!(update_traces(&dir, &sys, &installed, at).is_empty());
        let t = read_traces(&dir).remove(&APP).unwrap();
        assert!(t.hashed && t.files.len() == 1 && t.later().is_empty());

        std::fs::write(folder.join("plugin.dll"), program(2)).unwrap();
        // Looked through again only after a while.
        update_traces(&dir, &sys, &installed, at);
        assert!(read_traces(&dir)[&APP].later().is_empty() && deviations(&dir).is_empty());
        let next = at + chrono::Duration::minutes(LOOK_MINUTES);
        update_traces(&dir, &sys, &installed, next);
        let t = read_traces(&dir).remove(&APP).unwrap();
        assert_eq!((t.files.len(), t.later().len()), (1, 1));
        assert_eq!(deviations(&dir).len(), 1);

        // Something else updated the app: every program in its folder is named.
        update_traces(&dir, &sys, &BTreeMap::new(), next);
        let none = BTreeMap::new();
        let traces = BTreeMap::from([(APP, t)]);
        assert!(update_former(&dir, &sys, &installed, &traces, &none, next).is_empty());
        let f = former(&dir);
        assert!(f[0].complete && f[0].now.len() == 2 && f[0].files.len() == 1);
        // Its next update needs the same helper libraries.
        let known = Origins::load(
            &dir,
            Platform::Windows,
            &MergedPolicy {
                settings: vec![],
                overridden: vec![],
            },
        );
        assert_eq!(known.helpers[&APP].len(), 1);
        // Installed by the agent again: what the installer left alone and wasn't the app's before
        // stays unapproved.
        std::fs::write(folder.join("same.dll"), program(3)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut again = installed.clone();
        again.get_mut(&APP).unwrap().started = Some(Utc::now());
        std::thread::sleep(std::time::Duration::from_millis(50));
        std::fs::write(folder.join("new.exe"), program(4)).unwrap();
        std::fs::write(folder.join("same.dll"), program(3)).unwrap();
        update_traces(&dir, &sys, &again, next);
        let t = read_traces(&dir).remove(&APP).unwrap();
        let late: Vec<&str> = t.later().iter().map(|f| f.path.as_str()).collect();
        assert!(t.files.len() == 3 && late.len() == 1, "{t:?}");
        assert!(late[0].ends_with("plugin.dll"));
        // No longer former.
        update_former(&dir, &sys, &none, &BTreeMap::new(), &again, next);
        assert!(former(&dir).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn windows_origin_is_the_apps_own_folder_or_its_package() {
        let mut npp = Installed {
            app_id: APP,
            format: "exe".into(),
            version: Some("8.7".into()),
            display_names: vec!["Notepad++".into()],
            display_prefix: true,
            folders: vec![r"C:\Program Files\Notepad++".into()],
            ..Default::default()
        };
        let mut o = Origins {
            platform: Some(Platform::Windows),
            apps: vec![npp.clone()],
            packages: vec![(r"C:\ProgramData\MyDM\content\aa.exe".into(), APP)],
            ..Default::default()
        };
        let at = |path: &str| ProgramIdentity {
            path: Some(path.into()),
            product: Some("Notepad++".into()),
            ..Default::default()
        };
        for p in [
            r"c:\program files\notepad++\notepad++.exe",
            r"C:\Program Files\Notepad++\updater\gup.exe",
            r"c:\programdata\mydm\content\AA.exe",
        ] {
            assert_eq!(o.of(&at(p)).unwrap().app_id, Some(APP), "{p}");
        }
        for p in [
            r"C:\Users\a\Downloads\notepad++.exe",
            r"C:\Program Files\Notepad++ portable\notepad++.exe",
        ] {
            assert_eq!(channel(o.of(&at(p))), Some(InstallChannel::Other), "{p}");
        }
        assert_eq!(o.places(APP).0, npp.folders);
        assert_eq!(o.places(Uuid::from_u128(8)), (vec![], vec![]));
        // Folder unknown: a program of that name has no origin instead of a wrong one.
        npp.folders.clear();
        o.apps = vec![npp];
        assert_eq!(o.of(&at(r"D:\Tools\notepad++.exe")), None);
    }

    #[test]
    fn only_an_apps_own_folder_below_program_files_counts() {
        assert_eq!(
            app_folder("\"C:\\Program Files\\7-Zip\\\""),
            Some(r"C:\Program Files\7-Zip".into())
        );
        assert!(app_folder(r"C:\Program Files (x86)\Vendor\App").is_some());
        for bad in [
            r"C:\Program Files",
            r"C:\Program Files\",
            r"C:\Program Files (x86)\",
            r"C:\Program Files\Common Files\Vendor",
            r"C:\Program Files\WindowsApps\x",
            r"C:\Program Files\MyDM",
            r"C:\Program Files\App\..\..\Users",
            r"C:\Program Files\App\*",
            r"C:\Program Files\App.\x",
            r"C:\Users\a\AppData\Local\App",
            r"C:\Windows\System32",
            r"D:\App",
            "",
        ] {
            assert_eq!(app_folder(bad), None, "{bad}");
        }
    }

    #[test]
    fn folders_come_from_the_entry_of_that_version() {
        let a = Installed {
            app_id: APP,
            format: "exe".into(),
            version: Some("2.0".into()),
            display_names: vec!["Tool".into()],
            ..Default::default()
        };
        let e = |name: &str, version: &str, icon: &str| UninstallEntry {
            name: name.into(),
            version: Some(version.into()),
            display_icon: Some(icon.into()),
            ..Default::default()
        };
        let got = folders(
            &a,
            &[
                e("Tool", "1.0", r"C:\Program Files\Old\tool.exe"),
                e("Tool Extra", "2.0", r"C:\Program Files\Extra\x.exe"),
                e("Tool", "2.0", "\"C:\\Program Files\\Tool\\tool.exe\",0"),
            ],
        );
        assert_eq!(got, vec![r"C:\Program Files\Tool".to_string()]);
        assert_eq!(
            common_folders(&[
                r"C:\Program Files\A\bin\a.exe".into(),
                r"C:\Program Files\A\a.exe".into(),
                r"C:\Program Files\Common Files\V\b.exe".into(),
                r"C:\Program Files\B\readme.txt".into(),
            ]),
            vec![r"C:\Program Files\A".to_string()]
        );
        assert_eq!(
            packed_code("{12345678-9ABC-DEF0-1234-56789ABCDEF0}").unwrap(),
            "87654321CBA90FED21436587A9CBED0F"
        );
    }

    #[test]
    fn a_record_holds_for_the_version_it_was_made_for() {
        let prev = json!({"origin": htop(), "installed_by_agent": false});
        assert_eq!(
            carried(Some(&prev), Some("3.3.0-4"), None)["app_id"],
            json!(APP)
        );
        assert!(carried(Some(&prev), Some("3.4"), None).is_null());
        assert!(carried(Some(&prev), None, None).is_null());
        // A record of an older agent: only what that agent installed itself.
        let old = json!({"installed_by_agent": true, "installed_version": "3.3.0-4"});
        assert_eq!(
            carried(Some(&old), Some("3.3.0-4"), Some(htop()))["app_id"],
            json!(APP)
        );
        let theirs = json!({"installed_by_agent": false, "installed_version": "3.3.0-4"});
        assert!(carried(Some(&theirs), Some("3.3.0-4"), Some(htop())).is_null());
    }

    #[test]
    fn the_app_list_names_the_catalog_app() {
        let dir = std::env::temp_dir().join(format!("mdm-origin-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let all: BTreeMap<Uuid, Installed> = [(APP, htop())].into();
        std::fs::write(dir.join(FILE), serde_json::to_vec(&all).unwrap()).unwrap();
        let mut s: BTreeMap<String, Value> = [(
            mdm_core::inventory::APPS_SECTION.to_string(),
            json!([{"app_key": "deb:htop", "name": "htop", "version": "3.3.0-4"},
                   {"app_key": "deb:vim", "name": "vim", "version": "9"}]),
        )]
        .into();
        annotate(&mut s, &dir);
        std::fs::remove_dir_all(&dir).unwrap();
        let apps = &s[mdm_core::inventory::APPS_SECTION];
        assert_eq!(apps[0]["origin"], json!({"channel": "mdm", "app_id": APP}));
        assert!(apps[1].get("origin").is_none());
    }
}
