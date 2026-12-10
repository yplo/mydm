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
//! - Windows: it lies in the folder the app was installed to (registry). Only folders of its own
//!   below Program Files count, where standard users can't write; an administrator could add
//!   files. Or the app's installer wrote it, wherever it lies, and it is unchanged since: its
//!   hash is in the install's trace (crate::install_trace, `app-traces.json`).
//!
//! Anything unclear has no origin ("not reported"), and app control falls back to the signer.

use crate::install_trace::Traced;
use crate::sys::Sys;
use chrono::{DateTime, Utc};
use mdm_core::app_control::{InstallChannel, Origin, ProgramIdentity};
use mdm_core::policy::MergedPolicy;
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use uuid::Uuid;

pub const FILE: &str = "app-origins.json";
/// The programs each app's install wrote; its own file, since an app can have thousands.
pub const TRACES: &str = "app-traces.json";

/// One install's trace: for that version and package only.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AppTrace {
    pub version: Option<String>,
    pub sha256: Option<String>,
    pub files: Vec<Traced>,
}

/// One app this agent installed (or upgraded) from the content store.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Installed {
    pub app_id: Uuid,
    /// msi, exe, deb, rpm, apk, pkg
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
}

impl Installed {
    fn named(&self, name: &str) -> bool {
        let name = name.trim().to_lowercase();
        self.display_names.iter().any(|d| {
            let d = d.trim().to_lowercase();
            name == d
                || (self.display_prefix
                    && name
                        .strip_prefix(&d)
                        .is_some_and(|r| r.starts_with([' ', '(', '[', '-'])))
        })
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
        for m in &merged.settings {
            let v = &m.setting.value;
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
        Origins {
            platform: Some(platform),
            apps: read(dir).into_values().collect(),
            packages,
            traces: read_traces(dir)
                .into_iter()
                .map(|(id, t)| (id, t.files))
                .collect(),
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
                    return mdm(app);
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
    /// and its cached packages.
    pub fn places(&self, app: Uuid) -> (Vec<String>, Vec<String>) {
        (
            self.apps
                .iter()
                .filter(|a| a.app_id == app)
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
fn update_traces(dir: &Path, now: &BTreeMap<Uuid, Installed>) -> Vec<String> {
    let before = read_traces(dir);
    let mut out = BTreeMap::new();
    for (id, a) in now {
        if let Some(files) = a.sha256.as_deref().and_then(crate::install_trace::take) {
            out.insert(
                *id,
                AppTrace {
                    version: a.version.clone(),
                    sha256: a.sha256.clone(),
                    files,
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
        if let Ok(o) = serde_json::from_value::<Installed>(rec["origin"].clone()) {
            now.insert(o.app_id, o);
        }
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
    let mut problems = update_traces(dir, &now);
    if now != before {
        problems.extend(save(dir, FILE, &now));
    }
    problems
}

/// What this agent installed, each with the programs its installer wrote (Windows).
pub fn installs(dir: &Path) -> BTreeMap<Uuid, (Installed, Vec<Traced>)> {
    let mut traces = read_traces(dir);
    read(dir)
        .into_iter()
        .map(|(id, a)| {
            let files = traces.remove(&id).map(|t| t.files).unwrap_or_default();
            (id, (a, files))
        })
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
                    "msi" if o.product_code.is_some() => o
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
    }

    #[test]
    fn a_trace_belongs_to_one_install() {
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
        assert!(update_traces(&dir, &app(None, pkg)).is_empty());
        assert!(update_traces(&dir, &app(Some("1.0"), pkg)).is_empty());
        assert_eq!(read_traces(&dir)[&APP].files, files);
        // Another version of it, or another package: what the trace says no longer holds.
        for other in [
            app(Some("2.0"), pkg),
            app(Some("1.0"), "x"),
            BTreeMap::new(),
        ] {
            assert!(update_traces(&dir, &app(Some("1.0"), pkg)).is_empty());
            crate::install_trace::put(pkg, files.clone());
            update_traces(&dir, &app(Some("1.0"), pkg));
            update_traces(&dir, &other);
            assert!(read_traces(&dir).is_empty(), "{other:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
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
