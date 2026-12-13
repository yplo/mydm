// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Where the apps on this device came from (inventory section `app_provenance`,
//! docs/design/app-provenance-tracing.md).
//!
//! At the end of each round the agent compares the installed apps, and the places that give a
//! program lasting power (services, scheduled tasks, sudoers, trusted roots, …), with what it saw
//! the round before. A new or updated app gets a [`Trace`] with the changes of that round. Nothing
//! is guessed: what the system doesn't say stays absent. Everything is read, never changed, and
//! the snapshot of the sensitive places stays on the device.

use crate::app_origin::{AppTrace, Former, Installed};
use crate::install_trace::Traced;
use crate::sys::Sys;
use chrono::{DateTime, Utc};
use mdm_core::policy::MergedPolicy;
use mdm_core::provenance::{
    Channel, FileScan, FirstInstall, Installer, Places, PolicySource, Program, Signed, Signer,
    Touched, Trace, Update, MAX_CHANGES, MAX_PROGRAMS, MAX_TRACES, MAX_UPDATES,
};
use mdm_core::secrets::sha256_hex;
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const FILE: &str = "app-provenance.json";

/// Area and item of a sensitive place.
type Place = (String, String);

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Held {
    /// Version per app at the last look; `None`: the agent hasn't looked yet.
    apps: Option<BTreeMap<String, Option<String>>>,
    traces: BTreeMap<String, Trace>,
    /// Sensitive places with a hash of their content.
    #[serde(with = "places")]
    places: BTreeMap<Place, String>,
    /// Changes of the last look that no install explained: an installer may have been half way.
    unexplained: Vec<Touched>,
    /// Windows: the last trace of apps the agent installed whose entry is gone while their folder
    /// is still there. Some updaters write a new entry for each version, and not at once.
    #[serde(default)]
    lost: BTreeMap<uuid::Uuid, Trace>,
    /// Who signed the version before the last update, until the new one's signers are known.
    #[serde(default)]
    signers: BTreeMap<String, BTreeSet<String>>,
}

/// JSON has no tuple keys.
mod places {
    use super::Place;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S: Serializer>(m: &BTreeMap<Place, String>, s: S) -> Result<S::Ok, S::Error> {
        m.iter().collect::<Vec<_>>().serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<Place, String>, D::Error> {
        Ok(Vec::<(Place, String)>::deserialize(d)?
            .into_iter()
            .collect())
    }
}

fn read(dir: &Path) -> Held {
    std::fs::read(dir.join(FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Looks at the installed apps and the sensitive places; run at the end of a round.
pub fn observe(
    dir: &Path,
    sys: &dyn Sys,
    merged: &MergedPolicy,
    now: DateTime<Utc>,
) -> Vec<String> {
    let mut sections = BTreeMap::from([(
        mdm_core::inventory::APPS_SECTION.to_string(),
        Value::Array(crate::inventory::apps(sys)),
    )]);
    crate::app_origin::annotate(&mut sections, dir);
    let apps = match sections.remove(mdm_core::inventory::APPS_SECTION) {
        Some(Value::Array(a)) => a,
        _ => vec![],
    };
    let held = read(dir);
    let mut next = look(held.clone(), sys, &apps, sensitive_places(sys), now);
    own_installs(&mut next, sys, &crate::app_origin::installs(dir), merged);
    let former = crate::app_origin::former(dir);
    updated_since(&mut next, &former);
    follow(&held, &mut next, &former, sys.platform(), now);
    if next == held {
        return vec![];
    }
    let write = || -> std::io::Result<()> {
        let tmp = dir.join(format!("{FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec(&next)?)?;
        std::fs::rename(&tmp, dir.join(FILE))
    };
    match write() {
        Ok(()) => vec![],
        Err(e) => vec![format!("app provenance not saved: {e}")],
    }
}

/// The inventory section, once the agent has looked.
pub fn section(dir: &Path) -> Option<Value> {
    let held = read(dir);
    held.apps?;
    let mut traces: Vec<Trace> = held.traces.into_values().collect();
    // Installs the agent saw come first, then its own, then the newest.
    traces.sort_by_key(|t| {
        (
            t.touched.is_none(),
            t.channel != Channel::Mdm,
            std::cmp::Reverse(t.installed_at),
            t.app_key.clone(),
        )
    });
    traces.truncate(MAX_TRACES);
    // The server refuses a section above its limit: the last ones go without their lists.
    let mut room = mdm_core::inventory::MAX_SECTION_BYTES * 3 / 4;
    for t in &mut traces {
        let size = serde_json::to_vec(t).map_or(0, |b| b.len());
        if size > room {
            t.programs = None;
            t.programs_total = None;
            t.touched = None;
        } else {
            room -= size;
        }
    }
    traces.sort_by(|a, b| a.app_key.cmp(&b.app_key));
    Some(json!({ "apps": traces }))
}

/// The way of what this agent installed: policy version, package and programs.
fn own_installs(
    held: &mut Held,
    sys: &dyn Sys,
    installs: &BTreeMap<uuid::Uuid, (Installed, AppTrace)>,
    merged: &MergedPolicy,
) {
    for t in held.traces.values_mut() {
        let Some((id, (a, trace))) = t
            .app_id
            .filter(|_| t.channel == Channel::Mdm)
            .and_then(|id| installs.get_key_value(&id))
        else {
            continue;
        };
        if t.version != a.version {
            continue;
        }
        t.installed_at = a.at.or(t.installed_at);
        let installer = t.installer.get_or_insert_with(Installer::default);
        if installer.sha256 != a.sha256 {
            *installer = Installer {
                sha256: a.sha256.clone(),
                ..Default::default()
            };
        }
        // The version that brought this package. Later versions of the policy carry the same
        // package too, so the first one found stays.
        if t.policy.is_none() {
            t.policy = a.sha256.as_deref().and_then(|sha| {
                merged
                    .settings
                    .iter()
                    .find(|s| {
                        crate::app_origin::catalog_app(&s.setting.value) == Some(*id)
                            && names(&s.setting.value, sha)
                    })
                    .map(|s| PolicySource {
                        policy_id: s.policy_id,
                        version: s.policy_version,
                        setting: s.setting.setting_type.clone(),
                    })
            });
        }
        let files = &trace.files;
        if sys.platform() == Platform::Windows {
            let outside = |f: &&Traced| !a.folders.iter().any(|d| below(&f.path, d));
            t.places = Some(Places {
                folders: a.folders.clone(),
                hashed: trace.hashed,
                files: files.iter().filter(outside).count() as u32,
            });
        }
        if !files.is_empty() {
            // What came later first: it is what somebody has to decide about.
            let later = programs(
                trace
                    .later_found()
                    .into_iter()
                    .map(|f| (&f.file, f.scan.clone()))
                    .collect(),
                true,
                &trace.signed,
            );
            let replaced: BTreeSet<String> = later.iter().map(|p| p.path.to_lowercase()).collect();
            let own = files
                .iter()
                .filter(|f| !replaced.contains(&f.path.to_lowercase()));
            let all = later.into_iter().chain(programs(
                own.map(|f| (f, None)).collect(),
                false,
                &trace.signed,
            ));
            set_programs(t, all.collect());
        } else if t.programs.is_none() && sys.platform() == Platform::Linux {
            let list = package_programs(sys, &t.app_key);
            set_programs(t, list);
        }
    }
}

/// Windows: an app the agent installed and something else updated is named with every program in
/// its folders, so that a list can learn the new version as a whole.
fn updated_since(held: &mut Held, former: &[Former]) {
    for t in held
        .traces
        .values_mut()
        .filter(|t| t.channel != Channel::Mdm && t.app_key.starts_with("win:"))
    {
        if let Some(f) = former
            .iter()
            .find(|f| f.complete && !f.now.is_empty() && f.app.is(&t.app_key, &t.name))
        {
            set_programs(
                t,
                programs(
                    f.now.iter().map(|x| (&x.file, x.scan.clone())).collect(),
                    false,
                    &f.signed,
                ),
            );
        }
    }
}

fn signers(t: &Trace) -> BTreeSet<String> {
    let by_file = t
        .programs
        .iter()
        .flatten()
        .filter_map(|p| p.signed.as_ref()?.publisher.clone());
    let app = match &t.app_signer {
        Some(Signer::By(s)) => Some(s.clone()),
        _ => None,
    };
    by_file.chain(app).collect()
}

/// Whether the trace says anything about who signed the app, also "nobody".
fn signers_known(t: &Trace) -> bool {
    t.app_signer.is_some() || t.programs.iter().flatten().any(|p| p.signed.is_some())
}

/// Keeps an app's way when something else than MyDM updates it: what the agent installed, and each
/// update since with the signers before and after.
fn follow(old: &Held, next: &mut Held, former: &[Former], platform: Platform, now: DateTime<Utc>) {
    let ours = |t: &Trace| (t.channel == Channel::Mdm && t.app_id.is_some()) || t.first.is_some();
    for (k, t) in &old.traces {
        if let Some(id) = t.catalog_app().filter(|_| ours(t)) {
            if !next.traces.contains_key(k) {
                next.lost.insert(id, t.clone());
            }
        }
    }
    let Held {
        traces,
        lost,
        signers: before,
        ..
    } = next;
    lost.retain(|id, _| former.iter().any(|f| f.app.app_id == *id));
    before.retain(|k, _| traces.contains_key(k));
    for (k, t) in traces.iter_mut() {
        if t.channel == Channel::Mdm {
            before.remove(k);
            if let Some(id) = t.app_id {
                lost.remove(&id);
            }
            continue;
        }
        let same_entry = old.traces.get(k);
        let mut moved = || {
            let f = former.iter().find(|f| f.app.is(k, &t.name))?;
            lost.remove(&f.app.app_id)
        };
        let prev = match same_entry {
            Some(p) if p.version == t.version && p.channel == t.channel => None,
            Some(p) => Some(p.clone()),
            None => moved(),
        };
        // Other Linux packages are updated by the system all the time.
        if let Some(p) = prev.filter(|p| ours(p) || platform == Platform::Windows) {
            t.first = p.first.clone().or_else(|| {
                let app_id = p.app_id.filter(|_| p.channel == Channel::Mdm)?;
                Some(FirstInstall {
                    app_id,
                    version: p.version.clone(),
                    at: p.installed_at,
                    sha256: p.installer.as_ref().and_then(|i| i.sha256.clone()),
                    policy: p.policy.clone(),
                })
            });
            t.updates = p.updates.clone();
            // An entry that is only half written names no version.
            let from = p
                .version
                .clone()
                .or_else(|| t.updates.last().map(|u| u.to.clone()))
                .or_else(|| t.first.as_ref()?.version.clone());
            match &t.version {
                Some(to) if from.as_ref() != Some(to) => {
                    t.updates.push(Update {
                        from,
                        to: to.clone(),
                        at: now,
                        same_signer: None,
                        signers: vec![],
                    });
                    let n = t.updates.len().saturating_sub(MAX_UPDATES);
                    t.updates.drain(..n);
                    if !before.contains_key(k) || signers_known(&p) {
                        before.insert(k.clone(), signers(&p));
                    }
                }
                _ if signers_known(&p) => {
                    before.insert(k.clone(), signers(&p));
                }
                _ => {}
            }
        }
        let known = signers_known(t);
        let new = signers(t);
        if let Some(u) = t
            .updates
            .last_mut()
            .filter(|u| u.same_signer.is_none() && known)
        {
            if let Some(was) = before.remove(k) {
                // Nothing known of the version before: the new signers alone.
                u.same_signer = (!was.is_empty()).then(|| !new.is_empty() && new.is_subset(&was));
                u.signers = new.into_iter().take(20).collect();
            }
        }
    }
}

/// Programs a person starts before the libraries, each by path.
fn programs(
    mut files: Vec<(&Traced, Option<FileScan>)>,
    later: bool,
    signed: &BTreeMap<String, Signed>,
) -> Vec<Program> {
    files.sort_by_key(|(f, _)| {
        let p = f.path.to_lowercase();
        (!(p.ends_with(".exe") || p.ends_with(".com")), p)
    });
    files
        .into_iter()
        .map(|(f, scan)| Program {
            path: f.path.clone(),
            sha256: Some(f.sha256.clone()),
            scan,
            later,
            signed: signed.get(&f.sha256).cloned(),
        })
        .collect()
}

/// Whether a Windows path lies in a folder, as app control compares them.
fn below(path: &str, folder: &str) -> bool {
    let l = |p: &str| p.replace('/', "\\").to_lowercase();
    l(path).starts_with(&format!("{}\\", l(folder)))
}

fn set_programs(t: &mut Trace, mut list: Vec<Program>) {
    t.programs_total = (list.len() > MAX_PROGRAMS).then_some(list.len() as u32);
    list.truncate(MAX_PROGRAMS);
    t.programs = Some(list);
}

/// Whether a text with this value is anywhere in the setting.
fn names(v: &Value, what: &str) -> bool {
    match v {
        Value::String(s) => s.eq_ignore_ascii_case(what),
        Value::Array(a) => a.iter().any(|v| names(v, what)),
        Value::Object(o) => o.values().any(|v| names(v, what)),
        _ => false,
    }
}

/// The commands of an installed package.
fn package_programs(sys: &dyn Sys, key: &str) -> Vec<Program> {
    let out = match key.split_once(':') {
        Some(("deb", n)) => sys.run("dpkg-query", &["-L", n]),
        Some(("rpm", n)) => sys.run("rpm", &["-ql", "--", n]),
        _ => return vec![],
    };
    let Some(o) = out.ok().filter(|o| o.ok()) else {
        return vec![];
    };
    const FOLDERS: &[&str] = &["bin", "sbin", "games"];
    let mut list: Vec<&str> = o
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| {
            let mut parts = l.rsplit('/');
            parts.next().is_some_and(|n| !n.is_empty())
                && parts.next().is_some_and(|d| FOLDERS.contains(&d))
        })
        .collect();
    list.sort();
    list.iter()
        .filter_map(|p| {
            // A folder can't be read.
            let b = sys.read(Path::new(p)).ok().flatten()?;
            Some(Program {
                path: p.to_string(),
                sha256: Some(sha256_hex(&b)),
                later: false,
                scan: None,
                signed: None,
            })
        })
        .collect()
}

fn look(
    mut held: Held,
    sys: &dyn Sys,
    apps: &[Value],
    places: BTreeMap<Place, String>,
    now: DateTime<Utc>,
) -> Held {
    // A package manager that is busy or fails answers with nothing: not "everything was removed".
    if apps.is_empty() {
        return held;
    }
    let text = |a: &Value, f: &str| a[f].as_str().map(String::from);
    let installed: BTreeMap<String, &Value> = apps
        .iter()
        .filter_map(|a| Some((text(a, "app_key")?, a)))
        .collect();
    let versions: BTreeMap<String, Option<String>> = installed
        .iter()
        .map(|(k, a)| (k.clone(), text(a, "version")))
        .collect();
    let first = held.apps.is_none();
    let before = held.apps.take().unwrap_or_default();
    let fresh: BTreeSet<String> = versions
        .iter()
        .filter(|(k, v)| before.get(*k) != Some(*v))
        .map(|(k, _)| k.clone())
        .collect();

    let changes = if first {
        vec![]
    } else {
        changed(&held.places, &places)
    };
    held.places = places;
    held.traces.retain(|k, _| versions.contains_key(k));
    held.apps = Some(versions);
    if fresh.is_empty() {
        held.unexplained = changes;
        return held;
    }

    let facts = facts(sys, &fresh, first);
    let mut touched = BTreeMap::new();
    if !first {
        let mut all = std::mem::take(&mut held.unexplained);
        all.extend(changes);
        touched = attribute(sys, all, &fresh);
    }
    for key in fresh {
        let app = installed[&key];
        let mut t = facts.get(&key).cloned().unwrap_or_default();
        // An update somebody's updater made says nothing new about where the app came from.
        if let Some(old) = held
            .traces
            .get(&key)
            .filter(|_| t.channel == Channel::Unknown)
        {
            t.channel = match old.channel {
                // Not ours any more: the version isn't the one the agent installed.
                Channel::Mdm => Channel::Unknown,
                c => c,
            };
        }
        if !first && sys.platform() == Platform::Windows && t.channel == Channel::Unknown {
            t.channel = Channel::UserInstaller;
        }
        if app["origin"]["channel"] == "mdm" {
            t.channel = Channel::Mdm;
            t.app_id = app["origin"]["app_id"]
                .as_str()
                .and_then(|i| i.parse().ok());
            // The package came from the content store, whatever the system noted of the file.
            t.origin = None;
            t.by = None;
        }
        t.name = text(app, "name").unwrap_or_default();
        t.version = text(app, "version");
        if !first {
            t.installed_at = t.installed_at.or(Some(now));
            t.touched = Some(touched.remove(&key).unwrap_or_default());
        }
        t.app_key = key.clone();
        // The system's own packages: nothing known about them, nothing to say.
        if !first || t.channel != Channel::Unknown || t.app_signer.is_some() {
            held.traces.insert(key, t);
        }
    }
    held
}

fn changed(old: &BTreeMap<Place, String>, new: &BTreeMap<Place, String>) -> Vec<Touched> {
    let t = |(area, item): &Place, change: &str| Touched {
        area: area.clone(),
        item: item.clone(),
        change: change.into(),
    };
    let mut out: Vec<Touched> = new
        .iter()
        .filter_map(|(p, h)| match old.get(p) {
            None => Some(t(p, "added")),
            Some(o) if o != h => Some(t(p, "changed")),
            _ => None,
        })
        .collect();
    out.extend(
        old.keys()
            .filter(|p| !new.contains_key(*p))
            .map(|p| t(p, "removed")),
    );
    out
}

/// Which install made which change: the package that owns the file, else every install of the
/// same time.
fn attribute(
    sys: &dyn Sys,
    changes: Vec<Touched>,
    fresh: &BTreeSet<String>,
) -> BTreeMap<String, Vec<Touched>> {
    let mut out: BTreeMap<String, Vec<Touched>> = BTreeMap::new();
    for c in changes {
        match owner(sys, &c.item) {
            Some(o) if fresh.contains(&o) => out.entry(o).or_default().push(c),
            // A package that was there before: not this install's doing.
            Some(_) => {}
            None => {
                for k in fresh {
                    out.entry(k.clone()).or_default().push(c.clone());
                }
            }
        }
    }
    for v in out.values_mut() {
        v.sort();
        v.dedup();
        v.truncate(MAX_CHANGES);
    }
    out
}

/// The app key of the package a file belongs to (Linux).
fn owner(sys: &dyn Sys, path: &str) -> Option<String> {
    if sys.platform() != Platform::Linux || !path.starts_with('/') {
        return None;
    }
    // dpkg lists files of merged-/usr systems under either name.
    let other = path.strip_prefix("/usr").filter(|p| p.starts_with("/lib"));
    for p in std::iter::once(path).chain(other) {
        if let Some(name) = sys
            .run("dpkg-query", &["-S", p])
            .ok()
            .filter(|o| o.ok())
            .and_then(|o| dpkg_owner(&o.stdout))
        {
            return Some(format!("deb:{name}"));
        }
    }
    let o = sys
        .run("rpm", &["-qf", "--qf", "%{NAME}\n", path])
        .ok()
        .filter(|o| o.ok())?;
    let name = o.stdout.lines().next()?.trim();
    (!name.is_empty()).then(|| format!("rpm:{name}"))
}

/// `openssh-server:amd64, other: /etc/…` from `dpkg-query -S`.
fn dpkg_owner(text: &str) -> Option<String> {
    let line = text.lines().find(|l| !l.starts_with("diversion "))?;
    let first = line.split(": ").next()?.split(',').next()?;
    let name = first.split(':').next()?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// What the system's own records say about these apps.
fn facts(sys: &dyn Sys, fresh: &BTreeSet<String>, first: bool) -> BTreeMap<String, Trace> {
    let names = |kind: &str| -> Vec<String> {
        fresh
            .iter()
            .filter_map(|k| k.strip_prefix(kind).map(String::from))
            .collect()
    };
    match sys.platform() {
        Platform::Linux => {
            let mut out = debian(sys, names("deb:"), first);
            out.extend(rpm(sys, names("rpm:"), first));
            out
        }
        #[cfg(windows)]
        Platform::Windows => windows::facts(fresh, first),
        _ => BTreeMap::new(),
    }
}

// =============================================================================================
// Debian, Ubuntu
// =============================================================================================

const C: &[(&str, &str)] = &[("LC_ALL", "C")];

fn debian(sys: &dyn Sys, mut names: Vec<String>, first: bool) -> BTreeMap<String, Trace> {
    if first {
        // The hundreds of packages of the system itself say nothing about an app.
        let manual: BTreeSet<String> = sys
            .run_env("apt-mark", &["showmanual"], C)
            .ok()
            .filter(|o| o.ok())
            .map(|o| o.stdout.lines().map(package_name).collect())
            .unwrap_or_default();
        names.retain(|n| manual.contains(n));
    }
    let mut out = BTreeMap::new();
    if names.is_empty() {
        return out;
    }
    let runs = sys
        .read_string(Path::new("/var/log/apt/history.log"))
        .ok()
        .flatten()
        .map(|t| apt_history(&t))
        .unwrap_or_default();
    for chunk in names.chunks(200) {
        let mut args = vec!["policy", "--"];
        args.extend(chunk.iter().map(String::as_str));
        let Some(o) = sys.run_env("apt-cache", &args, C).ok().filter(|o| o.ok()) else {
            continue;
        };
        for (name, found) in apt_policy(&o.stdout) {
            let run = runs
                .iter()
                .rev()
                .find(|r| r.packages.contains(&(name.clone(), found.version.clone())));
            let mut t = Trace {
                by: run.and_then(|r| r.by.clone()),
                ..Default::default()
            };
            match found.host {
                Some(h) => {
                    t.channel = Channel::PackageRepo;
                    t.origin = Some(h);
                }
                // A version no repository has (any more). Just installed, it came from a file;
                // an older one may have been replaced in its repository since.
                None if !first => t.channel = Channel::LocalPackage,
                None => {}
            }
            out.insert(format!("deb:{name}"), t);
        }
    }
    out
}

/// `htop:amd64` without the architecture.
fn package_name(s: &str) -> String {
    s.trim().split(':').next().unwrap_or_default().to_string()
}

#[derive(Debug, Default, PartialEq)]
struct Policy {
    version: String,
    /// Host of the repository that has the installed version.
    host: Option<String>,
}

/// `apt-cache policy`: the installed version of each package and where it can be had.
fn apt_policy(text: &str) -> BTreeMap<String, Policy> {
    let mut out: BTreeMap<String, Policy> = BTreeMap::new();
    let (mut name, mut in_installed) = (None::<String>, false);
    for line in text.lines() {
        if !line.starts_with(' ') {
            name = line.strip_suffix(':').map(package_name);
            in_installed = false;
            continue;
        }
        let Some(n) = &name else { continue };
        if let Some(v) = line.strip_prefix(" *** ") {
            in_installed = true;
            let version = v.split_whitespace().next().unwrap_or_default().to_string();
            out.insert(
                n.clone(),
                Policy {
                    version,
                    host: None,
                },
            );
        } else if line.starts_with("        ") {
            if let (true, Some(p)) = (in_installed, out.get_mut(n)) {
                let from = line.split_whitespace().nth(1).unwrap_or_default();
                if p.host.is_none() && !from.starts_with('/') {
                    p.host = repository(from);
                }
            }
        } else {
            in_installed = false;
        }
    }
    out
}

/// A repository's host, never its path or credentials.
fn repository(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url).ok()?;
    Some(match u.host_str() {
        Some(h) if !h.is_empty() => h.to_lowercase(),
        _ => u.scheme().to_string(),
    })
}

#[derive(Debug, Default, PartialEq)]
struct AptRun {
    by: Option<String>,
    /// Package and version.
    packages: Vec<(String, String)>,
}

/// apt's history: one block per run.
fn apt_history(text: &str) -> Vec<AptRun> {
    text.split("\n\n")
        .filter_map(|block| {
            let mut run = AptRun::default();
            for line in block.lines() {
                let Some((field, value)) = line.split_once(": ") else {
                    continue;
                };
                match field {
                    // "lab (1000)"
                    "Requested-By" => {
                        run.by = value.split(" (").next().map(|s| s.trim().to_string());
                    }
                    "Install" | "Upgrade" | "Reinstall" | "Downgrade" => {
                        for p in value.split("), ") {
                            let Some((name, versions)) = p.split_once(" (") else {
                                continue;
                            };
                            // "(new)", "(new, automatic)" or "(old, new)"
                            let v: Vec<&str> = versions
                                .trim_end_matches(')')
                                .split(", ")
                                .filter(|v| *v != "automatic")
                                .collect();
                            if let Some(v) = v.last() {
                                run.packages.push((package_name(name), v.to_string()));
                            }
                        }
                    }
                    _ => {}
                }
            }
            (!run.packages.is_empty()).then_some(run)
        })
        .collect()
}

// =============================================================================================
// Red Hat family, SUSE
// =============================================================================================

const RPM_QUERY: &str =
    "%{NAME}\t%{INSTALLTIME}\t%{RSAHEADER:pgpsig}\t%{DSAHEADER:pgpsig}\t%{SIGPGP:pgpsig}\n";

fn rpm(sys: &dyn Sys, names: Vec<String>, first: bool) -> BTreeMap<String, Trace> {
    let mut out = BTreeMap::new();
    if names.is_empty() {
        return out;
    }
    let wanted: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    let packages = sys
        .run_env("rpm", &["-qa", "--qf", RPM_QUERY], C)
        .ok()
        .filter(|o| o.ok())
        .map(|o| rpm_packages(&o.stdout))
        .unwrap_or_default();
    // dnf 5 writes no line ends of its own, dnf 4 adds one more.
    let repos = sys
        .run_env(
            "dnf",
            &[
                "-q",
                "-C",
                "repoquery",
                "--installed",
                "--qf",
                "%{name}\t%{from_repo}\n",
            ],
            C,
        )
        .ok()
        .filter(|o| o.ok())
        .map(|o| rpm_repos(&o.stdout))
        .unwrap_or_default();
    // rpm versions that keep signatures elsewhere show none at all: then nobody is "unsigned".
    let signatures_shown = packages.values().any(|p| p.key.is_some());
    for (name, p) in &packages {
        if !wanted.contains(name.as_str()) {
            continue;
        }
        let mut t = Trace {
            installed_at: p.installed_at,
            app_signer: match &p.key {
                Some(k) => Some(Signer::By(k.clone())),
                None if signatures_shown => Some(Signer::Unsigned),
                None => None,
            },
            ..Default::default()
        };
        match repos.get(name).map(String::as_str) {
            Some("@commandline" | "commandline") => t.channel = Channel::LocalPackage,
            // The installer's own name for what came with the system.
            Some("anaconda" | "@System" | "<unknown>") => {}
            Some(r) => {
                t.channel = Channel::PackageRepo;
                t.origin = Some(r.trim_start_matches('@').to_string());
            }
            // Installed with rpm itself: dnf knows the others.
            None if !first && !repos.is_empty() => t.channel = Channel::LocalPackage,
            None => {}
        }
        out.insert(format!("rpm:{name}"), t);
    }
    out
}

#[derive(Debug, Default, PartialEq)]
struct RpmPackage {
    installed_at: Option<DateTime<Utc>>,
    /// Key ID of the signature.
    key: Option<String>,
}

fn rpm_packages(text: &str) -> BTreeMap<String, RpmPackage> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let name = f.next()?.trim().to_string();
            // The public keys in rpm's database are no packages.
            if name.is_empty() || name == "gpg-pubkey" {
                return None;
            }
            let at = f.next()?.trim().parse().ok();
            let key = f.find_map(|s| {
                // "RSA/SHA256, Tue 01 Dec 2026 …, Key ID 702d426d350d275d"
                let k = s.split("Key ID ").nth(1)?.trim().to_lowercase();
                (!k.is_empty() && k.chars().all(|c| c.is_ascii_hexdigit())).then_some(k)
            });
            Some((
                name,
                RpmPackage {
                    installed_at: at.and_then(|s| DateTime::from_timestamp(s, 0)),
                    key,
                },
            ))
        })
        .collect()
}

fn rpm_repos(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let (n, r) = l.split_once('\t')?;
            let r = r.trim();
            (!r.is_empty()).then(|| (n.trim().to_string(), r.to_string()))
        })
        .collect()
}

// =============================================================================================
// Sensitive places
// =============================================================================================

fn sensitive_places(sys: &dyn Sys) -> BTreeMap<Place, String> {
    match sys.platform() {
        Platform::Linux => linux_places(sys),
        #[cfg(windows)]
        Platform::Windows => windows::places(sys),
        _ => BTreeMap::new(),
    }
}

/// Folders whose files give a program lasting power on Linux.
const LINUX_FOLDERS: &[(&str, &str)] = &[
    ("systemd_unit", "/etc/systemd/system"),
    ("systemd_unit", "/usr/lib/systemd/system"),
    ("systemd_unit", "/lib/systemd/system"),
    ("cron", "/etc/cron.d"),
    ("cron", "/etc/cron.hourly"),
    ("cron", "/etc/cron.daily"),
    ("cron", "/etc/cron.weekly"),
    ("cron", "/etc/cron.monthly"),
    ("cron", "/var/spool/cron"),
    ("cron", "/var/spool/cron/crontabs"),
    ("sudoers", "/etc/sudoers.d"),
    ("pam", "/etc/pam.d"),
    ("kernel_module", "/etc/modules-load.d"),
    ("kernel_module", "/usr/lib/modules-load.d"),
    ("root_certificate", "/usr/local/share/ca-certificates"),
    ("root_certificate", "/etc/pki/ca-trust/source/anchors"),
    ("root_certificate", "/etc/pki/trust/anchors"),
    ("ssh_server", "/etc/ssh/sshd_config.d"),
    ("autostart", "/etc/xdg/autostart"),
];

const LINUX_FILES: &[(&str, &str)] = &[
    ("cron", "/etc/crontab"),
    ("sudoers", "/etc/sudoers"),
    ("preload", "/etc/ld.so.preload"),
    ("ssh_server", "/etc/ssh/sshd_config"),
    ("ssh_key", "/root/.ssh/authorized_keys"),
    ("hosts", "/etc/hosts"),
];

fn linux_places(sys: &dyn Sys) -> BTreeMap<Place, String> {
    let mut out = BTreeMap::new();
    let mut add = |area: &str, path: String| {
        if let Ok(Some(b)) = sys.read(Path::new(&path)) {
            out.insert((area.to_string(), path), sha256_hex(&b));
        }
    };
    // With a merged /usr both names are the same folder.
    let merged = sys.path_exists(Path::new("/usr/lib/systemd/system"));
    for (area, dir) in LINUX_FOLDERS {
        if merged && *dir == "/lib/systemd/system" {
            continue;
        }
        for name in sys.list_dir(Path::new(dir)).unwrap_or_default() {
            add(area, format!("{dir}/{name}"));
        }
    }
    for (area, path) in LINUX_FILES {
        add(area, (*path).to_string());
    }
    out
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::app_control::windows::{ps_infos, publisher_of};
    use std::io::Read;
    use winreg::{
        enums::{HKEY_LOCAL_MACHINE, HKEY_USERS},
        RegKey,
    };

    fn hklm(path: &str) -> Option<RegKey> {
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path).ok()
    }

    const CURRENT: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
    const CURRENT_32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion";

    /// What Windows Installer and the app's own entry say.
    pub fn facts(fresh: &BTreeSet<String>, first: bool) -> BTreeMap<String, Trace> {
        let mut out: BTreeMap<String, Trace> = BTreeMap::new();
        let mut programs: BTreeMap<String, String> = BTreeMap::new();
        let mut installers: BTreeMap<String, String> = BTreeMap::new();
        for key in fresh {
            let Some(id) = key.strip_prefix("win:") else {
                continue;
            };
            let mut t = Trace::default();
            let entry = [CURRENT, CURRENT_32]
                .iter()
                .find_map(|c| hklm(&format!(r"{c}\Uninstall\{id}")));
            if let Some(icon) = entry
                .and_then(|k| k.get_value::<String, _>("DisplayIcon").ok())
                .and_then(|i| program(&i))
            {
                programs.insert(key.clone(), icon);
            }
            if let Some(file) = (!first).then(|| package(id)).flatten() {
                t.origin = web_origin(&file);
                t.installer = Some(Installer {
                    file: file.rsplit('\\').next().map(String::from),
                    sha256: file_hash(&file),
                    ..Default::default()
                });
                installers.insert(key.clone(), file);
            }
            if !first {
                t.by = installed_by(id);
            }
            out.insert(key.clone(), t);
        }
        let mut paths: Vec<String> = programs
            .values()
            .chain(installers.values())
            .cloned()
            .collect();
        paths.sort();
        paths.dedup();
        let mut signers: BTreeMap<String, Signer> = BTreeMap::new();
        for chunk in paths.chunks(200) {
            for i in ps_infos(chunk) {
                let s = match i.status.as_deref() {
                    Some("Valid") => i.subject.as_deref().and_then(publisher_of).map(Signer::By),
                    Some("NotSigned") => Some(Signer::Unsigned),
                    // Damaged, or a signature Windows can't judge right now: say nothing.
                    _ => None,
                };
                if let Some(s) = s {
                    signers.insert(i.path.to_lowercase(), s);
                }
            }
        }
        for (key, t) in &mut out {
            let of = |m: &BTreeMap<String, String>| {
                m.get(key)
                    .and_then(|p| signers.get(&p.to_lowercase()))
                    .cloned()
            };
            t.app_signer = of(&programs);
            t.programs = programs.get(key).map(|p| {
                vec![Program {
                    path: p.clone(),
                    // Not for every app that was there before: that would read gigabytes.
                    sha256: (!first).then(|| file_hash(p)).flatten(),
                    later: false,
                    scan: None,
                    signed: None,
                }]
            });
            if let Some(i) = &mut t.installer {
                i.signer = of(&installers);
            }
        }
        out
    }

    /// The installed MSI's package file where it was started from, while it is still there.
    fn package(code: &str) -> Option<String> {
        let packed = crate::app_origin::packed_code(code)?;
        let source: String = hklm(&format!(
            r"{CURRENT}\Installer\UserData\S-1-5-18\Products\{packed}\InstallProperties"
        ))?
        .get_value("InstallSource")
        .ok()?;
        let name: String = hklm(&format!(
            r"SOFTWARE\Classes\Installer\Products\{packed}\SourceList"
        ))?
        .get_value("PackageName")
        .ok()?;
        let file = format!(r"{}\{name}", source.trim_end_matches('\\'));
        (local(&file) && Path::new(&file).is_file()).then_some(file)
    }

    /// Where the browser got the file from.
    fn web_origin(file: &str) -> Option<String> {
        let mut text = vec![];
        std::fs::File::open(format!("{file}:Zone.Identifier"))
            .ok()?
            .take(16 * 1024)
            .read_to_end(&mut text)
            .ok()?;
        zone_host(&String::from_utf8_lossy(&text))
    }

    fn file_hash(file: &str) -> Option<String> {
        use sha2::{Digest, Sha256};
        let mut f = std::fs::File::open(file).ok()?;
        let mut h = Sha256::new();
        std::io::copy(&mut f, &mut h).ok()?;
        Some(hex::encode(h.finalize()))
    }

    /// The account Windows Installer noted for the product (SID).
    fn installed_by(code: &str) -> Option<String> {
        crate::app_origin::packed_code(code)?;
        let out = std::process::Command::new("wevtutil.exe")
            .args([
                "qe",
                "Application",
                "/q:*[System[Provider[@Name='MsiInstaller'] and EventID=11707 and TimeCreated[timediff(@SystemTime) <= 86400000]]]",
                "/f:xml",
                "/rd:true",
                "/c:50",
            ])
            .output()
            .ok()?;
        installer_account(&String::from_utf8_lossy(&out.stdout), code)
    }

    fn values(out: &mut BTreeMap<Place, String>, area: &str, root: &RegKey, path: &str) {
        let Ok(k) = root.open_subkey(path) else {
            return;
        };
        for (name, v) in k.enum_values().flatten() {
            out.insert(
                (area.into(), format!(r"{path}\{name}")),
                sha256_hex(&v.bytes),
            );
        }
    }

    fn value(out: &mut BTreeMap<Place, String>, area: &str, path: &str, name: &str) {
        if let Some(v) = hklm(path).and_then(|k| k.get_raw_value(name).ok()) {
            if v.bytes.iter().any(|b| *b != 0) {
                out.insert(
                    (area.into(), format!(r"{path}\{name}")),
                    sha256_hex(&v.bytes),
                );
            }
        }
    }

    fn keys(out: &mut BTreeMap<Place, String>, area: &str, path: &str) {
        if let Some(k) = hklm(path) {
            for name in k.enum_keys().flatten() {
                out.insert((area.into(), format!(r"{path}\{name}")), String::new());
            }
        }
    }

    fn files(out: &mut BTreeMap<Place, String>, area: &str, dir: &Path, depth: u32) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let Ok(kind) = e.file_type() else { continue };
            if kind.is_dir() && depth > 0 {
                files(out, area, &e.path(), depth - 1);
            } else if kind.is_file() {
                if let Ok(b) = std::fs::read(e.path()) {
                    out.insert(
                        (area.into(), e.path().display().to_string()),
                        sha256_hex(&b),
                    );
                }
            }
        }
    }

    pub fn places(_sys: &dyn Sys) -> BTreeMap<Place, String> {
        let mut out = BTreeMap::new();
        let lm = RegKey::predef(HKEY_LOCAL_MACHINE);
        const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
        if let Some(root) = hklm(SERVICES) {
            for name in root.enum_keys().flatten() {
                let Ok(k) = root.open_subkey(&name) else {
                    continue;
                };
                let (Ok(kind), Ok(image)) = (
                    k.get_value::<u32, _>("Type"),
                    k.get_value::<String, _>("ImagePath"),
                ) else {
                    continue;
                };
                // A person's copy of a service: made at each sign-in, with a name of its own.
                if kind & 0x80 != 0 {
                    continue;
                }
                let area = if kind & 0x30 != 0 {
                    "service"
                } else {
                    "driver"
                };
                let account: String = k.get_value("ObjectName").unwrap_or_default();
                out.insert(
                    (area.into(), name),
                    sha256_hex(format!("{image}\n{account}").as_bytes()),
                );
            }
        }
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let windows = Path::new(&windows);
        // Only which tasks there are: Windows writes into its own all the time.
        files(
            &mut out,
            "scheduled_task",
            &windows.join(r"System32\Tasks"),
            6,
        );
        for (p, h) in &mut out {
            if p.0 == "scheduled_task" {
                h.clear();
            }
        }
        for c in [CURRENT, CURRENT_32] {
            for k in ["Run", "RunOnce"] {
                values(&mut out, "run_key", &lm, &format!(r"{c}\{k}"));
            }
        }
        let users = RegKey::predef(HKEY_USERS);
        for sid in users.enum_keys().flatten() {
            if sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes") {
                for k in ["Run", "RunOnce"] {
                    values(
                        &mut out,
                        "run_key",
                        &users,
                        &format!(r"{sid}\{CURRENT}\{k}"),
                    );
                }
            }
        }
        if let Ok(d) = std::env::var("ProgramData") {
            files(
                &mut out,
                "startup_folder",
                &Path::new(&d).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
                0,
            );
        }
        const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        for name in ["Shell", "Userinit"] {
            value(&mut out, "winlogon", &format!(r"{NT}\Winlogon"), name);
        }
        value(
            &mut out,
            "appinit",
            &format!(r"{NT}\Windows"),
            "AppInit_DLLs",
        );
        let ifeo = format!(r"{NT}\Image File Execution Options");
        if let Some(root) = hklm(&ifeo) {
            for name in root.enum_keys().flatten() {
                value(&mut out, "debugger", &format!(r"{ifeo}\{name}"), "Debugger");
            }
        }
        for name in ["Authentication Packages", "Security Packages"] {
            value(
                &mut out,
                "authentication_package",
                r"SYSTEM\CurrentControlSet\Control\Lsa",
                name,
            );
        }
        for store in ["ROOT", "TrustedPublisher"] {
            let area = if store == "ROOT" {
                "root_certificate"
            } else {
                "trusted_publisher"
            };
            for hive in ["SOFTWARE", r"SOFTWARE\Policies"] {
                keys(
                    &mut out,
                    area,
                    &format!(r"{hive}\Microsoft\SystemCertificates\{store}\Certificates"),
                );
            }
        }
        for hive in ["SOFTWARE", r"SOFTWARE\Policies"] {
            for what in ["Paths", "Processes", "Extensions"] {
                values(
                    &mut out,
                    "defender_exclusion",
                    &lm,
                    &format!(r"{hive}\Microsoft\Windows Defender\Exclusions\{what}"),
                );
            }
        }
        for browser in [r"Google\Chrome", r"Microsoft\Edge"] {
            values(
                &mut out,
                "browser_extension",
                &lm,
                &format!(r"SOFTWARE\Policies\{browser}\ExtensionInstallForcelist"),
            );
        }
        // The rule's name, not its random ID.
        if let Some(k) = hklm(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
        ) {
            for (id, _) in k.enum_values().flatten() {
                let Ok(rule) = k.get_value::<String, _>(&id) else {
                    continue;
                };
                if let Some(n) = firewall_rule(&rule) {
                    out.insert(("firewall_rule".into(), n), String::new());
                }
            }
        }
        if let Ok(b) = std::fs::read(windows.join(r"System32\drivers\etc\hosts")) {
            out.insert(("hosts".into(), "hosts".into()), sha256_hex(&b));
        }
        out
    }
}

/// A path on this PC: the service never opens an address on the network that an entry names.
#[cfg_attr(not(windows), allow(dead_code))]
fn local(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// The program an app's entry shows its icon from (`"C:\…\app.exe",0`).
#[cfg_attr(not(windows), allow(dead_code))]
fn program(icon: &str) -> Option<String> {
    let p = icon.trim();
    let p = p.rsplit_once(',').map_or(p, |(a, n)| {
        if n.trim().trim_start_matches('-').parse::<u32>().is_ok() {
            a
        } else {
            p
        }
    });
    let p = p.trim().trim_matches('"');
    (local(p) && p.to_lowercase().ends_with(".exe")).then(|| p.to_string())
}

/// The host in a file's Mark of the Web.
#[cfg_attr(not(windows), allow(dead_code))]
fn zone_host(text: &str) -> Option<String> {
    let get = |name: &str| {
        text.lines().find_map(|l| {
            let (k, v) = l.trim().split_once('=')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    };
    ["HostUrl", "ReferrerUrl"].iter().find_map(|n| {
        let u = reqwest::Url::parse(&get(n)?).ok()?;
        if !matches!(u.scheme(), "http" | "https") {
            return None;
        }
        u.host_str().map(str::to_lowercase)
    })
}

/// The account of the newest event that names the product code in its data (Windows Installer
/// writes it there as bytes).
#[cfg_attr(not(windows), allow(dead_code))]
fn installer_account(xml: &str, code: &str) -> Option<String> {
    let bytes = hex::encode_upper(code.to_uppercase());
    xml.split("<Event ").skip(1).find_map(|e| {
        let data = e.split("<Binary>").nth(1)?.split("</Binary>").next()?;
        if !data.to_uppercase().contains(&bytes) {
            return None;
        }
        let sid = e
            .split("UserID=")
            .nth(1)?
            .get(1..)?
            .split(['\'', '"'])
            .next()?;
        sid.starts_with("S-1-").then(|| sid.to_string())
    })
}

/// Name, direction and program of an active allow rule.
#[cfg_attr(not(windows), allow(dead_code))]
fn firewall_rule(rule: &str) -> Option<String> {
    let get = |n: &str| {
        rule.split('|')
            .find_map(|p| p.split_once('=').filter(|(k, _)| *k == n))
            .map(|(_, v)| v)
    };
    if get("Action") != Some("Allow") || get("Active") != Some("TRUE") {
        return None;
    }
    let name = get("Name")?;
    // Windows' own rules and those of Store apps carry a resource name.
    if name.starts_with('@') {
        return None;
    }
    Some(format!(
        "{} {} {}",
        get("Dir").unwrap_or_default(),
        name,
        get("App").unwrap_or_default()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const POLICY: &str = "htop:\n  Installed: 3.3.0-4\n  Candidate: 3.3.0-4\n  Version table:\n *** 3.3.0-4 500\n        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n        100 /var/lib/dpkg/status\nhand:\n  Installed: 1.0\n  Candidate: 2.0\n  Version table:\n     2.0 500\n        500 https://user:secret@repo.example/deb stable/main amd64 Packages\n *** 1.0 100\n        100 /var/lib/dpkg/status\n";

    fn app(key: &str, version: &str) -> Value {
        json!({"app_key": key, "name": key, "version": version})
    }

    fn places(list: &[(&str, &str, &str)]) -> BTreeMap<Place, String> {
        list.iter()
            .map(|(a, i, h)| ((a.to_string(), i.to_string()), h.to_string()))
            .collect()
    }

    fn touched(h: &Held, key: &str) -> Vec<String> {
        h.traces[key]
            .touched
            .as_ref()
            .unwrap()
            .iter()
            .map(|t| format!("{} {} {}", t.change, t.area, t.item))
            .collect()
    }

    #[test]
    fn apt_says_where_the_installed_version_is_from() {
        let p = apt_policy(POLICY);
        assert_eq!(p["htop"].host.as_deref(), Some("archive.ubuntu.com"));
        // Another version's repository isn't this one's, and no credentials are kept.
        assert_eq!(p["hand"].version, "1.0");
        assert_eq!(p["hand"].host, None);
        assert_eq!(
            repository("https://user:secret@Repo.example/deb").as_deref(),
            Some("repo.example")
        );
    }

    #[test]
    fn apt_history_names_the_account() {
        let h = apt_history(
            "\nStart-Date: 2026-12-07  10:00:00\nCommandline: apt install htop\nRequested-By: lab (1000)\nInstall: htop:amd64 (3.3.0-4), libnl:amd64 (3.7, automatic)\nEnd-Date: 2026-12-07  10:00:02\n\nStart-Date: x\nUpgrade: vim:amd64 (1, 2)\nEnd-Date: x\n",
        );
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].by.as_deref(), Some("lab"));
        assert_eq!(
            h[0].packages,
            [
                ("htop".to_string(), "3.3.0-4".to_string()),
                ("libnl".to_string(), "3.7".to_string())
            ]
        );
        assert_eq!(h[1].by, None);
        assert_eq!(h[1].packages, [("vim".to_string(), "2".to_string())]);
    }

    #[test]
    fn rpm_keys_and_repositories() {
        let p = rpm_packages("htop\t1796630400\tRSA/SHA256, Tue 01 Dec 2026, Key ID 702D426D350D275D\t(none)\t(none)\nhand\t1796630400\t(none)\t(none)\t(none)\ngpg-pubkey\t1\t(none)\n");
        assert_eq!(p.len(), 2);
        assert_eq!(p["htop"].key.as_deref(), Some("702d426d350d275d"));
        assert_eq!(p["hand"].key, None);
        assert!(p["hand"].installed_at.is_some());
        assert_eq!(rpm_repos("htop\tepel\n\nold\t\n").len(), 1);
    }

    #[test]
    fn the_first_look_says_nothing_about_changes() {
        let s = FakeSys::new(Platform::Linux);
        s.answer("apt-mark showmanual", 0, "htop\nhand\n");
        s.answer("apt-cache policy", 0, POLICY);
        let apps = [
            app("deb:htop", "3.3.0-4"),
            app("deb:hand", "1.0"),
            app("deb:libc6", "2"),
        ];
        let h = look(
            Held::default(),
            &s,
            &apps,
            places(&[("sudoers", "/etc/sudoers.d/x", "1")]),
            Utc::now(),
        );
        assert_eq!(h.traces.len(), 1);
        let t = &h.traces["deb:htop"];
        assert_eq!(t.channel, Channel::PackageRepo);
        assert_eq!(t.touched, None);
        // Looking again changes nothing.
        let again = look(h.clone(), &s, &apps, h.places.clone(), Utc::now());
        assert_eq!(again, h);
    }

    #[test]
    fn a_package_installed_by_hand_with_what_it_changed() {
        let s = FakeSys::new(Platform::Linux);
        s.answer("apt-mark", 0, "");
        s.answer("dpkg-query -S", 1, "");
        s.answer("rpm", 127, "");
        let old = [app("deb:libc6", "2")];
        let first = look(Held::default(), &s, &old, places(&[]), Utc::now());

        s.answer("apt-cache policy", 0, POLICY);
        s.answer(
            "dpkg-query -S /etc/systemd/system/hand.service",
            0,
            "hand: /etc/systemd/system/hand.service\n",
        );
        s.answer(
            "dpkg-query -S /etc/pam.d/common-auth",
            0,
            "libc6:amd64: /etc/pam.d/common-auth\n",
        );
        let now = places(&[
            ("pam", "/etc/pam.d/common-auth", "1"),
            ("sudoers", "/etc/sudoers.d/hand", "1"),
            ("systemd_unit", "/etc/systemd/system/hand.service", "1"),
        ]);
        let apps = [
            app("deb:libc6", "2"),
            app("deb:hand", "1.0"),
            app("deb:htop", "3.3.0-4"),
        ];
        let h = look(first, &s, &apps, now, Utc::now());
        assert_eq!(h.traces["deb:hand"].channel, Channel::LocalPackage);
        assert_eq!(h.traces["deb:htop"].channel, Channel::PackageRepo);
        // Its own unit, and the rule no package owns; not the file of an older package.
        assert_eq!(
            touched(&h, "deb:hand"),
            [
                "added sudoers /etc/sudoers.d/hand",
                "added systemd_unit /etc/systemd/system/hand.service"
            ]
        );
        assert_eq!(
            touched(&h, "deb:htop"),
            ["added sudoers /etc/sudoers.d/hand"]
        );
    }

    #[test]
    fn a_change_just_before_the_app_shows_up_counts_once() {
        let s = FakeSys::new(Platform::Windows);
        let a = app("win:A", "1");
        let service = places(&[("service", "x", "1")]);
        let h = look(
            Held::default(),
            &s,
            std::slice::from_ref(&a),
            places(&[]),
            Utc::now(),
        );
        let h = look(h, &s, std::slice::from_ref(&a), service.clone(), Utc::now());
        assert_eq!(h.unexplained.len(), 1);
        let both = [a.clone(), app("win:B", "1")];
        let next = look(h.clone(), &s, &both, service.clone(), Utc::now());
        assert_eq!(touched(&next, "win:B"), ["added service x"]);
        assert_eq!(next.traces["win:B"].channel, Channel::UserInstaller);
        assert!(next.unexplained.is_empty());
        // A whole round without an install: it belongs to none.
        let later = look(h, &s, &[a], service.clone(), Utc::now());
        let later = look(later, &s, &both, service, Utc::now());
        assert!(touched(&later, "win:B").is_empty());
    }

    #[test]
    fn the_agents_own_install_names_the_catalog_app() {
        let s = FakeSys::new(Platform::Windows);
        let id = uuid::Uuid::from_u128(7);
        let h = look(
            Held::default(),
            &s,
            &[app("win:Z", "1")],
            places(&[]),
            Utc::now(),
        );
        let mut ours = app("win:A", "1");
        ours["origin"] = json!({"channel": "mdm", "app_id": id});
        let h = look(h, &s, &[app("win:Z", "1"), ours], places(&[]), Utc::now());
        assert_eq!(h.traces["win:A"].channel, Channel::Mdm);
        assert_eq!(h.traces["win:A"].app_id, Some(id));
        // Updated by somebody else: no longer the agent's.
        let h = look(
            h,
            &s,
            &[app("win:Z", "1"), app("win:A", "2")],
            places(&[]),
            Utc::now(),
        );
        assert_eq!(h.traces["win:A"].channel, Channel::UserInstaller);
        assert_eq!(h.traces["win:A"].app_id, None);
        // An empty answer is a package manager that failed.
        assert_eq!(look(h.clone(), &s, &[], places(&[]), Utc::now()), h);
        let text = serde_json::to_string(&h).unwrap();
        assert_eq!(serde_json::from_str::<Held>(&text).unwrap(), h);
    }

    fn merged(id: uuid::Uuid, version: i64, sha: &str) -> MergedPolicy {
        MergedPolicy {
            settings: vec![mdm_core::policy::MergedSetting {
                setting: serde_json::from_value(json!({
                    "type": "desktop.applications@1",
                    "value": {"sha256": sha, "mdm": {"app_id": id}},
                }))
                .unwrap(),
                policy_id: uuid::Uuid::from_u128(9),
                policy_version: version,
                priority: 0,
            }],
            overridden: vec![],
        }
    }

    #[test]
    fn the_chain_from_policy_to_programs() {
        let id = uuid::Uuid::from_u128(7);
        let sha = "a".repeat(64);
        let file = |p: &str| Traced {
            path: p.into(),
            sha256: "b".repeat(64),
            authenticode: String::new(),
            authenticode_sha1: String::new(),
        };
        let installed = Installed {
            app_id: id,
            version: Some("1".into()),
            sha256: Some(sha.clone()),
            at: Some(Utc::now()),
            folders: vec![r"C:\Program Files\A".into()],
            ..Default::default()
        };
        let mut h = Held::default();
        h.traces.insert(
            "win:A".into(),
            Trace {
                app_key: "win:A".into(),
                version: Some("1".into()),
                app_id: Some(id),
                channel: Channel::Mdm,
                ..Default::default()
            },
        );
        let trace = |files: Vec<Traced>| AppTrace {
            files,
            ..Default::default()
        };
        let files = vec![file(r"C:\A\a.dll"), file(r"C:\A\a.exe")];
        let s = FakeSys::new(Platform::Windows);
        let all = BTreeMap::from([(id, (installed.clone(), trace(files)))]);
        own_installs(&mut h, &s, &all, &merged(id, 3, &sha));
        // A later version of the policy with the same package didn't bring it.
        own_installs(&mut h, &s, &all, &merged(id, 4, &sha));
        let t = &h.traces["win:A"];
        assert_eq!(t.policy.as_ref().unwrap().version, 3);
        assert_eq!(t.policy.as_ref().unwrap().setting, "desktop.applications@1");
        assert_eq!(t.installer.as_ref().unwrap().sha256, Some(sha.clone()));
        let paths: Vec<&str> = t
            .programs
            .iter()
            .flatten()
            .map(|p| p.path.as_str())
            .collect();
        assert_eq!(paths, [r"C:\A\a.exe", r"C:\A\a.dll"]);
        let places = t.places.as_ref().unwrap();
        assert_eq!(
            (&places.folders[0][..], places.files),
            (r"C:\Program Files\A", 2)
        );
        assert!(below(r"c:\program files\a\x.exe", r"C:\Program Files\A"));
        assert!(!below(r"C:\Program Files\AB\x.exe", r"C:\Program Files\A"));
        assert_eq!(t.programs_total, None);

        // Another package than the one installed isn't its policy; long lists are cut.
        h.traces.get_mut("win:A").unwrap().policy = None;
        let many = MAX_PROGRAMS as u32 + 10;
        let files = (0..many).map(|i| file(&format!(r"C:\A\{i}.exe"))).collect();
        let all = BTreeMap::from([(id, (installed.clone(), trace(files)))]);
        own_installs(&mut h, &s, &all, &merged(id, 5, &"c".repeat(64)));
        let t = &h.traces["win:A"];
        assert_eq!(t.policy, None);
        assert_eq!(t.programs.as_ref().unwrap().len(), MAX_PROGRAMS);
        assert_eq!(t.programs_total, Some(many));

        // A file that changed since is named first, once, and marked.
        let found = |p: &str, c: &str| crate::app_files::Found {
            file: Traced {
                sha256: c.repeat(64),
                ..file(p)
            },
            size: 1,
            modified: 1,
            scan: None,
        };
        let (exe, dll) = (r"C:\Program Files\A\a.exe", r"C:\Program Files\A\z.dll");
        let changed = AppTrace {
            hashed: true,
            now: vec![found(exe, "b"), found(dll, "c")],
            ..trace(vec![file(exe), file(dll)])
        };
        let all = BTreeMap::from([(id, (installed.clone(), changed))]);
        own_installs(&mut h, &s, &all, &merged(id, 5, &sha));
        let t = &h.traces["win:A"];
        assert!(t.places.as_ref().unwrap().hashed);
        let got: Vec<(&str, bool)> = t
            .programs
            .iter()
            .flatten()
            .map(|p| (p.path.as_str(), p.later))
            .collect();
        assert_eq!(got, [(dll, true), (exe, false)]);

        // Updated by something else: every program in its folder.
        let t = h.traces.get_mut("win:A").unwrap();
        (t.channel, t.programs, t.name) = (Channel::UserInstaller, None, "A 2".into());
        let former = Former {
            app: Installed {
                display_names: vec!["A".into()],
                display_prefix: true,
                ..installed
            },
            now: vec![found(dll, "d")],
            complete: true,
            ..Default::default()
        };
        updated_since(&mut h, &[former]);
        let t = &h.traces["win:A"];
        assert_eq!(t.programs.as_ref().unwrap()[0].sha256, Some("d".repeat(64)));
    }

    #[test]
    fn an_update_by_something_else_keeps_the_way_before_it() {
        let id = uuid::Uuid::from_u128(7);
        let at = Utc::now();
        let program = |publisher: Option<&str>| Program {
            path: r"C:\Program Files\A\a.exe".into(),
            sha256: None,
            later: false,
            scan: None,
            signed: Some(Signed {
                publisher: publisher.map(Into::into),
                product: None,
            }),
        };
        let key = |v: &str| format!("win:A {v}");
        let held = |v: Option<&str>, t: Trace| Held {
            traces: v
                .map(|v| {
                    let t = Trace {
                        app_key: key(v),
                        name: "A".into(),
                        version: Some(v.into()),
                        ..t
                    };
                    (key(v), t)
                })
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let first = held(
            Some("1"),
            Trace {
                app_id: Some(id),
                channel: Channel::Mdm,
                installer: Some(Installer {
                    sha256: Some("a".repeat(64)),
                    ..Default::default()
                }),
                policy: Some(PolicySource {
                    policy_id: uuid::Uuid::from_u128(9),
                    version: 4,
                    setting: "desktop.applications@1".into(),
                }),
                programs: Some(vec![program(Some("A Ltd"))]),
                ..Default::default()
            },
        );
        let former = [Former {
            app: Installed {
                app_id: id,
                display_names: vec!["A".into()],
                ..Default::default()
            },
            ..Default::default()
        }];
        let step = |old: &Held, mut next: Held| {
            (next.lost, next.signers) = (old.lost.clone(), old.signers.clone());
            follow(old, &mut next, &former, Platform::Windows, at);
            next
        };
        let other = |programs| Trace {
            channel: Channel::UserInstaller,
            programs,
            ..Default::default()
        };
        // The old entry goes first, the new one follows a round later, its signers another.
        let gap = step(&first, held(None, Trace::default()));
        assert!(gap.lost.contains_key(&id));
        let h = step(&gap, held(Some("2"), other(None)));
        let t = &h.traces[&key("2")];
        assert!(h.lost.is_empty() && t.catalog_app() == Some(id));
        let f = t.first.clone().unwrap();
        assert_eq!(
            (f.version.as_deref(), f.policy.unwrap().version),
            (Some("1"), 4)
        );
        assert_eq!(f.sha256, Some("a".repeat(64)));
        assert_eq!((t.updates.len(), t.updates[0].same_signer), (1, None));
        let mut known = h.clone();
        known.traces.get_mut(&key("2")).unwrap().programs = Some(vec![program(Some("A Ltd"))]);
        let known = step(&h, known);
        let u = &known.traces[&key("2")].updates[0];
        assert_eq!((u.from.as_deref(), u.to.as_str()), (Some("1"), "2"));
        assert_eq!(
            (u.same_signer, &u.signers),
            (Some(true), &vec!["A Ltd".to_string()])
        );
        // Nothing new: nothing changes.
        assert_eq!(step(&known, known.clone()), known);
        // The next one, by somebody else, and one nobody signed.
        let h = step(
            &known,
            held(Some("3"), other(Some(vec![program(Some("B"))]))),
        );
        let t = &h.traces[&key("3")];
        assert_eq!(
            (t.updates.len(), t.updates[1].same_signer),
            (2, Some(false))
        );
        assert_eq!(t.first.as_ref().unwrap().version.as_deref(), Some("1"));
        let h = step(&h, held(Some("4"), other(Some(vec![program(None)]))));
        assert_eq!(h.traces[&key("4")].updates[2].same_signer, Some(false));
        // MyDM installs it again: a new beginning.
        let h = step(&h, first.clone());
        assert!(h.traces[&key("1")].updates.is_empty() && h.lost.is_empty());
        // Uninstalled: no folder, nothing to follow.
        let mut gone = held(None, Trace::default());
        follow(&first, &mut gone, &[], Platform::Windows, at);
        assert!(gone.lost.is_empty());
        // The system's own updates of other Linux packages aren't kept.
        let deb = |v: &str| {
            held(Some("x"), Trace::default())
                .traces
                .into_values()
                .map(|t| {
                    (
                        "deb:b".to_string(),
                        Trace {
                            version: Some(v.into()),
                            ..t
                        },
                    )
                })
                .collect()
        };
        let (old, mut next) = (
            Held {
                traces: deb("1"),
                ..Default::default()
            },
            Held {
                traces: deb("2"),
                ..Default::default()
            },
        );
        follow(&old, &mut next, &[], Platform::Linux, at);
        assert!(next.traces["deb:b"].updates.is_empty());
    }

    #[test]
    fn a_linux_packages_commands() {
        let s = FakeSys::new(Platform::Linux);
        s.answer(
            "dpkg-query -L htop",
            0,
            "/.\n/usr/bin\n/usr/bin/htop\n/usr/share/doc/htop\n",
        );
        s.put("/usr/bin/htop", "x");
        let p = package_programs(&s, "deb:htop");
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].path, "/usr/bin/htop");
        assert_eq!(p[0].sha256, Some(sha256_hex(b"x")));
    }

    #[test]
    fn linux_places_are_files_with_their_content() {
        let s = FakeSys::new(Platform::Linux);
        s.put("/etc/sudoers.d/app", "x");
        s.put("/etc/ld.so.preload", "/tmp/evil.so");
        let p = linux_places(&s);
        assert_eq!(p.len(), 2);
        s.put("/etc/sudoers.d/app", "y");
        assert_eq!(changed(&p, &linux_places(&s))[0].change, "changed");
    }

    #[test]
    fn windows_records() {
        assert_eq!(
            zone_host("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://a.example/\r\nHostUrl=https://DL.example/x.msi?token=1\r\n").as_deref(),
            Some("dl.example")
        );
        assert_eq!(
            zone_host("ZoneId=3\nHostUrl=about:internet\nReferrerUrl=https://a.example/")
                .as_deref(),
            Some("a.example")
        );
        assert_eq!(zone_host("ZoneId=3"), None);
        assert_eq!(
            program(r#""C:\Program Files\A, B\a.exe",0"#).as_deref(),
            Some(r"C:\Program Files\A, B\a.exe")
        );
        assert_eq!(program(r"\\evil.example\share\a.exe"), None);
        assert_eq!(program(r"C:\a.ico"), None);

        let code = "{6D79444D-4170-7043-6F6E-74726F6C0001}";
        let event = |sid: &str, code: &str| {
            format!(
                "<Event xmlns='x'><System><Security UserID='{sid}'/></System><EventData><Data>Product: A -- Installation completed successfully.</Data><Binary>{}</Binary></EventData></Event>",
                hex::encode_upper(code)
            )
        };
        let log = event("S-1-5-18", "{other}") + &event("S-1-5-21-1-2-3-1001", code);
        assert_eq!(
            installer_account(&log, code).as_deref(),
            Some("S-1-5-21-1-2-3-1001")
        );
        assert_eq!(installer_account(&event("S-1-5-18", "{x}"), code), None);

        assert_eq!(
            firewall_rule(
                r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=C:\a.exe|Name=Tool|"
            )
            .as_deref(),
            Some(r"In Tool C:\a.exe")
        );
        assert_eq!(
            firewall_rule("v2.33|Action=Block|Active=TRUE|Dir=In|Name=Tool|"),
            None
        );
    }
}
