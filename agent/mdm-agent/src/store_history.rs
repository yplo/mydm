// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The App Store's history: what was installed, updated and removed here in the last year, and
//! what didn't work (`store_history`, docs/contracts/v1.md §72,
//! docs/design/app-lifecycle-and-internal-app-store.md, "History").
//!
//! After every round the versions the plugins found are compared with those of the round before,
//! kept in `<state dir>/store_history.json` beside the entries. So the history also has apps that
//! updated themselves or were removed by hand, and an install that a restart finished. What was
//! there before MyDM looked for the first time is no entry. Only apps a policy names are in it:
//! from the store, required ones, and drivers and firmware; and on Windows what Windows itself
//! says about its updates (crate::store_updates). It never says who asked for an app,
//! and it stays on the device.

use crate::plugins::applications::same_version;
use crate::sys::Sys;
use chrono::{DateTime, Utc};
use mdm_core::api::SettingReport;
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::store::{HistoryAction, HistoryEntry};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The setting types whose records say which version of an app is installed.
const APPS: &[&str] = &[
    crate::appstore::TYPE,
    "desktop.applications",
    "desktop.app_upgrade",
    crate::plugins::applications::APK_TYPE,
    crate::plugins::applications::PKG_TYPE,
    "windows.archive_app",
    mdm_core::virtualization::APP_SETTING,
];

/// Most entries kept, so an app that changes in every round can't fill the disk.
const MAX_ENTRIES: usize = 2000;

/// An app as the last round found it, by the key of its setting (`type#id`).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct Known {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(default)]
    name: String,
    /// Tells the same app in two settings: its catalogue id, else its name.
    #[serde(default)]
    app: String,
    /// MyDM uninstalls it when the policy drops the setting.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    undo: bool,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct Book {
    #[serde(default)]
    known: BTreeMap<String, Known>,
    /// Oldest first, with the app each is about.
    #[serde(default)]
    entries: Vec<Kept>,
    /// Windows' own update history is taken over up to here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updates_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct Kept {
    app: String,
    #[serde(flatten)]
    entry: HistoryEntry,
}

fn file(dir: &Path) -> PathBuf {
    dir.join("store_history.json")
}

fn load(dir: &Path) -> Book {
    std::fs::read(file(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Forgets the history (after unenroll).
pub fn clear(dir: &Path) {
    let _ = std::fs::remove_file(file(dir));
}

/// The entries, oldest first. Without `required`, only what people chose in the store.
pub fn entries(dir: &Path, required: bool) -> Vec<HistoryEntry> {
    load(dir)
        .entries
        .into_iter()
        .map(|k| k.entry)
        .filter(|e| required || !e.required)
        .collect()
}

/// The icon (`mdm_core::store_icons`) of what the history says about `id`, for its picture once
/// no setting names it any more.
pub fn icon_of(dir: &Path, id: &str) -> Option<mdm_core::store_icons::Picture> {
    use mdm_core::store_icons as icons;
    let e = load(dir)
        .entries
        .into_iter()
        .rev()
        .map(|k| k.entry)
        .find(|e| e.id == id)?;
    let kept = e.icon.as_deref().and_then(icons::known);
    Some(match (kept, e.kind.as_deref()) {
        (Some(kept), _) => kept.into(),
        (None, None) => icons::picture_for_app(&e.name, None),
        (None, Some("firmware")) => icons::kind_for_firmware(&e.name).into(),
        (None, Some(crate::store_updates::KIND)) => {
            icons::kind_for_windows_update(&e.name, false).into()
        }
        (None, Some(_)) => icons::kind_for_driver(None, &e.name).into(),
    })
}

/// What there was before the settings were applied.
pub struct Before {
    at: DateTime<Utc>,
    /// Installed versions by the key of the setting.
    versions: BTreeMap<String, Option<String>>,
    /// Drivers installed by MyDM: setting key and update id.
    drivers: Vec<(String, String)>,
    firmware: Option<crate::fwupd::Book>,
}

impl Before {
    pub fn note(
        sys: &dyn Sys,
        merged: &MergedPolicy,
        applied: &BTreeMap<String, Value>,
        now: DateTime<Utc>,
    ) -> Self {
        Before {
            at: now,
            versions: applied
                .iter()
                .filter(|(k, _)| APPS.contains(&type_of(k)))
                .map(|(k, r)| (k.clone(), version_in(r)))
                .collect(),
            drivers: drivers_in(applied)
                .map(|(k, id, _)| (k.to_string(), id.to_string()))
                .collect(),
            firmware: firmware(sys, merged),
        }
    }
}

/// The firmware installed so far, where a policy has any.
fn firmware(sys: &dyn Sys, merged: &MergedPolicy) -> Option<crate::fwupd::Book> {
    merged
        .settings
        .iter()
        .any(|m| m.setting.type_name() == mdm_core::fwupd::TYPE_NAME)
        .then(|| crate::fwupd::load(sys))
}

/// What a round did, for [`record`].
pub struct Round<'a> {
    pub before: Before,
    pub merged: &'a MergedPolicy,
    pub applied: &'a BTreeMap<String, Value>,
    pub reports: &'a [SettingReport],
    /// The store's requests this round tried (`crate::appstore::mark`).
    pub marked: &'a [String],
}

/// Adds what the round changed. Call it before `crate::appstore::settle` ends the requests.
pub fn record(dir: &Path, sys: &dyn Sys, round: Round, now: DateTime<Utc>) {
    let mut book = load(dir);
    let was = book.clone();
    let requests = crate::appstore::load(dir);
    let gave_up = |id: &str| requests.get(id).is_some_and(|r| r.gave_up);
    apps(&mut book, &round, &gave_up, now);
    drivers(&mut book, &round, now);
    if let (Some(old), Some(new)) = (&round.before.firmware, firmware(sys, round.merged)) {
        firmwares(&mut book, old, &new, round.merged, now);
    }
    let installed = crate::store_updates::changed(round.applied, round.before.at);
    if let Some(past) = crate::store_updates::refresh(sys, now, installed) {
        windows_updates(&mut book, &past, now);
    }
    let since = mdm_core::store::history_since(now);
    book.entries.retain(|k| k.entry.at >= since);
    let over = book.entries.len().saturating_sub(MAX_ENTRIES);
    book.entries.drain(..over);
    if book == was {
        return;
    }
    let saved = serde_json::to_vec(&book)
        .map_err(anyhow::Error::from)
        .and_then(|b| crate::state::write_private(&file(dir), &b));
    if let Err(e) = saved {
        tracing::warn!(error = %format!("{e:#}"), "app store history");
    }
}

fn type_of(key: &str) -> &str {
    key.split('#').next().unwrap_or_default()
}

fn text(v: &Value, max: usize) -> Option<String> {
    let t: String = v
        .as_str()?
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect();
    let t = t.trim();
    (!t.is_empty()).then(|| t.to_string())
}

fn version_in(record: &Value) -> Option<String> {
    text(&record["installed_version"], 80)
}

/// Why something failed, as the store shows it.
fn reason(detail: Option<&str>) -> Option<String> {
    detail.map(|d| {
        mdm_core::device_address::shown_in(d)
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect()
    })
}

/// The failed install or update that is the last thing that happened to the app of a setting, when
/// it was of the version the policy wants now.
pub fn last_failure<'a>(
    entries: &'a [HistoryEntry],
    id: &str,
    wanted: Option<&str>,
) -> Option<&'a HistoryEntry> {
    let e = entries.iter().rev().find(|e| e.id == id)?;
    (e.action == HistoryAction::Failed && e.version.as_deref() == wanted).then_some(e)
}

impl Book {
    fn last(&self, app: &str) -> Option<&HistoryEntry> {
        self.entries
            .iter()
            .rev()
            .find(|k| k.app == app)
            .map(|k| &k.entry)
    }

    /// Adds an entry unless the app's newest one says the same: two settings may name one app,
    /// and a required app that fails is tried again in every round.
    fn add(&mut self, app: &str, entry: HistoryEntry, again: bool) {
        let done = |a| matches!(a, HistoryAction::Installed | HistoryAction::Updated);
        let same = self.last(app).is_some_and(|l| {
            (l.action == entry.action || done(l.action) && done(entry.action))
                && match (&l.version, &entry.version) {
                    (Some(a), Some(b)) => same_version(a, b) || same_version(b, a),
                    (a, b) => a == b,
                }
        });
        if same && !again {
            // Tried again: the reason is the one of the last try.
            if entry.action == HistoryAction::Failed && entry.detail.is_some() {
                if let Some(k) = self.entries.iter_mut().rev().find(|k| k.app == app) {
                    k.entry.detail = entry.detail;
                }
            }
            return;
        }
        self.entries.push(Kept {
            app: app.to_string(),
            entry,
        });
    }
}

fn apps(book: &mut Book, round: &Round, gave_up: &dyn Fn(&str) -> bool, now: DateTime<Utc>) {
    let mut named = std::collections::BTreeSet::new();
    for m in &round.merged.settings {
        let s = &m.setting;
        if !APPS.contains(&s.type_name()) {
            continue;
        }
        let key = format!("{}#{}", s.type_name(), s.id);
        named.insert(key.clone());
        let removes = s.value["action"] == "remove";
        let rec = round.applied.get(&key);
        let was = book.known.get(&key).cloned();
        // Not applied here (another processor, an older major): nothing is known about it.
        if rec.is_none() && was.is_none() {
            continue;
        }
        let name = text(&s.value["name"], 100)
            .or_else(|| text(&s.value["display_name"], 100))
            .or_else(|| text(&s.value["package_name"], 100))
            .unwrap_or_else(|| s.id.clone());
        let app = text(&s.value["mdm"]["app_id"], 64).unwrap_or_else(|| name.to_lowercase());
        let report = round
            .reports
            .iter()
            .find(|r| r.id == s.id && r.setting_type == s.setting_type);
        let store = crate::appstore::is_offer(s.type_name());
        let asked = store && round.marked.contains(&s.id);
        let entry = |action, version, from_version, detail| HistoryEntry {
            at: now,
            action,
            id: s.id.clone(),
            name: name.clone(),
            version,
            from_version,
            detail,
            reason: None,
            kind: None,
            icon: None,
            required: !store,
        };
        let found = rec.and_then(version_in);
        let old = match &was {
            Some(k) => Some(k.version.clone()),
            None => round.before.versions.get(&key).cloned(),
        };
        // Its new version has another product code, so the old one isn't found meanwhile.
        let updating =
            found.is_none() && rec.is_some_and(|r| r["updating_from_product_code"].is_string());
        // Without a record only a setting that removes the app says that it is gone.
        let unsure = updating || rec.is_none() && !removes;
        if !unsure {
            match (&old, &found) {
                (Some(Some(a)), Some(b)) if !same_version(b, a) && !same_version(a, b) => {
                    let e = entry(HistoryAction::Updated, found.clone(), Some(a.clone()), None);
                    book.add(&app, e, false);
                }
                (Some(Some(a)), None) => {
                    let e = entry(HistoryAction::Removed, Some(a.clone()), None, None);
                    book.add(&app, e, false);
                }
                (Some(None), Some(_)) => {
                    let e = entry(HistoryAction::Installed, found.clone(), None, None);
                    book.add(&app, e, false);
                }
                // The first look at it: an entry only for what this round itself did.
                (None, Some(_)) => {
                    let ours = report.is_some_and(|r| r.state == SettingState::Applied);
                    let by_agent = rec.is_some_and(|r| r["installed_by_agent"] == true);
                    let ran = rec
                        .and_then(|r| r["origin"]["at"].as_str())
                        .and_then(|t| t.parse::<DateTime<Utc>>().ok())
                        .is_some_and(|t| t >= round.before.at);
                    if ours && by_agent {
                        let e = entry(HistoryAction::Installed, found.clone(), None, None);
                        book.add(&app, e, false);
                    } else if ours && ran {
                        let e = entry(HistoryAction::Updated, found.clone(), None, None);
                        book.add(&app, e, false);
                    }
                }
                _ => {}
            }
        }
        // A setting that removes an app and an offer nobody asked for aren't installs.
        let failed = report.filter(|r| r.state == SettingState::Failed);
        let why = if asked && gave_up(&s.id) {
            Some(Some("it wasn't done after several restarts".to_string()))
        } else {
            failed
                .filter(|_| asked || !store && !removes)
                .map(|r| reason(r.detail.as_deref()))
        };
        let now_there = if unsure {
            old.clone().flatten()
        } else {
            found.clone()
        };
        if let Some(why) = why {
            let version = text(&s.value["version"], 80);
            let e = entry(HistoryAction::Failed, version, now_there.clone(), why);
            book.add(&app, e, asked);
        }
        book.known.insert(
            key,
            Known {
                version: now_there,
                name,
                app,
                undo: rec.is_some_and(|r| {
                    r["uninstall_on_removal"] == true && r["installed_by_agent"] == true
                }),
            },
        );
    }
    // Settings the policy dropped: the app is gone when undoing them uninstalled it. A record
    // that is still there says it couldn't be undone yet.
    let gone: Vec<String> = book
        .known
        .keys()
        .filter(|k| !named.contains(*k) && !round.applied.contains_key(*k))
        .cloned()
        .collect();
    for key in gone {
        let Some(k) = book.known.remove(&key) else {
            continue;
        };
        if !k.undo || k.version.is_none() {
            continue;
        }
        let e = HistoryEntry {
            at: now,
            action: HistoryAction::Removed,
            id: key.split_once('#').map(|x| x.1).unwrap_or_default().into(),
            name: k.name.clone(),
            version: k.version.clone(),
            from_version: None,
            detail: None,
            reason: None,
            kind: None,
            icon: None,
            required: type_of(&key) != crate::appstore::TYPE,
        };
        book.add(&k.app, e, false);
    }
}

/// The drivers MyDM installed: setting key, update id, what is known of it.
fn drivers_in(applied: &BTreeMap<String, Value>) -> impl Iterator<Item = (&str, &str, &Value)> {
    applied
        .iter()
        .filter(|(k, _)| type_of(k) == crate::appstore::DRIVERS)
        .filter_map(|(k, r)| Some((k.as_str(), r["installed"].as_object()?)))
        .flat_map(|(k, o)| o.iter().map(move |(id, d)| (k, id.as_str(), d)))
}

fn drivers(book: &mut Book, round: &Round, now: DateTime<Utc>) {
    for m in &round.merged.settings {
        let s = &m.setting;
        if s.type_name() != crate::appstore::DRIVERS {
            continue;
        }
        let key = format!("{}#{}", s.type_name(), s.id);
        let failed = round.reports.iter().find(|r| {
            r.id == s.id && r.setting_type == s.setting_type && r.state == SettingState::Failed
        });
        for d in s.value["drivers"].as_array().into_iter().flatten() {
            let Some(update) = d["update_id"].as_str() else {
                continue;
            };
            let id = format!("driver:{update}");
            let done = drivers_in(round.applied).find(|(k, i, _)| *k == key && *i == update);
            let new = !round
                .before
                .drivers
                .iter()
                .any(|(k, i)| *k == key && i == update);
            let asked = round.marked.contains(&id);
            let why = failed
                .and_then(|r| r.detail.as_deref())
                .filter(|t| asked && t.contains(update));
            let (action, from) = match (done, why) {
                (Some((_, _, x)), _) if new => {
                    (HistoryAction::Updated, text(&x["before_version"], 80))
                }
                (_, Some(_)) => (HistoryAction::Failed, None),
                _ => continue,
            };
            let e = HistoryEntry {
                at: now,
                action,
                name: text(&d["title"], 100).unwrap_or_else(|| "Driver update".into()),
                version: text(&d["version"], 80),
                from_version: from,
                detail: (action == HistoryAction::Failed)
                    .then(|| reason(why))
                    .flatten(),
                reason: None,
                kind: Some("driver".into()),
                icon: Some(crate::appstore::driver_icon(d).into()),
                required: d["action"] != "optional",
                id: id.clone(),
            };
            book.add(&id, e, asked);
        }
    }
}

fn firmwares(
    book: &mut Book,
    old: &crate::fwupd::Book,
    new: &crate::fwupd::Book,
    merged: &MergedPolicy,
    now: DateTime<Utc>,
) {
    use crate::fwupd::Stage;
    let items: Vec<mdm_core::fwupd::Item> = merged
        .settings
        .iter()
        .filter(|m| m.setting.type_name() == mdm_core::fwupd::TYPE_NAME)
        .flat_map(|m| m.setting.value["firmware"].as_array().into_iter().flatten())
        .filter_map(|v| serde_json::from_value(v.clone()).ok())
        .collect();
    for (key, a) in new {
        let action = match a.stage {
            Stage::Done => HistoryAction::Updated,
            Stage::Failed => HistoryAction::Failed,
            _ => continue,
        };
        if old.get(key).is_some_and(|b| b.stage == a.stage) {
            continue;
        }
        let Some(i) = items.iter().find(|i| i.attempt_key() == *key) else {
            continue;
        };
        let id = format!("firmware:{}", i.release_id);
        let e = HistoryEntry {
            at: now,
            action,
            name: i
                .name
                .clone()
                .unwrap_or_else(|| "Firmware update".into())
                .chars()
                .take(100)
                .collect(),
            version: Some(a.to.clone()),
            from_version: Some(a.from.clone()),
            detail: (a.stage == Stage::Failed)
                .then(|| reason(a.error.as_deref()))
                .flatten(),
            reason: None,
            kind: Some("firmware".into()),
            icon: Some(
                mdm_core::store_icons::kind_for_firmware(i.name.as_deref().unwrap_or_default())
                    .into(),
            ),
            required: i.action != mdm_core::fwupd::Action::Optional,
            id: id.clone(),
        };
        book.add(&id, e, true);
    }
}

/// Takes over what Windows' own update history has since the last time, with Windows' times. Virus
/// definitions stay out: there are several a day.
fn windows_updates(book: &mut Book, past: &[crate::store_updates::Past], now: DateTime<Utc>) {
    use crate::store_updates::{Did, KIND};
    let since = mdm_core::store::history_since(now);
    let new: Vec<_> = past
        .iter()
        .rev()
        .filter(|p| p.at >= since && p.at <= now && book.updates_until.is_none_or(|t| p.at > t))
        .collect();
    let Some(last) = new.last() else { return };
    let until = last.at;
    for p in new.into_iter().filter(|p| !p.definitions) {
        let e = HistoryEntry {
            at: p.at,
            action: match p.did {
                Did::Installed => HistoryAction::Installed,
                Did::Removed => HistoryAction::Removed,
                Did::Failed => HistoryAction::Failed,
            },
            id: p.id.clone(),
            name: p.name.clone(),
            version: p.kb.as_ref().map(|k| format!("KB{k}")),
            from_version: None,
            detail: p.detail.clone(),
            reason: None,
            kind: Some(KIND.into()),
            icon: Some(p.icon.into()),
            required: p.ours,
        };
        book.add(&p.id, e, false);
    }
    book.updates_until = Some(until);
    // Windows' entries are older than this round's.
    book.entries.sort_by_key(|k| k.entry.at);
}

#[cfg(test)]
#[path = "store_history_tests.rs"]
mod tests;
