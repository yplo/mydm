// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows updates in the App Store (owner, 26 Dec 2026: "show windows updates in the app store";
//! docs/contracts/v1.md §72, docs/APP-STORE.md "Windows updates"): the updates of
//! `windows.updates@1` that wait, are being installed or failed, and what Windows' own update
//! history says was installed, whoever installed it (MyDM, Windows Update, WSUS or a person).
//!
//! For information only: nobody can ask for one, so they are listed as `required` apps, which
//! have no button. Windows' history is read after a round, at most every [`EVERY_HOURS`] hours or
//! when MyDM installed an update, and only ever read. It says nothing about who installed what,
//! and stays on the device.

use crate::sys::Sys;
use chrono::{DateTime, Utc};
use mdm_core::local::{InstallPhase, InstallProgress, StoreApp, StoreState};
use mdm_core::policy::MergedPolicy;
use mdm_core::store_icons;
use mdm_core::Platform;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::Mutex;

/// `kind` of a Windows update in the store's list and history.
pub const KIND: &str = "windows_update";
/// Start of a Windows update's id in the store.
pub const PREFIX: &str = "update:";
const TYPE: &str = "windows.updates";
/// How often Windows' history is read again when MyDM installed nothing.
const EVERY_HOURS: i64 = 6;
/// Installed updates in the list; the History page has the others.
const MAX_INSTALLED: usize = 20;
/// An update that failed and wasn't tried again since is listed this long.
const FAILED_DAYS: i64 = 30;

/// Windows' update history, newest first, one line each with tabs between the fields: Windows 7's
/// PowerShell 2 has no JSON. Apps of the Microsoft Store are in it as well and left out.
const READ: &str = r#"$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$n = [Math]::Min($s.GetTotalHistoryCount(), 1000)
if ($n -gt 0) {
  foreach ($h in $s.QueryHistory(0, $n)) {
    if ($h.ServiceID -eq '855e8a7c-ecb4-4ca3-b045-1dfa50104289' -or -not $h.Title) { continue }
    $c = @($h.Categories | ForEach-Object { $_.CategoryID }) -join ','
    $f = $h.Date.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture),
      [int]$h.Operation, [int]$h.ResultCode, [int]$h.HResult, $h.UpdateIdentity.UpdateID,
      $h.ClientApplicationID, $c, $h.Title
    ($f | ForEach-Object { ([string]$_) -replace '\s+', ' ' }) -join "`t"
  }
}
"#;

// Classifications of the Microsoft Update Catalog; their names are translated, their ids not.
const DRIVERS: &str = "ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0";
const DEFINITIONS: &str = "e0789628-ce08-4437-be74-2495b842f43b";
const UPGRADES: &str = "3689bdc8-b205-4af4-8d4a-a63924c5e9d5";
const SECURITY: [&str; 2] = [
    "0fa1201d-4330-4fa8-8ae9-b877473b6441",
    "e6cf1350-c01b-414d-a61f-263d14d133b4", // critical updates
];

/// What Windows did with an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Did {
    Installed,
    Removed,
    Failed,
}

/// One line of Windows' update history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Past {
    pub at: DateTime<Utc>,
    pub did: Did,
    /// The store's id: by the KB number, so that a new version of the same update is the same.
    pub id: String,
    pub name: String,
    pub kb: Option<String>,
    pub icon: &'static str,
    pub detail: Option<String>,
    /// MyDM installed it.
    pub ours: bool,
    /// Virus definitions: several a day, so only the newest is of interest.
    pub definitions: bool,
}

struct Read {
    at: DateTime<Utc>,
    past: Vec<Past>,
}

static LAST: Mutex<Option<Read>> = Mutex::new(None);
static INSTALLING: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Marks updates (their ids in the catalog) as being installed until it is dropped.
pub struct Installing;

pub fn installing<'a>(ids: impl Iterator<Item = &'a String>) -> Installing {
    *INSTALLING.lock().unwrap_or_else(|e| e.into_inner()) = ids.cloned().collect();
    Installing
}

impl Drop for Installing {
    fn drop(&mut self) {
        INSTALLING.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// The KB number in a title, digits only.
fn kb_in(title: &str) -> Option<String> {
    let at = title.find("KB")? + 2;
    let digits: String = title[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    (5..=8).contains(&digits.len()).then_some(digits)
}

/// Whether a title is a driver's. Windows 11 leaves the categories in its history empty, so the
/// title has to say it: "Intel Corporation Display Driver Update (31.0.101.2125)", "Intel - Net -
/// 12.19.2.45".
fn driver_title(title: &str) -> bool {
    let t = title.to_lowercase();
    let parts: Vec<&str> = title.split(" - ").collect();
    let version = |v: &str| v.contains('.') && v.chars().all(|c| c.is_ascii_digit() || c == '.');
    kb_in(title).is_none()
        && (t.contains("driver update")
            || parts.len() >= 3 && parts.last().is_some_and(|v| version(v.trim())))
}

/// A title without its KB number, which the store shows beside it: in brackets, or as in
/// "<name> - KB2267602 (Version 1.467.173.0) - Current Channel (Broad)", where only the name says
/// something to people.
fn name_of(title: &str, kb: Option<&str>) -> String {
    let short = match kb {
        Some(kb) => match title.split_once(&format!(" - KB{kb}")) {
            Some((name, _)) if !name.trim().is_empty() => name.to_string(),
            _ => title.replace(&format!("(KB{kb})"), ""),
        },
        None => title.to_string(),
    };
    let words: Vec<&str> = short.split_whitespace().collect();
    words.join(" ").chars().take(100).collect()
}

fn store_id(kb: Option<&str>, other: &str) -> String {
    match kb {
        Some(kb) => format!("{PREFIX}kb{kb}"),
        None => format!("{PREFIX}{}", other.to_ascii_lowercase()),
    }
}

/// "Windows Update error 0x80070643".
fn error(hresult: i64) -> String {
    format!("Windows Update error {:#010x}", hresult as i32 as u32)
}

fn parse(line: &str) -> Option<Past> {
    let mut f = line.trim_end().splitn(8, '\t');
    let at = f.next()?.trim_start_matches('\u{feff}').parse().ok()?;
    let operation: i64 = f.next()?.parse().ok()?;
    let result: i64 = f.next()?.parse().ok()?;
    let hresult: i64 = f.next()?.parse().ok()?;
    let (update, client, classes) = (f.next()?, f.next()?, f.next()?.to_ascii_lowercase());
    let title = f.next()?.trim();
    let is = |c: &str| classes.split(',').any(|x| x == c);
    let ours = client == "MyDM Agent";
    let driver = is(DRIVERS) || driver_title(title);
    // MyDM's own driver updates are in the store as drivers.
    if title.is_empty() || ours && driver {
        return None;
    }
    // Not started and in progress (0, 1) are no results yet; 5 is "stopped".
    let did = match (operation, result) {
        (1, 2 | 3) => Did::Installed,
        (2, 2 | 3) => Did::Removed,
        (1, 4) => Did::Failed,
        _ => return None,
    };
    let kb = kb_in(title);
    let icon = if is(DEFINITIONS) {
        "antivirus"
    } else if driver {
        store_icons::kind_for_driver(None, title)
    } else if is(UPGRADES) {
        "feature_update"
    } else {
        store_icons::kind_for_windows_update(title, SECURITY.iter().any(|c| is(c)))
    };
    Some(Past {
        at,
        did,
        id: store_id(kb.as_deref(), update),
        name: name_of(title, kb.as_deref()),
        icon,
        detail: (did == Did::Failed).then(|| error(hresult)),
        ours,
        definitions: is(DEFINITIONS) || kb.as_deref() == Some("2267602"),
        kb,
    })
}

/// Windows' update history, newest first.
fn read(sys: &dyn Sys) -> Result<Vec<Past>, String> {
    let args = ["-NoProfile", "-NonInteractive", "-Command", READ];
    let o = sys
        .run("powershell.exe", &args)
        .map_err(|e| e.to_string())?;
    if !o.ok() {
        return Err(o.text().chars().take(300).collect());
    }
    let mut past: Vec<Past> = o.stdout.lines().filter_map(parse).collect();
    past.sort_by_key(|p| std::cmp::Reverse(p.at));
    Ok(past)
}

/// Reads Windows' update history when it is time (or `now_please`); what it says when it was read.
pub fn refresh(sys: &dyn Sys, now: DateTime<Utc>, now_please: bool) -> Option<Vec<Past>> {
    if sys.platform() != Platform::Windows {
        return None;
    }
    let due = match &*LAST.lock().unwrap_or_else(|e| e.into_inner()) {
        // Also when the clock went back.
        Some(r) => !(0..EVERY_HOURS).contains(&(now - r.at).num_hours()),
        None => true,
    };
    if !due && !now_please {
        return None;
    }
    let read = read(sys);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    match read {
        Ok(past) => {
            *last = Some(Read {
                at: now,
                past: past.clone(),
            });
            Some(past)
        }
        Err(e) => {
            tracing::warn!(error = %e, "Windows' update history");
            // What was read before stays; not again in the next round.
            let past = last.take().map(|r| r.past).unwrap_or_default();
            *last = Some(Read { at: now, past });
            None
        }
    }
}

/// Whether MyDM installed or tried an update since `since`.
pub fn changed(applied: &std::collections::BTreeMap<String, Value>, since: DateTime<Utc>) -> bool {
    applied.iter().any(|(k, r)| {
        k.split('#').next() == Some(TYPE)
            && r["installed"].as_array().is_some_and(|a| !a.is_empty())
            && r["scanned_at"]
                .as_str()
                .and_then(|t| t.parse::<DateTime<Utc>>().ok())
                .is_some_and(|t| t >= since)
    })
}

/// The Windows updates for the store's list: those that wait or didn't work first, then the ones
/// installed last (`mdm_core::store::page` keeps them below the apps).
pub fn list(st: &crate::state::State, merged: &MergedPolicy) -> Vec<StoreApp> {
    let last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let past = last.as_ref().map(|r| r.past.as_slice()).unwrap_or_default();
    let busy = INSTALLING.lock().unwrap_or_else(|e| e.into_inner()).clone();
    listed(st, merged, past, &busy, crate::clock::now())
        .into_iter()
        .map(|(a, _)| a)
        .collect()
}

/// The icon of a listed update.
pub fn icon_of(st: &crate::state::State, merged: &MergedPolicy, id: &str) -> Option<&'static str> {
    if !id.starts_with(PREFIX) {
        return None;
    }
    let last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let past = last.as_ref().map(|r| r.past.as_slice()).unwrap_or_default();
    listed(st, merged, past, &BTreeSet::new(), crate::clock::now())
        .into_iter()
        .find(|(a, _)| a.id == id)
        .map(|(_, icon)| icon)
}

fn entry(id: String, name: String, kb: Option<String>, state: StoreState) -> StoreApp {
    let kb = kb.map(|k| format!("KB{k}"));
    StoreApp {
        installed_version: (state == StoreState::Installed)
            .then(|| kb.clone())
            .flatten(),
        id,
        name,
        version: kb,
        state,
        kind: Some(KIND.into()),
        category: Some(mdm_core::store::WINDOWS_UPDATES.into()),
        has_icon: true,
        required: true,
        ..Default::default()
    }
}

fn listed(
    st: &crate::state::State,
    merged: &MergedPolicy,
    past: &[Past],
    busy: &BTreeSet<String>,
    now: DateTime<Utc>,
) -> Vec<(StoreApp, &'static str)> {
    let mut out = vec![];
    let mut seen = BTreeSet::new();
    for m in &merged.settings {
        let s = &m.setting;
        if s.type_name() != TYPE {
            continue;
        }
        let Some(rec) = st.applied.get(&format!("{TYPE}#{}", s.id)) else {
            continue;
        };
        for a in s.value["install"].as_array().into_iter().flatten() {
            let Some(update) = a["update_id"].as_str().map(str::to_ascii_lowercase) else {
                continue;
            };
            let find = |key: &str| {
                let all = rec[key].as_array()?;
                all.iter().find(|x| x["id"].as_str() == Some(&update))
            };
            // Only what the scan found missing: other updates in the policy are for other PCs.
            let Some(missing) = find("missing") else {
                continue;
            };
            let title = a["title"]
                .as_str()
                .or(missing["title"].as_str())
                .unwrap_or("Windows update");
            let kb = a["kb"].as_str().map(String::from).or_else(|| kb_in(title));
            let progress = a["files"].as_array().into_iter().flatten().find_map(|f| {
                let sha = f["sha256"].as_str()?;
                crate::progress::get(sha)
            });
            let tried = find("installed");
            let done = tried.is_some_and(|t| matches!(t["result"].as_i64(), Some(2 | 3)));
            let state = if busy.contains(&update) || progress.is_some() {
                StoreState::Installing
            } else if done {
                StoreState::Installed
            } else if tried.is_some() {
                StoreState::Failed
            } else {
                StoreState::Available
            };
            let id = store_id(kb.as_deref(), &update);
            if !seen.insert(id.clone()) {
                continue;
            }
            let mut app = entry(id, name_of(title, kb.as_deref()), kb, state);
            app.progress = match state {
                StoreState::Installing if busy.contains(&update) => Some(InstallProgress {
                    phase: InstallPhase::Installing,
                    ..Default::default()
                }),
                _ => progress,
            };
            app.detail = tried
                .filter(|_| state == StoreState::Failed)
                .map(|t| error(t["hresult"].as_i64().unwrap_or_default()));
            let security = missing["security"] == true;
            out.push((app, store_icons::kind_for_windows_update(title, security)));
        }
    }
    let mut installed = 0;
    for p in past {
        let state = match p.did {
            Did::Installed => StoreState::Installed,
            Did::Failed if (now - p.at).num_days() < FAILED_DAYS => StoreState::Failed,
            _ => StoreState::Unknown,
        };
        // The newest line of an update says how it is now.
        if !seen.insert(p.id.clone()) || state == StoreState::Unknown {
            continue;
        }
        if state == StoreState::Installed {
            installed += 1;
            if installed > MAX_INSTALLED {
                break;
            }
        }
        let mut app = entry(p.id.clone(), p.name.clone(), p.kb.clone(), state);
        app.detail = p.detail.clone();
        out.push((app, p.icon));
    }
    out.sort_by_key(|(a, _)| a.state == StoreState::Installed);
    out
}

#[cfg(test)]
#[path = "store_updates_tests.rs"]
mod tests;
