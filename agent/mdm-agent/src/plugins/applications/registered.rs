// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What an EXE installer really wrote under Apps and features, where a feed only knows the
//! package's title and version (docs/design/app-lifecycle-and-internal-app-store.md, "What an
//! installer registers").
//!
//! The entries before and after the install are compared. The one the install added or changed is
//! kept in the setting's record as `registered` (`title`, `sha256`, `name`, `version`): the app is
//! then found by that name, its version counts as the package's, and removing the app takes
//! exactly that entry. An installer that leaves no trace isn't run in every round: `tried` keeps
//! it from running again for a day.

use super::{arp_entries, detect, same_version, App, ArpEntry};
use crate::sys::Sys;
use serde_json::{json, Value};
use std::time::Duration;

/// Some installers end before the program they started has finished: how often and how long the
/// agent waits for the entry.
const WAITS: usize = 6;
const WAIT: Duration = Duration::from_secs(5);
/// An installer that didn't do its work runs again after this many seconds.
const RETRY_SECS: i64 = 24 * 3600;
/// Words that say nothing about which app it is.
const COMMON: [&str; 12] = [
    "microsoft",
    "windows",
    "desktop",
    "software",
    "version",
    "edition",
    "setup",
    "installer",
    "bit",
    "x64",
    "x86",
    "the",
];
/// What installers bring along for their app: never taken for an app that isn't one itself.
const BROUGHT: [&str; 4] = ["redistributable", "runtime", "webview", "maintenance"];

/// How a setting names its app: the names to look for, and what the admin sees.
pub(super) struct Title<'a> {
    pub names: &'a [String],
    pub prefix: bool,
    pub app: &'a str,
}

impl Title<'_> {
    fn key(&self) -> String {
        self.names.join("\n")
    }
}

/// The names of an app setting (`display_name`).
pub(super) fn names(a: &App) -> Vec<String> {
    a.display_name.iter().cloned().collect()
}

/// What an earlier install of the same app registered.
pub(super) fn known<'a>(prev: Option<&'a Value>, t: &Title) -> Option<&'a Value> {
    prev.map(|p| &p["registered"])
        .filter(|r| r["title"].as_str() == Some(&t.key()) && r["name"].is_string())
}

/// `a`, looked for by exactly the name its install registered.
pub(super) fn by_name(a: &App, registered: Option<&Value>) -> Option<App> {
    let name = registered?["name"].as_str()?;
    Some(App {
        display_name: Some(name.into()),
        display_prefix: false,
        ..a.clone()
    })
}

/// The version found, as the package calls it: where this very package registered another one,
/// that is the version the setting wants.
pub(super) fn as_packaged(
    registered: Option<&Value>,
    a: &App,
    found: Option<String>,
) -> Option<String> {
    let ours = registered.is_some_and(|r| {
        a.sha256.is_some()
            && r["sha256"].as_str() == a.sha256.as_deref()
            && r["version"].as_str() == found.as_deref()
    });
    match (&a.version, ours) {
        (Some(v), true) => Some(v.clone()),
        _ => found,
    }
}

/// The apps under Apps and features after an install that weren't there before with this version.
fn added(before: &[ArpEntry], after: Vec<ArpEntry>) -> Vec<ArpEntry> {
    after
        .into_iter()
        .filter(|e| {
            !before
                .iter()
                .any(|b| b.name == e.name && b.version == e.version)
        })
        .collect()
}

fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 3)
        .map(str::to_lowercase)
        .filter(|w| !COMMON.contains(&w.as_str()) && !w.chars().all(|c| c.is_ascii_digit()))
        .collect()
}

/// Which of the added entries is the app: one with its name, else the only best match of words.
/// Nothing is guessed: an entry that shares no word with the app may belong to something else
/// that was installed at the same moment.
fn pick<'a>(t: &Title, new: &'a [ArpEntry]) -> Option<&'a ArpEntry> {
    let named = |e: &&ArpEntry| {
        t.names
            .iter()
            .any(|n| mdm_core::installed_name::is(n, t.prefix, &e.name))
    };
    // The parts of a bundle come after its own entry.
    if let Some(e) = [false, true]
        .into_iter()
        .find_map(|part| new.iter().filter(named).find(|e| e.msi == part))
    {
        return Some(e);
    }
    let want: Vec<String> = t
        .names
        .iter()
        .flat_map(|n| words(n))
        .chain(words(t.app))
        .collect();
    let score = |e: &ArpEntry| {
        let mut w = words(&e.name);
        if w.iter()
            .any(|w| BROUGHT.contains(&w.as_str()) && !want.contains(w))
        {
            return 0;
        }
        w.sort();
        w.dedup();
        w.iter().filter(|w| want.contains(w)).count()
    };
    let best = new.iter().map(score).max().filter(|&n| n > 0)?;
    for part in [false, true] {
        let mut top: Vec<&ArpEntry> = new
            .iter()
            .filter(|e| e.msi == part && score(e) == best)
            .collect();
        top.dedup_by(|a, b| a.name == b.name);
        match top.as_slice() {
            [] => {}
            [only] => return Some(only),
            _ => return None,
        }
    }
    None
}

/// What an install left behind.
pub(super) struct Left {
    /// The installed version, as Windows lists it.
    pub found: Option<String>,
    /// The entry it added or changed for the app.
    pub entry: Option<ArpEntry>,
    /// Every entry it added or changed.
    pub new: Vec<ArpEntry>,
}

impl Left {
    /// The version found is what this package registers.
    pub fn is_packages(&self) -> bool {
        self.entry
            .as_ref()
            .is_some_and(|e| self.found.as_deref() == Some(&e.version))
    }

    pub fn record(&self, t: &Title, a: &App) -> Option<Value> {
        let e = self.entry.as_ref()?;
        Some(json!({"title": t.key(), "sha256": a.sha256, "name": e.name, "version": e.version}))
    }
}

/// Looks for the app after its installer ended, and waits a little for one that works on.
pub(super) fn settle(
    sys: &dyn Sys,
    t: &Title,
    a: &App,
    before: Option<&[ArpEntry]>,
    restart: bool,
    look: &dyn Fn() -> Option<String>,
) -> Left {
    let mut waits = 0;
    loop {
        let mut found = look();
        let new = before
            .and_then(|b| Some(added(b, arp_entries(sys)?)))
            .unwrap_or_default();
        let entry = pick(t, &new).cloned();
        if found.is_none() {
            found = entry.as_ref().map(|e| e.version.clone());
        }
        let right = match (&found, &a.version) {
            (Some(v), Some(w)) => same_version(v, w),
            (Some(_), None) => true,
            (None, _) => false,
        };
        if right || entry.is_some() || restart || waits == WAITS {
            return Left { found, entry, new };
        }
        waits += 1;
        sys.pause(WAIT);
    }
}

/// Finds the app by the setting's names, else by the name an earlier install registered.
pub(super) fn find(sys: &dyn Sys, a: &App, registered: Option<&Value>) -> Option<String> {
    detect(sys, a).or_else(|| detect(sys, &by_name(a, registered)?))
}

/// Why the app isn't found, with what the install did add.
pub(super) fn missing(app: &str, new: &[ArpEntry]) -> String {
    let mut names: Vec<&str> = new.iter().map(|e| e.name.as_str()).collect();
    names.dedup();
    let more = match names.as_slice() {
        [] => "it added nothing under Apps and features, so its install options may be wrong"
            .to_string(),
        n => format!(
            "it added {} under Apps and features: set the installed name if that is the app",
            n.iter()
                .take(3)
                .map(|n| format!("\"{n}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    format!("the installer finished but {app} is not detected; {more}")
}

/// Written when an installer ran and the app isn't there at the wanted version.
pub(super) fn tried(value: &Value, found: Option<&str>, why: &str) -> Value {
    json!({"at": crate::clock::now().timestamp(), "what": what(value), "found": found, "why": why})
}

/// What another try would run and look for.
fn what(value: &Value) -> Value {
    json!([
        value.pointer("/mdm/sha256"),
        value["version"],
        value["install_args"],
        value["display_name"],
        value["display_name_match"],
        value["detect"],
        value.pointer("/mdm/uninstall_key")
    ])
}

/// The failure of the same installer within the last day, unless something changed since.
pub(super) fn tried_lately<'a>(
    prev: Option<&'a Value>,
    value: &Value,
    found: Option<&str>,
) -> Option<(&'a Value, &'a str)> {
    let t = &prev?["tried"];
    let ago = crate::clock::now().timestamp() - t["at"].as_i64()?;
    ((0..RETRY_SECS).contains(&ago) && t["what"] == what(value) && t["found"].as_str() == found)
        .then_some((t, t["why"].as_str()?))
}

#[cfg(test)]
#[path = "registered_tests.rs"]
mod tests;
