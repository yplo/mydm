// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Firefox profiles (docs/design/user-settings-sync.md, "Browser profiles"): found only through
//! `installs.ini` and `profiles.ini`, never by scanning folders. The default profile is the one
//! `installs.ini` names for an installation, else `profiles.ini`'s `Default=1` profile. This first
//! step syncs the default profile only (item keys `firefox|default|…`).

use super::apps::Env;
use std::path::{Path, PathBuf};

/// Firefox's process name (without `.exe`).
pub const PROCESSES: [&str; 1] = ["firefox"];

pub fn process_names() -> Vec<String> {
    PROCESSES.iter().map(|p| p.to_string()).collect()
}

/// Firefox's own folder for this person.
pub fn base(env: &Env) -> Option<PathBuf> {
    if cfg!(windows) {
        Some(env.roots.get("APPDATA")?.join("Mozilla").join("Firefox"))
    } else {
        Some(env.home.join(".mozilla").join("firefox"))
    }
}

/// `[section]` -> key=value lines of an INI file.
fn sections(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = vec![];
    for l in text.lines() {
        let l = l.trim();
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            out.push((s.to_string(), vec![]));
        } else if let Some((k, v)) = l.split_once('=') {
            if let Some(last) = out.last_mut() {
                last.1.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

fn get<'a>(kv: &'a [(String, String)], key: &str) -> Option<&'a str> {
    kv.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// A profile path from the INI files, kept inside Firefox's folder.
fn resolve(base: &Path, path: &str, relative: bool) -> Option<PathBuf> {
    let p = if relative {
        if path.split(['/', '\\']).any(|c| c == "..") {
            return None;
        }
        base.join(path)
    } else {
        PathBuf::from(path)
    };
    Some(p)
}

/// The default profile's folder, from the INI texts.
pub fn default_profile_in(
    base: &Path,
    installs: Option<&str>,
    profiles: Option<&str>,
) -> Option<PathBuf> {
    let profiles = profiles.map(sections).unwrap_or_default();
    // installs.ini: the first installation's Default= (a path relative to Firefox's folder).
    if let Some(d) = installs
        .map(sections)
        .unwrap_or_default()
        .iter()
        .find_map(|(_, kv)| get(kv, "Default").map(str::to_string))
    {
        // The profile entry tells whether that path is relative.
        let relative = profiles
            .iter()
            .find(|(_, kv)| get(kv, "Path") == Some(d.as_str()))
            .map(|(_, kv)| get(kv, "IsRelative") != Some("0"))
            .unwrap_or(true);
        return resolve(base, &d, relative);
    }
    // profiles.ini: an [Install…] section's Default=, else the profile marked Default=1.
    if let Some(d) = profiles
        .iter()
        .filter(|(s, _)| s.starts_with("Install"))
        .find_map(|(_, kv)| get(kv, "Default"))
    {
        return resolve(base, d, true);
    }
    profiles
        .iter()
        .filter(|(s, _)| s.starts_with("Profile"))
        .find(|(_, kv)| get(kv, "Default") == Some("1"))
        .or_else(|| profiles.iter().find(|(s, _)| s.starts_with("Profile")))
        .and_then(|(_, kv)| resolve(base, get(kv, "Path")?, get(kv, "IsRelative") != Some("0")))
}

/// The default profile on this PC, when Firefox is set up for this person.
pub fn default_profile(env: &Env) -> Option<PathBuf> {
    default_profile_at(base(env)?)
}

/// The default profile of a Mozilla app whose folder (with `profiles.ini`) is `base`
/// (Thunderbird uses the same files).
pub fn default_profile_at(base: PathBuf) -> Option<PathBuf> {
    let read = |n: &str| std::fs::read_to_string(base.join(n)).ok();
    let p = default_profile_in(
        &base,
        read("installs.ini").as_deref(),
        read("profiles.ini").as_deref(),
    )?;
    p.is_dir().then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_profile_from_the_ini_files() {
        let base = Path::new("/ff");
        let profiles = "[Profile1]\nName=default\nIsRelative=1\nPath=Profiles/aaa.default\nDefault=1\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/bbb.default-release\n\n[General]\nStartWithLastProfile=1\nVersion=2\n";
        let installs = "[308046B0AF4A39CB]\nDefault=Profiles/bbb.default-release\nLocked=1\n";
        assert_eq!(
            default_profile_in(base, Some(installs), Some(profiles)),
            Some(base.join("Profiles/bbb.default-release"))
        );
        assert_eq!(
            default_profile_in(base, None, Some(profiles)),
            Some(base.join("Profiles/aaa.default"))
        );
        assert_eq!(
            default_profile_in(base, Some("[X]\nDefault=../../etc\n"), None),
            None
        );
    }
}
