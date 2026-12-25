// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Editing configuration files the agent shares with the system: the agent's lines live in one
//! marked block at the end, and lines it overrides are commented out with a marker, so removing
//! the setting gives back the file exactly as it was.

use crate::sys::Sys;
use serde_json::{Map, Value};
use std::path::Path;

pub const BEGIN: &str = "# BEGIN MyDM (managed by the MyDM agent; do not edit)";
pub const END: &str = "# END MyDM";
pub const OFF: &str = "#mydm# ";

fn key_of(line: &str) -> Option<&str> {
    let t = line.trim_start();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    t.split(|c: char| c == '=' || c.is_whitespace())
        .next()
        .filter(|k| !k.is_empty())
}

/// Takes the parameters out of `before` (what each was before the setting) that the setting no
/// longer names, so that they can go back.
pub fn take_dropped(
    before: &mut Map<String, Value>,
    want: &[(String, String)],
) -> Map<String, Value> {
    let (kept, dropped) = std::mem::take(before)
        .into_iter()
        .partition(|(k, _)| want.iter().any(|(w, _)| w == k));
    *before = kept;
    dropped
}

/// The file without anything the agent added.
pub fn unset(content: &str) -> String {
    let mut out = vec![];
    let mut in_block = false;
    for line in content.lines() {
        if line == BEGIN {
            in_block = true;
            continue;
        }
        if in_block {
            if line == END {
                in_block = false;
            }
            continue;
        }
        out.push(line.strip_prefix(OFF).unwrap_or(line));
    }
    join(&out)
}

/// The file with `keys` managed: other definitions of those keys commented out, the agent's
/// lines in the block. `sep` goes between key and value (`" = "` or `" "`); an empty value writes
/// the key alone (a flag).
pub fn set(content: &str, keys: &[(String, String)], sep: &str) -> String {
    set_off(content, keys, sep, &[])
}

/// Like [`set`], and also comments out lines of the keys in `also_off` (e.g. chrony's `pool`
/// lines when the agent sets `server` lines).
pub fn set_off(content: &str, keys: &[(String, String)], sep: &str, also_off: &[&str]) -> String {
    let base = unset(content);
    let mut out: Vec<String> = vec![];
    for line in base.lines() {
        if key_of(line).is_some_and(|k| keys.iter().any(|(n, _)| n == k) || also_off.contains(&k)) {
            out.push(format!("{OFF}{line}"));
        } else {
            out.push(line.to_string());
        }
    }
    if !keys.is_empty() {
        out.push(BEGIN.into());
        for (k, v) in keys {
            out.push(if v.is_empty() {
                k.clone()
            } else {
                format!("{k}{sep}{v}")
            });
        }
        out.push(END.into());
    }
    join(&out)
}

fn join<S: AsRef<str>>(lines: &[S]) -> String {
    let mut s = lines
        .iter()
        .map(|l| l.as_ref())
        .collect::<Vec<_>>()
        .join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    s
}

/// Make `path` manage `keys`; returns whether the file changed.
pub fn apply_keys(
    sys: &dyn Sys,
    path: &str,
    keys: &[(String, String)],
    sep: &str,
) -> std::io::Result<bool> {
    let p = Path::new(path);
    let cur = sys.read_string(p)?.unwrap_or_default();
    let new = set(&cur, keys, sep);
    if new == cur {
        return Ok(false);
    }
    sys.write(p, new.as_bytes(), 0o644)?;
    Ok(true)
}

/// Undo [`apply_keys`].
pub fn remove_keys(sys: &dyn Sys, path: &str) -> std::io::Result<()> {
    let p = Path::new(path);
    if let Some(cur) = sys.read_string(p)? {
        let new = unset(&cur);
        if new != cur {
            sys.write(p, new.as_bytes(), 0o644)?;
        }
    }
    Ok(())
}

/// Write a whole file the agent owns; returns whether it changed.
pub fn apply_file(sys: &dyn Sys, path: &str, content: &str, mode: u32) -> std::io::Result<bool> {
    let p = Path::new(path);
    if sys.read_string(p)?.as_deref() == Some(content) {
        return Ok(false);
    }
    sys.write(p, content.as_bytes(), mode)?;
    Ok(true)
}

/// A setting id made safe for a file name.
pub fn file_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(64)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_and_unset_round_trip() {
        let orig = "# comment\ndeny = 3\nunlock_time = 600\nsilent\n";
        let keys = vec![
            ("deny".to_string(), "5".to_string()),
            ("even_deny_root".to_string(), String::new()),
        ];
        let s = set(orig, &keys, " = ");
        assert_eq!(s, format!("# comment\n{OFF}deny = 3\nunlock_time = 600\nsilent\n{BEGIN}\ndeny = 5\neven_deny_root\n{END}\n"));
        assert_eq!(set(&s, &keys, " = "), s, "idempotent");
        assert_eq!(unset(&s), orig);
        assert_eq!(unset(&set("", &keys, " = ")), "");
    }

    #[test]
    fn whitespace_separated_files() {
        let orig = "PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS 0\n";
        let s = set(orig, &[("PASS_MAX_DAYS".into(), "90".into())], " ");
        assert!(s.starts_with(&format!("{OFF}PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS 0\n")));
        assert!(s.contains("\nPASS_MAX_DAYS 90\n"));
        assert_eq!(unset(&s), orig);
    }
}
