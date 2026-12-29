// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.mapped_drives@1` (docs/design/windows-group-policy-without-a-domain.md, contract §74):
//! network drives for everyone who signs in. The checks shared by the server and the agent, and
//! what the agent service and the tray tell each other (`agent_local@1`): the service passes on
//! the verified list, the tray connects the drives as the person and says how each went.

use crate::archive_app::check_part;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub const SETTING_TYPE: &str = "windows.mapped_drives@1";
pub const TYPE_NAME: &str = "windows.mapped_drives";
/// D to Z.
pub const MAX_DRIVES: usize = 23;
pub const MAX_LABEL: usize = 32;
const MAX_PATH: usize = 240;

/// One drive, in the setting and in `Status::mapped_drives`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappedDrive {
    /// `D` to `Z`.
    pub letter: String,
    /// `\\server\share` or a folder below it.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Connect again when it was disconnected during the session; off: once per sign-in.
    #[serde(default = "yes")]
    pub reconnect: bool,
}

fn yes() -> bool {
    true
}

/// How a drive is doing in one person's session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveState {
    Connected,
    /// The person disconnected it and `reconnect` is off.
    Disconnected,
    /// The letter belongs to a disk or to a drive the person made.
    LetterTaken,
    /// The share doesn't answer.
    Unreachable,
    /// The server didn't accept the person's own sign-in, or gives them no access.
    Refused,
    /// The drive's earlier address still has files open.
    InUse,
    #[serde(other)]
    Unknown,
}

/// One line of the tray's `drives_report`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveReport {
    pub letter: String,
    pub state: DriveState,
}

/// A share's address: `\\server\share[\folder…]`. No device paths (`\\?\`, `\\.\`), no WebDAV
/// (`server@SSL`, `DavWWWRoot`), which would send the sign-in over HTTP, and nothing that leads
/// out of the share.
pub fn check_unc(path: &str) -> Result<(), String> {
    let rest = path
        .strip_prefix(r"\\")
        .ok_or(r"must be a network address such as \\server\share")?;
    if path.chars().count() > MAX_PATH {
        return Err(format!("is longer than {MAX_PATH} characters"));
    }
    if path.contains('%') {
        return Err("can't contain %, variables aren't filled in".into());
    }
    let mut parts = rest.split('\\');
    let host = parts.next().unwrap_or_default();
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if host.len() > 253 || !host.split('.').all(label) {
        return Err(format!("{host:?} isn't a server name or IPv4 address"));
    }
    let mut share = None;
    for part in parts {
        check_part(part).map_err(|why| format!("{part:?} {why}"))?;
        share.get_or_insert(part);
    }
    match share {
        None => return Err(r"needs a share: \\server\share".into()),
        Some(s) if s.eq_ignore_ascii_case("davwwwroot") || s.eq_ignore_ascii_case("ipc$") => {
            return Err(format!("{s:?} isn't a file share"))
        }
        Some(_) => {}
    }
    Ok(())
}

impl MappedDrive {
    /// The letter as a character, once [`check`](Self::check) passed.
    pub fn letter(&self) -> Option<char> {
        let mut c = self.letter.chars();
        match (c.next(), c.next()) {
            (Some(l @ 'D'..='Z'), None) => Some(l),
            _ => None,
        }
    }

    pub fn check(&self) -> Result<(), String> {
        let l: String = self.letter.chars().take(8).collect();
        if self.letter().is_none() {
            return Err(format!("the drive letter {l:?} must be D to Z"));
        }
        check_unc(&self.path).map_err(|e| format!("the path of drive {l}: {e}"))?;
        if let Some(t) = &self.label {
            if t.trim().is_empty()
                || t.chars().count() > MAX_LABEL
                || t.chars().any(char::is_control)
            {
                return Err(format!(
                    "the label of drive {l} must be 1 to {MAX_LABEL} characters"
                ));
            }
        }
        Ok(())
    }

    /// Windows compares addresses without looking at capitals.
    pub fn is_at(&self, path: &str) -> bool {
        self.path.to_lowercase() == path.to_lowercase()
    }
}

/// The setting's drives, checked.
pub fn parse(value: &Value) -> Result<Vec<MappedDrive>, String> {
    let list = value.get("drives").cloned().unwrap_or(Value::Null);
    let list: Vec<MappedDrive> = serde_json::from_value(list).map_err(|e| e.to_string())?;
    if list.is_empty() || list.len() > MAX_DRIVES {
        return Err(format!("1 to {MAX_DRIVES} drives are needed"));
    }
    let mut letters = BTreeSet::new();
    for d in &list {
        d.check()?;
        if !letters.insert(d.letter()) {
            return Err(format!("drive {} is there twice", d.letter));
        }
    }
    Ok(list)
}

/// Why this setting can't be published, for the server.
pub fn problem(type_name: &str, value: &Value) -> Option<String> {
    (type_name == TYPE_NAME)
        .then(|| parse(value).err())
        .flatten()
}

/// The drives of all settings together; the first one wins a letter. A setting that can't be read
/// is left out (the agent reports it failed).
pub fn combine<'a>(values: impl IntoIterator<Item = &'a Value>) -> Vec<MappedDrive> {
    let mut out: Vec<MappedDrive> = vec![];
    for d in values.into_iter().filter_map(|v| parse(v).ok()).flatten() {
        if !out.iter().any(|o| o.letter == d.letter) {
            out.push(d);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn one(letter: &str, path: &str) -> Value {
        json!({"drives": [{"letter": letter, "path": path}]})
    }

    #[test]
    fn letters_are_d_to_z() {
        let d = parse(&one("S", r"\\files\team")).unwrap();
        assert_eq!(d[0].letter(), Some('S'));
        assert!(d[0].reconnect && d[0].label.is_none());
        for bad in ["A", "B", "C", "s", "S:", "", "SS", "1", "\u{c4}"] {
            assert!(parse(&one(bad, r"\\files\team")).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn addresses() {
        for good in [
            r"\\files\team",
            r"\\files.corp.example\team$\2026\Budget plans",
            r"\\192.168.1.5\share",
            r"\\nas_1\Büro",
        ] {
            assert_eq!(check_unc(good), Ok(()), "{good}");
        }
        for bad in [
            "",
            r"C:\a",
            "//files/team",
            r"\\files",
            r"\\files\",
            r"\\files\team\",
            r"\\files\team\..\other",
            r"\\files\te/am",
            r"\\?\C:\a",
            r"\\.\pipe\a",
            r"\\files@SSL\team",
            r"\\files@8080\team",
            r"\\files\DavWWWRoot\a",
            r"\\files\IPC$",
            r"\\files\a:b",
            r"\\files\%USERNAME%",
            "\\\\files\\a\"b",
            "\\\\files\\a\nb",
            r"\\-files\a",
            r"\\fi les\a",
        ] {
            assert!(check_unc(bad).is_err(), "{bad:?}");
        }
        assert!(check_unc(&format!(r"\\files\{}", "a".repeat(240))).is_err());
    }

    #[test]
    fn lists_and_labels() {
        let two = json!({"drives": [
            {"letter": "S", "path": r"\\a\b"}, {"letter": "S", "path": r"\\a\c"}]});
        assert!(parse(&two).unwrap_err().contains("twice"));
        assert!(parse(&json!({"drives": []})).is_err());
        assert!(parse(&json!({})).is_err());
        let mut v = one("S", r"\\a\b");
        for (label, ok) in [("Team files", true), ("", false), ("a\u{7}", false)] {
            v["drives"][0]["label"] = json!(label);
            assert_eq!(parse(&v).is_ok(), ok, "{label:?}");
        }
        // Fields a newer server adds are ignored.
        let mut v = one("S", r"\\a\b");
        v["drives"][0]["later"] = json!(1);
        assert!(parse(&v).is_ok());
    }

    #[test]
    fn the_first_setting_wins_a_letter() {
        let (a, b, bad) = (
            one("S", r"\\a\b"),
            json!({"drives": [{"letter": "S", "path": r"\\x\y"}, {"letter": "T", "path": r"\\x\t"}]}),
            one("C", r"\\a\b"),
        );
        let all = combine([&bad, &a, &b]);
        let got: Vec<(&str, &str)> = all
            .iter()
            .map(|d| (d.letter.as_str(), d.path.as_str()))
            .collect();
        assert_eq!(got, [("S", r"\\a\b"), ("T", r"\\x\t")]);
        assert!(all[0].is_at(r"\\A\B"));
    }

    #[test]
    fn unknown_states_are_read() {
        let r: DriveReport =
            serde_json::from_value(json!({"letter": "S", "state": "new"})).unwrap();
        assert_eq!(r.state, DriveState::Unknown);
    }
}
