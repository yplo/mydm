// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.shortcuts@1` (docs/design/windows-group-policy-without-a-domain.md, contract §74):
//! shortcuts on every person's desktop and in the Start menu. What a name, a target and an icon
//! may be, checked by the server at publish and by the agent before it writes anything.

use crate::archive_app::check_part;
use crate::mapped_drives::check_unc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub const SETTING_TYPE: &str = "windows.shortcuts@1";
pub const TYPE_NAME: &str = "windows.shortcuts";
pub const MAX_SHORTCUTS: usize = 100;
pub const MAX_NAME: usize = 80;
pub const MAX_ARGUMENTS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    Desktop,
    StartMenu,
    /// A place a newer server knows: the setting fails, nothing is guessed.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub name: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub arguments: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub icon: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub icon_index: u16,
    pub places: Vec<Place>,
}

fn is_zero(n: &u16) -> bool {
    *n == 0
}

/// What a target is, which decides how the shortcut is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// `https://…`, written as an Internet shortcut (`.url`).
    Web,
    /// `\\server\share\…`, opened by Explorer as the person; the service never touches it.
    Share,
    /// `C:\…`, on the device.
    Local,
}

fn check_web(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("a web address must start with https://")?;
    if url.len() > 2048 || !url.bytes().all(|b| b.is_ascii_graphic() && b != b'"') {
        return Err("a web address is at most 2048 plain characters without spaces".into());
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || host.contains(['@', '\\']) {
        return Err("the web address needs a server name, without a user name".into());
    }
    Ok(())
}

/// `X:\…` with every part a name Windows allows.
fn check_local(path: &str) -> Result<(), String> {
    let b = path.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || &b[1..3] != b":\\" {
        return Err(r"must be a full path such as C:\Program Files\App\app.exe".into());
    }
    if path.chars().count() > 250 {
        return Err("is longer than 250 characters".into());
    }
    if path.contains('%') {
        return Err("can't contain %, variables aren't filled in".into());
    }
    let rest = path[3..].strip_suffix('\\').unwrap_or(&path[3..]);
    if rest.is_empty() {
        return Ok(());
    }
    for part in rest.split('\\') {
        check_part(part).map_err(|why| format!("{part:?} {why}"))?;
    }
    Ok(())
}

pub fn target(t: &str) -> Result<Target, String> {
    if t.starts_with(r"\\") {
        check_unc(t).map(|()| Target::Share)
    } else if t.contains("://") {
        check_web(t).map(|()| Target::Web)
    } else {
        check_local(t).map(|()| Target::Local)
    }
}

impl Item {
    pub fn check(&self) -> Result<(), String> {
        let n = &self.name;
        check_part(n).map_err(|why| format!("the name {n:?} {why}"))?;
        if n.chars().count() > MAX_NAME || n.starts_with(' ') {
            return Err(format!(
                "the name {n:?} starts with a space or is longer than {MAX_NAME} characters"
            ));
        }
        let kind = target(&self.target).map_err(|e| format!("the target of {n:?}: {e}"))?;
        if self.arguments.chars().count() > MAX_ARGUMENTS
            || self.arguments.chars().any(char::is_control)
        {
            return Err(format!("the arguments of {n:?} are too long"));
        }
        if !self.arguments.is_empty()
            && !(kind == Target::Local && self.target.to_ascii_lowercase().ends_with(".exe"))
        {
            return Err(format!(
                "{n:?} has arguments, but its target isn't a program (.exe) on the device"
            ));
        }
        if !self.icon.is_empty() {
            check_local(&self.icon).map_err(|e| format!("the icon of {n:?} {e}"))?;
            let i = self.icon.to_ascii_lowercase();
            if ![".ico", ".exe", ".dll"].iter().any(|e| i.ends_with(e)) {
                return Err(format!(
                    "the icon of {n:?} must be an .ico, .exe or .dll file"
                ));
            }
            // Internet shortcuts are text in the device's own code page.
            if kind == Target::Web && !self.icon.is_ascii() {
                return Err(format!(
                    "the icon path of {n:?} can only have plain letters for a web address"
                ));
            }
        }
        let places: BTreeSet<Place> = self.places.iter().copied().collect();
        if places.is_empty() || places.contains(&Place::Unknown) {
            return Err(format!("{n:?} needs a place: desktop or start_menu"));
        }
        Ok(())
    }

    /// The file's name in its folder.
    pub fn file(&self) -> String {
        let ext = match target(&self.target) {
            Ok(Target::Web) => "url",
            _ => "lnk",
        };
        format!("{}.{ext}", self.name)
    }
}

/// The setting's shortcuts, checked.
pub fn parse(value: &Value) -> Result<Vec<Item>, String> {
    let list = value.get("shortcuts").cloned().unwrap_or(Value::Null);
    let list: Vec<Item> = serde_json::from_value(list).map_err(|e| e.to_string())?;
    if list.is_empty() || list.len() > MAX_SHORTCUTS {
        return Err(format!("1 to {MAX_SHORTCUTS} shortcuts are needed"));
    }
    let mut names = BTreeSet::new();
    for s in &list {
        s.check()?;
        if !names.insert(s.name.to_lowercase()) {
            return Err(format!("two shortcuts are named {:?}", s.name));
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn one(name: &str, target: &str) -> Value {
        json!({"shortcuts": [{"name": name, "target": target, "places": ["desktop"]}]})
    }

    #[test]
    fn targets_are_told_apart() {
        assert_eq!(target(r"C:\Program Files\App\app.exe"), Ok(Target::Local));
        assert_eq!(target(r"D:\"), Ok(Target::Local));
        assert_eq!(target(r"\\files\team\Handbook.pdf"), Ok(Target::Share));
        assert_eq!(target("https://intranet.example/a?b=c"), Ok(Target::Web));
        for bad in [
            "",
            "app.exe",
            r"C:app.exe",
            r"C:\a\..\b.exe",
            r"C:\a/b.exe",
            r"C:\a\\b.exe",
            r"C:\%TEMP%\a.exe",
            r"C:\a\con.exe",
            "C:\\a\"b.exe",
            "http://intranet.example/",
            "file:///C:/a.exe",
            "https://",
            "https://user@evil.example/",
            "https://a.example/ b",
            "https://a.example/\r\nIconFile=x",
            r"\\?\C:\a.exe",
            r"\\files",
        ] {
            assert!(target(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn names_stay_in_their_folder() {
        assert!(parse(&one("Company handbook v1.2", "https://a.example/")).is_ok());
        for bad in [
            "",
            " a",
            "a ",
            "a.",
            "..",
            r"..\Startup\a",
            "a/b",
            "a:b",
            "CON",
            "lpt1.x",
            "a\nb",
        ] {
            assert!(parse(&one(bad, "https://a.example/")).is_err(), "{bad:?}");
        }
        assert!(parse(&one(&"n".repeat(81), "https://a.example/")).is_err());
    }

    #[test]
    fn lists_arguments_icons_and_places() {
        let two = json!({"shortcuts": [
            {"name": "App", "target": r"C:\a.exe", "places": ["desktop"]},
            {"name": "app", "target": r"C:\b.exe", "places": ["start_menu"]},
        ]});
        assert!(parse(&two).unwrap_err().contains("two shortcuts"));
        assert!(parse(&json!({"shortcuts": []})).is_err());
        assert!(parse(&json!({})).is_err());

        let with = |k: &str, v: Value, target: &str| {
            let mut s = one("A", target);
            s["shortcuts"][0][k] = v;
            parse(&s)
        };
        assert!(with("arguments", json!("/x \"a b\""), r"C:\a.exe").is_ok());
        assert!(with("arguments", json!("/x"), r"C:\a.pdf").is_err());
        assert!(with("arguments", json!("/x"), r"\\s\t\a.exe").is_err());
        assert!(with("icon", json!(r"C:\a.ico"), r"C:\a.exe").is_ok());
        assert!(with("icon", json!(r"\\s\t\a.ico"), r"C:\a.exe").is_err());
        assert!(with("icon", json!(r"C:\a.png"), r"C:\a.exe").is_err());
        assert!(with("icon", json!("C:\\\u{e4}.ico"), "https://a.example/").is_err());
        assert!(with("places", json!([]), r"C:\a.exe").is_err());
        assert!(with("places", json!(["startup"]), r"C:\a.exe").is_err());
    }

    #[test]
    fn web_addresses_get_url_files() {
        let f = |t: &str| parse(&one("A", t)).unwrap()[0].file();
        assert_eq!(f("https://a.example/"), "A.url");
        assert_eq!(f(r"C:\a.exe"), "A.lnk");
        assert_eq!(f(r"\\s\t"), "A.lnk");
        assert!(problem("windows.registry", &json!({})).is_none());
        assert!(problem(TYPE_NAME, &json!({})).is_some());
    }
}
