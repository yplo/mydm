// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.shortcuts@1` (docs/design/windows-group-policy-without-a-domain.md, contract §74):
//! shortcuts on everyone's desktop and in everyone's Start menu, written by the service into the
//! folders for all users, where only administrators can change them.
//!
//! A list of the files the agent made (`shortcuts.json` in the machine's state folder) decides
//! what is ours: a file that isn't in it is never replaced or deleted, and a file is written down
//! before it is made, so a crash leaves nothing without an owner. Shares are opened by Explorer as
//! the person; the service never reads one.

use crate::plugins::{Applied, Plugin};
use crate::sys::{Shortcut, Sys};
use mdm_core::policy::SettingState;
use mdm_core::shortcuts::{self, Item, Place, Target};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub struct Shortcuts;

const DESKTOP: &str = r"C:\Users\Public\Desktop";
const START_MENU: &str = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs";
const EXPLORER: &str = r"C:\Windows\explorer.exe";

/// One file the agent made.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Made {
    /// The setting it belongs to; empty after a new enrollment: any setting may take it over.
    id: String,
    path: String,
    /// What it was made from, and the file's hash then; empty while it is being written.
    #[serde(default)]
    from: Value,
    #[serde(default)]
    sha256: String,
}

/// By the path in small letters, as Windows compares names.
type Book = BTreeMap<String, Made>;

fn book_path() -> PathBuf {
    crate::state::machine_dir().join("shortcuts.json")
}

fn load(sys: &dyn Sys) -> Result<Book, String> {
    match sys.read(&book_path()) {
        Ok(Some(b)) => serde_json::from_slice(&b)
            .map_err(|e| format!("the list of MyDM's shortcuts can't be read: {e}")),
        Ok(None) => Ok(Book::new()),
        Err(e) => Err(format!("the list of MyDM's shortcuts can't be read: {e}")),
    }
}

fn save(sys: &dyn Sys, book: &Book) -> Result<(), String> {
    let b = serde_json::to_vec_pretty(book).map_err(|e| e.to_string())?;
    sys.write(&book_path(), &b, 0o600)
        .map_err(|e| format!("the list of MyDM's shortcuts can't be saved: {e}"))
}

/// A new enrollment starts without records: what an earlier one made stays MyDM's, for whichever
/// setting names it next.
pub fn release(sys: &dyn Sys) {
    let Ok(mut book) = load(sys) else { return };
    if book.values().all(|m| m.id.is_empty()) {
        return;
    }
    for m in book.values_mut() {
        m.id.clear();
    }
    if let Err(e) = save(sys, &book) {
        tracing::warn!(error = %e, "shortcuts of the earlier enrollment");
    }
}

fn folder(place: Place) -> Option<&'static str> {
    match place {
        Place::Desktop => Some(DESKTOP),
        Place::StartMenu => Some(START_MENU),
        Place::Unknown => None,
    }
}

/// The text of an Internet shortcut. Every value was checked for line breaks before.
fn url_file(s: &Item) -> String {
    let mut out = format!("[InternetShortcut]\r\nURL={}\r\n", s.target);
    if !s.icon.is_empty() {
        out.push_str(&format!(
            "IconFile={}\r\nIconIndex={}\r\n",
            s.icon, s.icon_index
        ));
    }
    out
}

fn link(s: &Item, share: bool, path: &str) -> Shortcut {
    let (target, arguments, working_dir) = if share {
        // Setting a share as the link's own target would make the service look at it.
        (EXPLORER.to_string(), format!("\"{}\"", s.target), "")
    } else {
        let dir = match s.target.rsplit_once('\\') {
            Some((d, _)) if s.target.to_ascii_lowercase().ends_with(".exe") => d,
            _ => "",
        };
        (s.target.clone(), s.arguments.clone(), dir)
    };
    Shortcut {
        path: path.into(),
        target,
        arguments,
        icon: s.icon.clone().into(),
        icon_index: s.icon_index,
        working_dir: working_dir.into(),
        ..Default::default()
    }
}

fn write(sys: &dyn Sys, s: &Item, kind: Target, path: &str) -> Result<(), String> {
    match kind {
        Target::Web => sys.write(Path::new(path), url_file(s).as_bytes(), 0o644),
        k => sys.write_shortcut(&link(s, k == Target::Share, path)),
    }
    .map_err(|e| format!("{:?} can't be written: {e}", s.name))
}

/// One shortcut in one place; `Ok(true)` when it was written.
fn bring(sys: &dyn Sys, book: &mut Book, id: &str, s: &Item, path: &str) -> Result<bool, Note> {
    let kind = shortcuts::target(&s.target).map_err(Note::Failed)?;
    let key = path.to_lowercase();
    let there = sys.path_exists(Path::new(path));
    let mut from = serde_json::to_value(s).map_err(|e| Note::Failed(e.to_string()))?;
    // Where else it goes says nothing about this file.
    from["places"] = Value::Null;
    match book.get(&key) {
        Some(m) if !m.id.is_empty() && m.id != id => {
            return Err(Note::Waits(format!(
                "{:?} is in another shortcuts setting too",
                s.name
            )))
        }
        Some(m) => {
            if there
                && m.id == id
                && m.from == from
                && !m.sha256.is_empty()
                && sys.sha256_file(Path::new(path)).ok().as_ref() == Some(&m.sha256)
            {
                return Ok(false);
            }
        }
        None if there => {
            return Err(Note::Failed(format!(
                "a shortcut named {:?} that MyDM didn't make is already there; it was left alone",
                s.name
            )))
        }
        None => {}
    }
    if kind == Target::Local && !sys.path_exists(Path::new(&s.target)) {
        return Err(Note::Waits(format!(
            "{:?} waits: {} isn't on this device",
            s.name, s.target
        )));
    }
    let mut made = Made {
        id: id.into(),
        path: path.into(),
        ..Default::default()
    };
    book.insert(key.clone(), made.clone());
    save(sys, book).map_err(Note::Failed)?;
    write(sys, s, kind, path).map_err(Note::Failed)?;
    made.from = from;
    made.sha256 = sys.sha256_file(Path::new(path)).unwrap_or_default();
    book.insert(key, made);
    save(sys, book).map_err(Note::Failed)?;
    Ok(true)
}

enum Note {
    Failed(String),
    Waits(String),
}

/// Deletes this setting's files that `keep` doesn't name; whether there were any.
fn clear(
    sys: &dyn Sys,
    book: &mut Book,
    id: &str,
    keep: &BTreeSet<String>,
) -> Result<bool, String> {
    let gone: Vec<(String, String)> = book
        .iter()
        .filter(|(k, m)| m.id == id && !keep.contains(*k))
        .map(|(k, m)| (k.clone(), m.path.clone()))
        .collect();
    let mut error = None;
    for (key, path) in &gone {
        match sys.remove(Path::new(path)) {
            Ok(()) => {
                book.remove(key);
            }
            Err(e) => error = Some(format!("{path} can't be deleted: {e}")),
        }
    }
    if !gone.is_empty() {
        save(sys, book)?;
    }
    match error {
        Some(e) => Err(e),
        None => Ok(!gone.is_empty()),
    }
}

impl Plugin for Shortcuts {
    fn name(&self) -> &'static str {
        shortcuts::TYPE_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let record = Some(json!({ "id": id }));
        let list = match shortcuts::parse(value) {
            Ok(l) => l,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let mut book = match load(sys) {
            Ok(b) => b,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let files: Vec<(&Item, String)> = list
            .iter()
            .flat_map(|s| {
                let places: BTreeSet<Place> = s.places.iter().copied().collect();
                places
                    .into_iter()
                    .filter_map(folder)
                    .map(move |dir| (s, format!(r"{dir}\{}", s.file())))
            })
            .collect();
        let keep: BTreeSet<String> = files.iter().map(|(_, p)| p.to_lowercase()).collect();
        let (mut failed, mut waits) = (BTreeSet::new(), BTreeSet::new());
        let mut changed = match clear(sys, &mut book, id, &keep) {
            Ok(c) => c,
            Err(e) => {
                failed.insert(e);
                true
            }
        };
        for (s, path) in &files {
            match bring(sys, &mut book, id, s, path) {
                Ok(c) => changed |= c,
                Err(Note::Failed(e)) => {
                    failed.insert(e);
                }
                Err(Note::Waits(e)) => {
                    waits.insert(e);
                }
            }
        }
        let state = if !failed.is_empty() {
            SettingState::Failed
        } else if !waits.is_empty() {
            SettingState::Pending
        } else {
            return Applied::ok(changed, record);
        };
        let notes: Vec<String> = failed.into_iter().chain(waits).collect();
        Applied {
            state,
            detail: Some(notes.join("; ")),
            record,
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let id = record["id"].as_str().unwrap_or_default();
        if id.is_empty() {
            return Ok(());
        }
        clear(sys, &mut load(sys)?, id, &BTreeSet::new()).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const APP: &str = r"C:\Program Files\App\app.exe";
    const ON_DESKTOP: &str = r"C:\Users\Public\Desktop\App.lnk";
    const IN_MENU: &str = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\App.lnk";
    const WIKI: &str = r"C:\Users\Public\Desktop\Wiki.url";

    fn sys() -> FakeSys {
        let s = FakeSys::new(Platform::Windows);
        s.put(APP, "exe");
        s
    }

    fn app(places: Value) -> Value {
        json!({"shortcuts": [{"name": "App", "target": APP, "arguments": "/x", "places": places}]})
    }

    fn run(s: &FakeSys, id: &str, v: &Value) -> Applied {
        Shortcuts.apply(s, id, v, None)
    }

    fn made(s: &FakeSys, path: &str) -> Shortcut {
        serde_json::from_str(&s.file(path).expect(path)).unwrap()
    }

    #[test]
    fn writes_puts_back_and_removes() {
        let s = sys();
        let v = app(json!(["desktop", "start_menu"]));
        let a = run(&s, "a", &v);
        assert_eq!((a.state, a.detail), (SettingState::Applied, None));
        let l = made(&s, ON_DESKTOP);
        assert_eq!((l.target.as_str(), l.arguments.as_str()), (APP, "/x"));
        assert_eq!(l.working_dir, r"C:\Program Files\App");
        assert!(l.app_user_model_id.is_empty());
        assert!(s.file(IN_MENU).is_some());
        assert_eq!(run(&s, "a", &v).state, SettingState::Compliant);

        // Drift: changed, then deleted.
        let good = s.file(ON_DESKTOP).unwrap();
        s.put(ON_DESKTOP, "other");
        assert_eq!(run(&s, "a", &v).state, SettingState::Applied);
        assert_eq!(s.file(ON_DESKTOP).unwrap(), good);
        s.remove(Path::new(IN_MENU)).unwrap();
        assert_eq!(run(&s, "a", &v).state, SettingState::Applied);
        assert!(s.file(IN_MENU).is_some());

        // One place less, then the setting gone.
        let a = run(&s, "a", &app(json!(["desktop"])));
        assert_eq!(a.state, SettingState::Applied);
        assert!(s.file(IN_MENU).is_none() && s.file(ON_DESKTOP).is_some());
        Shortcuts.remove(&s, &a.record.unwrap()).unwrap();
        assert!(s.file(ON_DESKTOP).is_none());
    }

    #[test]
    fn a_shortcut_mydm_did_not_make_stays() {
        let s = sys();
        s.put(ON_DESKTOP, "theirs");
        let a = run(&s, "a", &app(json!(["desktop", "start_menu"])));
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("left alone"));
        assert!(s.file(IN_MENU).is_some(), "the other place still gets it");
        Shortcuts.remove(&s, &a.record.unwrap()).unwrap();
        assert_eq!(s.file(ON_DESKTOP).as_deref(), Some("theirs"));
        assert!(s.file(IN_MENU).is_none());
    }

    #[test]
    fn waits_for_the_program() {
        let s = FakeSys::new(Platform::Windows);
        let v = app(json!(["desktop"]));
        let a = run(&s, "a", &v);
        assert_eq!(a.state, SettingState::Pending);
        assert!(s.file(ON_DESKTOP).is_none());
        s.put(APP, "exe");
        assert_eq!(run(&s, "a", &v).state, SettingState::Applied);
    }

    #[test]
    fn web_addresses_and_shares() {
        let s = sys();
        let v = json!({"shortcuts": [
            {"name": "Wiki", "target": "https://wiki.example/", "icon": r"C:\a.ico", "icon_index": 2,
             "places": ["desktop"]},
            {"name": "App", "target": r"\\files\team\Plan 1.pdf", "places": ["desktop"]}]});
        assert_eq!(run(&s, "a", &v).state, SettingState::Applied);
        assert_eq!(
            s.file(WIKI).unwrap(),
            "[InternetShortcut]\r\nURL=https://wiki.example/\r\nIconFile=C:\\a.ico\r\nIconIndex=2\r\n"
        );
        let l = made(&s, ON_DESKTOP);
        assert_eq!(l.target, EXPLORER);
        assert_eq!(l.arguments, r#""\\files\team\Plan 1.pdf""#);
    }

    #[test]
    fn two_settings_share_a_name() {
        let s = sys();
        let v = app(json!(["desktop"]));
        let first = run(&s, "a", &v);
        assert_eq!(run(&s, "b", &v).state, SettingState::Pending);
        Shortcuts.remove(&s, &first.record.unwrap()).unwrap();
        assert_eq!(run(&s, "b", &v).state, SettingState::Applied);
        assert!(s.file(ON_DESKTOP).is_some());
    }

    /// A crash between the list and the file, and a new enrollment, leave nothing foreign.
    #[test]
    fn its_own_files_are_known_again() {
        let s = sys();
        let v = app(json!(["desktop"]));
        run(&s, "a", &v);
        let mut book = load(&s).unwrap();
        for m in book.values_mut() {
            m.sha256.clear();
        }
        save(&s, &book).unwrap();
        assert_eq!(run(&s, "a", &v).state, SettingState::Applied);
        release(&s);
        assert_eq!(run(&s, "b", &v).state, SettingState::Applied);
        assert_eq!(run(&s, "b", &v).state, SettingState::Compliant);
    }

    #[test]
    fn a_bad_value_or_list_changes_nothing() {
        let s = sys();
        let v = app(json!(["desktop"]));
        let rec = run(&s, "a", &v).record;
        let bad = json!({"shortcuts": [{"name": r"..\x", "target": APP, "places": ["desktop"]}]});
        let a = Shortcuts.apply(&s, "a", &bad, rec.as_ref());
        assert_eq!((a.state, a.record), (SettingState::Failed, rec.clone()));
        assert!(s.file(ON_DESKTOP).is_some());
        s.put(&book_path().to_string_lossy(), "{");
        assert_eq!(run(&s, "a", &v).state, SettingState::Failed);
        assert!(Shortcuts.remove(&s, &rec.unwrap()).is_err());
    }
}
