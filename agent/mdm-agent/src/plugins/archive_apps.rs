// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.archive_app@1`: apps that come as a zip file or a single program
//! (docs/design/archive-apps-and-script-packages.md). The agent unpacks them itself, so no
//! installer and no script runs:
//!
//! ```text
//! C:\Program Files\MyDM Apps\<folder>\<version>\...   the files
//! C:\Program Files\MyDM Apps\<folder>\current         junction to the version in use
//! C:\Program Files\MyDM Apps\<folder>\mydm-app.json   what the agent made ([`Book`])
//! ```
//!
//! The book lies with the app, not in the setting's record: an app that stays after its setting is
//! gone is still known when a setting names it again. Everything is written down before it is made,
//! so an interrupted change is finished in the next round and removal takes only what is listed.
//! An older version's folder goes once it can be renamed, which Windows refuses while a program
//! runs from it; no program is ever closed.

use super::{applications, Applied, Plugin};
use crate::app_origin::Installed;
use crate::archive::Package;
use crate::sys::{RegValue, Shortcut, Sys};
use mdm_core::archive_app::{self, Kind, Spec, Written};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

pub const APPS: &str = r"C:\Program Files\MyDM Apps";
const BOOK: &str = "mydm-app.json";
const START_MENU: &str = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs";
const ENVIRONMENT: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
const UNINSTALL: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
/// Some programs can't read a longer `PATH`.
const MAX_PATH_VALUE: usize = 2047;
/// The book lists up to 20,000 files.
const MAX_BOOK: usize = 32 * 1024 * 1024;

pub struct ArchiveApps;

/// A file as it was unpacked, and its stamp ([`Sys::stamp`]) to notice a change cheaply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Listed {
    #[serde(flatten)]
    file: Written,
    stamp: Option<(u64, i64)>,
}

/// One unpacked version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Version {
    version: String,
    dir: String,
    /// Package and the part of it that was taken ([`key`]).
    key: String,
    files: Vec<Listed>,
    /// Hard links for commands: (link, program).
    links: Vec<(String, String)>,
}

/// Everything the agent made for one app.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Book {
    name: String,
    app_id: Option<String>,
    /// The version `current` points to, once everything around it is in place.
    current: Option<Version>,
    /// Unpacked completely, not in use yet.
    ready: Option<Version>,
    /// Version folders that exist or may exist.
    dirs: BTreeSet<String>,
    /// Entries on the machine's `PATH`.
    path: BTreeSet<String>,
    /// Shortcut files.
    shortcuts: BTreeSet<String>,
    commands: BTreeSet<String>,
}

fn home(folder: &str) -> String {
    format!(r"{APPS}\{folder}")
}

fn at(dir: &str, path: &str) -> String {
    if path.is_empty() {
        return dir.to_string();
    }
    format!(r"{dir}\{}", path.replace('/', r"\"))
}

/// The entry under Installed apps, also what the origin record names the app by.
pub(crate) fn entry(folder: &str) -> String {
    format!("MyDM-app-{folder}")
}

/// The version of an archive app that is installed, by its [`entry`].
pub(super) fn installed(sys: &dyn Sys, entry: &str) -> Option<String> {
    match sys.reg_get(&format!(r"{UNINSTALL}\{entry}"), "DisplayVersion") {
        Ok(Some(RegValue::String(v))) => Some(v),
        _ => None,
    }
}

/// The version of a required app that isn't there in that version.
pub(super) fn due(sys: &dyn Sys, value: &Value) -> Option<String> {
    let s = Spec::parse(value).ok().filter(|s| !s.removes())?;
    let v = value["version"].as_str().unwrap_or_default();
    let there = installed(sys, &entry(&s.folder));
    (there.as_deref() != Some(v)).then(|| v.to_string())
}

fn key(sha: &str, s: &Spec) -> String {
    let what = match s.kind {
        Kind::Zip => format!("zip:{}", s.root),
        Kind::Program => format!("program:{}", s.program().unwrap_or_default()),
    };
    hex::encode(Sha256::digest(format!(
        "{}\n{what}",
        sha.to_ascii_lowercase()
    )))
}

fn read_book(sys: &dyn Sys, folder: &str) -> Result<Option<Book>, String> {
    let file = at(&home(folder), BOOK);
    match sys.read(Path::new(&file)) {
        Err(e) => Err(format!("{file}: {e}")),
        Ok(None) => Ok(None),
        Ok(Some(b)) if b.len() > MAX_BOOK => Err(format!("{file} is too large")),
        Ok(Some(b)) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("{file}: {e}")),
    }
}

fn write_book(sys: &dyn Sys, folder: &str, b: &Book) -> Result<(), String> {
    let file = at(&home(folder), BOOK);
    let data = serde_json::to_vec(b).map_err(|e| e.to_string())?;
    sys.write(Path::new(&file), &data, 0o644)
        .map_err(|e| format!("{file}: {e}"))
}

/// The machine's `PATH` with `drop` taken out and `add` at its end; `None` when it stays as it is.
fn new_path(old: &str, drop: &BTreeSet<String>, add: &BTreeSet<String>) -> Option<String> {
    let same = |a: &str, b: &str| {
        a.trim_end_matches('\\')
            .eq_ignore_ascii_case(b.trim_end_matches('\\'))
    };
    let mut parts: Vec<&str> = old.split(';').collect();
    parts.retain(|p| !drop.iter().any(|d| same(p, d) && !add.contains(d)));
    let missing: Vec<&str> = add
        .iter()
        .map(String::as_str)
        .filter(|a| !parts.iter().any(|p| same(p, a)))
        .collect();
    let mut out = parts.join(";");
    for m in missing {
        if !out.is_empty() && !out.ends_with(';') {
            out.push(';');
        }
        out.push_str(m);
    }
    (out != old).then_some(out)
}

/// The value as Windows holds it: its kind (with or without `%…%`) is kept.
fn change_path(
    sys: &dyn Sys,
    drop: &BTreeSet<String>,
    add: &BTreeSet<String>,
    write: bool,
) -> Result<bool, String> {
    let (old, expand) = match sys.reg_get(ENVIRONMENT, "Path") {
        Ok(Some(RegValue::ExpandString(s))) => (s, true),
        Ok(Some(RegValue::String(s))) => (s, false),
        Ok(None) if add.is_empty() => return Ok(false),
        Ok(_) => return Err("the machine's PATH can't be read".into()),
        Err(e) => return Err(format!("the machine's PATH: {e}")),
    };
    let Some(new) = new_path(&old, drop, add) else {
        return Ok(false);
    };
    let len = new.encode_utf16().count();
    if len > MAX_PATH_VALUE && len > old.encode_utf16().count() {
        return Err(format!(
            "the machine's PATH would grow to {len} characters, more than the {MAX_PATH_VALUE} \
             some programs can read; take entries out that nobody needs"
        ));
    }
    if write {
        let v = if expand {
            RegValue::ExpandString(new)
        } else {
            RegValue::String(new)
        };
        sys.reg_set(ENVIRONMENT, "Path", &v)
            .map_err(|e| format!("the machine's PATH: {e}"))?;
    }
    Ok(true)
}

struct Wanted {
    path: BTreeSet<String>,
    shortcuts: Vec<Shortcut>,
    entry: Vec<(&'static str, RegValue)>,
}

fn wanted(s: &Spec, dir: &str) -> Wanted {
    let current = at(&home(&s.folder), "current");
    let shortcuts: Vec<Shortcut> = s
        .shortcuts
        .iter()
        .map(|c| Shortcut {
            path: format!(r"{START_MENU}\{}.lnk", c.name).into(),
            target: at(&current, &c.path),
            arguments: c.args.clone(),
            icon: at(&current, &c.path).into(),
            app_user_model_id: format!("MyDM.App.{}", s.folder),
            description: s.name.clone(),
            ..Default::default()
        })
        .collect();
    let text = |t: &str| RegValue::String(t.to_string());
    let mut entry = vec![
        ("DisplayName", text(&s.name)),
        ("DisplayVersion", text(&s.version)),
        ("Publisher", text(s.publisher.as_deref().unwrap_or("MyDM"))),
        ("InstallLocation", text(&at(&home(&s.folder), dir))),
        ("NoModify", RegValue::Dword(1)),
        ("NoRepair", RegValue::Dword(1)),
        ("NoRemove", RegValue::Dword(1)),
    ];
    let icon = s.shortcuts.first().map(|c| &c.path);
    if let Some(p) = icon.or(s.commands.first().map(|c| &c.path)) {
        entry.push(("DisplayIcon", text(&at(&current, p))));
    }
    Wanted {
        path: s.path_folders().iter().map(|p| at(&current, p)).collect(),
        shortcuts,
        entry,
    }
}

fn names(w: &Wanted) -> BTreeSet<String> {
    w.shortcuts
        .iter()
        .map(|c| c.path.to_string_lossy().into_owned())
        .collect()
}

/// Reasons not to begin: a folder, command or Start menu name that belongs to something else.
fn conflicts(sys: &dyn Sys, s: &Spec, app: Option<&str>, b: &Book, w: &Wanted) -> Option<String> {
    if let (Some(a), Some(o)) = (app, b.app_id.as_deref()) {
        if a != o && b.current.is_some() {
            return Some(format!(
                "the folder {} belongs to another app, {}",
                s.folder, b.name
            ));
        }
    }
    let mine: BTreeSet<String> = s.commands.iter().map(|c| c.name.to_lowercase()).collect();
    for other in sys.list_subdirs(Path::new(APPS)).unwrap_or_default() {
        if mine.is_empty() || other.eq_ignore_ascii_case(&s.folder) {
            continue;
        }
        if let Ok(Some(o)) = read_book(sys, &other) {
            if let Some(c) = o.commands.intersection(&mine).next() {
                return Some(format!("the command {c} already belongs to {}", o.name));
            }
        }
    }
    names(w)
        .iter()
        .find(|p| !b.shortcuts.contains(*p) && sys.path_exists(Path::new(p)))
        .map(|p| format!("{p} is there already and isn't this app's"))
}

fn package<'a>(value: &'a Value, s: &'a Spec) -> Option<Package<'a>> {
    Some(Package {
        file: Path::new(value.pointer("/mdm/local_path")?.as_str()?),
        sha256: value.pointer("/mdm/sha256")?.as_str()?,
        kind: s.kind,
        root: &s.root,
        program: match s.kind {
            Kind::Program => s.program().ok()?,
            Kind::Zip => "",
        },
    })
}

/// Unpack into `<dir>.new` and make the links there.
fn unpack_new(sys: &dyn Sys, p: &Package, s: &Spec, dir: &str) -> Result<Version, String> {
    let new = at(&home(&s.folder), &format!("{dir}.new"));
    let say = |e: std::io::Error| format!("{new}: {e}");
    sys.remove_tree(Path::new(&new)).map_err(say)?;
    let files = sys.unpack(p, Path::new(&new))?;
    s.check_against(&files.iter().map(|f| f.path.clone()).collect())?;
    let links = s.links();
    for (link, program) in &links {
        sys.hard_link(Path::new(&at(&new, program)), Path::new(&at(&new, link)))
            .map_err(|e| format!("the command {link}: {e}"))?;
    }
    Ok(Version {
        version: s.version.clone(),
        dir: dir.to_string(),
        key: key(p.sha256, s),
        files: files
            .into_iter()
            .map(|file| Listed {
                stamp: sys.stamp(Path::new(&at(&new, &file.path))),
                file,
            })
            .collect(),
        links,
    })
}

/// Files of the version that are gone or changed. A new stamp with the same content is only noted.
fn drifted(sys: &dyn Sys, home: &str, v: &mut Version, noted: &mut bool) -> Vec<String> {
    let dir = at(home, &v.dir);
    let mut out = vec![];
    for f in v.files.iter_mut() {
        let file = at(&dir, &f.file.path);
        let now = sys.stamp(Path::new(&file));
        if now.is_some() && now == f.stamp {
            continue;
        }
        let same = now.is_some()
            && sys
                .sha256_file(Path::new(&file))
                .is_ok_and(|h| h == f.file.sha256);
        if same {
            f.stamp = now;
            *noted = true;
        } else {
            out.push(f.file.path.clone());
        }
    }
    out
}

/// Put changed files and the version's links back from the package.
fn repair(
    sys: &dyn Sys,
    p: Option<&Package>,
    s: &Spec,
    v: &mut Version,
    bad: &[String],
) -> Result<(), String> {
    let home = home(&s.folder);
    let dir = at(&home, &v.dir);
    let new = at(&home, &format!("{}.new", v.dir));
    if !bad.is_empty() {
        let p = p.ok_or("waits for its package")?;
        unpack_new(sys, p, s, &v.dir)?;
        for b in bad {
            sys.move_path(Path::new(&at(&new, b)), Path::new(&at(&dir, b)))
                .map_err(|e| format!("{b} was changed and can't be put back now: {e}"))?;
        }
        let _ = sys.remove_tree(Path::new(&new));
    }
    let links = s.links();
    for (link, program) in v.links.iter().filter(|l| !links.contains(l)) {
        sys.remove(Path::new(&at(&dir, link)))
            .map_err(|e| format!("the command {link} for {program}: {e}"))?;
    }
    for (link, program) in &links {
        let l = at(&dir, link);
        if !bad.contains(program) && v.links.contains(&(link.clone(), program.clone())) {
            let sha = v
                .files
                .iter()
                .find(|f| f.file.path.eq_ignore_ascii_case(program))
                .map(|f| f.file.sha256.as_str());
            if sys.sha256_file(Path::new(&l)).ok().as_deref() == sha {
                continue;
            }
        }
        sys.remove(Path::new(&l))
            .and_then(|_| sys.hard_link(Path::new(&at(&dir, program)), Path::new(&l)))
            .map_err(|e| format!("the command {link}: {e}"))?;
    }
    v.links = links;
    for f in v.files.iter_mut().filter(|f| bad.contains(&f.file.path)) {
        f.stamp = sys.stamp(Path::new(&at(&dir, &f.file.path)));
    }
    Ok(())
}

/// Delete version folders that aren't `keep`, as far as nothing runs from them.
fn sweep(sys: &dyn Sys, folder: &str, b: &mut Book, keep: Option<&str>) {
    let home = home(folder);
    for d in b.dirs.clone() {
        if Some(d.as_str()) == keep {
            continue;
        }
        let (dir, gone) = (at(&home, &d), at(&home, &format!("{d}.gone")));
        let (dir, gone) = (Path::new(&dir), Path::new(&gone));
        let _ = sys.remove_tree(Path::new(&at(&home, &format!("{d}.new"))));
        if !sys.runs_from(gone) {
            let _ = sys.remove_tree(gone);
        }
        // Moved aside first, so nothing can start from it while its files go.
        if sys.path_exists(dir)
            && !sys.path_exists(gone)
            && !sys.runs_from(dir)
            && sys.move_path(dir, gone).is_ok()
        {
            if sys.runs_from(gone) {
                // Started in between: it gets its files back where they were.
                let _ = sys.move_path(gone, dir);
            } else {
                let _ = sys.remove_tree(gone);
            }
        }
        if !sys.path_exists(dir) && !sys.path_exists(gone) {
            b.dirs.remove(&d);
        }
    }
}

/// Take everything of the app away; `Ok(false)`: a program still runs from it.
fn uninstall(sys: &dyn Sys, folder: &str, b: &mut Book) -> Result<bool, String> {
    let home = home(folder);
    for s in &b.shortcuts {
        sys.remove(Path::new(s)).map_err(|e| format!("{s}: {e}"))?;
    }
    change_path(sys, &b.path, &BTreeSet::new(), true)?;
    sys.reg_delete_key(&format!(r"{UNINSTALL}\{}", entry(folder)))
        .map_err(|e| format!("the entry under Installed apps: {e}"))?;
    sys.remove_dir_link(Path::new(&at(&home, "current")))
        .map_err(|e| format!(r"{home}\current: {e}"))?;
    b.current = None;
    b.ready = None;
    b.path.clear();
    b.shortcuts.clear();
    b.commands.clear();
    sweep(sys, folder, b, None);
    if b.dirs.is_empty() {
        sys.remove_tree(Path::new(&home))
            .map_err(|e| format!("{home}: {e}"))?;
        return Ok(true);
    }
    write_book(sys, folder, b)?;
    Ok(false)
}

/// Junction, `PATH`, shortcuts and the entry under Installed apps; whether anything changed.
fn settle(sys: &dyn Sys, s: &Spec, b: &mut Book, w: &Wanted, dir: &str) -> Result<bool, String> {
    let home = home(&s.folder);
    let (link, target) = (at(&home, "current"), at(&home, dir));
    let mut changed = false;
    let points = sys.dir_link(Path::new(&link)).is_some_and(|t| {
        let t = t.to_string_lossy().into_owned();
        t.trim_start_matches(r"\\?\").eq_ignore_ascii_case(&target)
    });
    if !points {
        sys.set_dir_link(Path::new(&link), Path::new(&target))
            .map_err(|e| format!("{link}: {e}"))?;
        changed = true;
    }
    changed |= change_path(sys, &b.path, &w.path, true)?;
    let names = names(w);
    for old in b.shortcuts.iter().filter(|p| !names.contains(*p)) {
        sys.remove(Path::new(old))
            .map_err(|e| format!("{old}: {e}"))?;
        changed = true;
    }
    // A shortcut's own content isn't compared: it is written again when it is gone or the app moved.
    for c in &w.shortcuts {
        if !points || !b.shortcuts.contains(&*c.path.to_string_lossy()) || !sys.path_exists(&c.path)
        {
            sys.write_shortcut(c)
                .map_err(|e| format!("{}: {e}", c.path.display()))?;
            changed = true;
        }
    }
    let at = format!(r"{UNINSTALL}\{}", entry(&s.folder));
    for (name, v) in &w.entry {
        if sys.reg_get(&at, name).ok().flatten().as_ref() != Some(v) {
            sys.reg_set(&at, name, v)
                .map_err(|e| format!("the entry under Installed apps: {e}"))?;
            changed = true;
        }
    }
    b.path = w.path.clone();
    b.shortcuts = names;
    Ok(changed)
}

fn origin(value: &Value, s: &Spec, dir: &str) -> Option<Installed> {
    Some(Installed {
        app_id: crate::app_origin::catalog_app(value)?,
        format: "archive".into(),
        version: Some(s.version.clone()),
        sha256: value
            .pointer("/mdm/sha256")
            .and_then(Value::as_str)
            .map(String::from),
        product_code: Some(entry(&s.folder)),
        package_name: None,
        display_names: vec![s.name.clone()],
        display_prefix: false,
        at: Some(chrono::Utc::now()),
        folders: vec![at(&home(&s.folder), dir)],
        helpers: vec![],
        started: None,
    })
}

fn pending(detail: impl Into<String>, rec: Value) -> Applied {
    Applied {
        state: SettingState::Pending,
        detail: Some(detail.into()),
        record: Some(rec),
    }
}

fn install(
    sys: &dyn Sys,
    id: &str,
    value: &Value,
    s: &Spec,
    prev: Option<&Value>,
    rec: &mut Value,
) -> Result<Applied, String> {
    let app = value.pointer("/mdm/app_id").and_then(Value::as_str);
    let sha = value
        .pointer("/mdm/sha256")
        .and_then(Value::as_str)
        .ok_or("`mdm.sha256` is required")?;
    let key = key(sha, s);
    let home = home(&s.folder);
    let mut b = read_book(sys, &s.folder)?.unwrap_or_default();
    let before = b.clone();
    let mut dir = archive_app::version_folder(&s.version);
    let known = [&b.current, &b.ready]
        .into_iter()
        .flatten()
        .find(|v| v.key == key && v.version == s.version);
    match known {
        Some(v) => dir = v.dir.clone(),
        // The same version from another package goes beside the one in use.
        None if b.dirs.contains(&dir) => dir = format!("{dir}-{}", &key[..8]),
        None => {}
    }
    let w = wanted(s, &dir);
    if let Some(why) = conflicts(sys, s, app, &b, &w) {
        return Err(why);
    }
    // Before anything is written.
    change_path(sys, &b.path, &w.path, false)?;
    let p = package(value, s);
    let from = b.current.as_ref().map(|v| v.version.clone());
    let in_use = b
        .current
        .as_ref()
        .is_some_and(|v| v.key == key && v.dir == dir);
    let mut changed = false;
    if !in_use {
        if let Some(from) = &from {
            if let Some(why) = applications::choice::stays(value, from, &s.version) {
                rec["installed_version"] = json!(from);
                return Ok(applications::choice::left(why, rec.clone()));
            }
            if let Some(r) = applications::held(id, from, Some(&s.version), rec.clone()) {
                return Ok(r);
            }
        }
    }
    // What the app needs comes first (docs/design/app-dependencies.md).
    let note = match applications::with_components(sys, id, value, prev, rec) {
        Err(waits) => return Ok(waits),
        Ok((c, note)) => {
            changed |= c;
            note
        }
    };
    // Everything this round may make, written down first.
    b.name = s.name.clone();
    b.app_id = app.map(String::from);
    b.dirs.insert(dir.clone());
    b.path.extend(w.path.iter().cloned());
    b.commands = s.commands.iter().map(|c| c.name.to_lowercase()).collect();
    if !in_use
        && !b
            .ready
            .as_ref()
            .is_some_and(|v| v.key == key && v.dir == dir)
    {
        let Some(p) = &p else {
            return Ok(pending("waits for its package", rec.clone()));
        };
        write_book(sys, &s.folder, &b)?;
        crate::progress::started();
        let v = unpack_new(sys, p, s, &dir).inspect_err(|_| {
            let _ = sys.remove_tree(Path::new(&at(&home, &format!("{dir}.new"))));
        })?;
        let to = at(&home, &dir);
        // Only what an interrupted round left there: nothing uses it yet.
        sys.remove_tree(Path::new(&to))
            .and_then(|_| {
                sys.move_path(Path::new(&at(&home, &format!("{dir}.new"))), Path::new(&to))
            })
            .map_err(|e| format!("{to}: {e}"))?;
        b.ready = Some(v);
        write_book(sys, &s.folder, &b)?;
        changed = true;
    }
    let mut v = if in_use {
        b.current.clone()
    } else {
        b.ready.clone()
    }
    .ok_or("the unpacked version is gone")?;
    s.check_against(&v.files.iter().map(|f| f.file.path.clone()).collect())?;
    let mut noted = false;
    let bad = drifted(sys, &home, &mut v, &mut noted);
    let links_gone = s.links().iter().any(|(l, _)| {
        let l = at(&at(&home, &v.dir), l);
        sys.stamp(Path::new(&l)).is_none()
    });
    if !bad.is_empty() || links_gone || v.links != s.links() {
        if !bad.is_empty() && p.is_none() {
            return Ok(pending(
                format!("{} files were changed; waits for its package", bad.len()),
                rec.clone(),
            ));
        }
        repair(sys, p.as_ref(), s, &mut v, &bad)?;
        changed = true;
    }
    let mut planned = b.clone();
    planned.shortcuts.extend(names(&w));
    if in_use {
        planned.current = Some(v.clone());
    } else {
        planned.ready = Some(v.clone());
    }
    if planned != before {
        write_book(sys, &s.folder, &planned)?;
    }
    changed |= settle(sys, s, &mut b, &w, &dir)?;
    b.current = Some(v);
    b.ready = None;
    sweep(sys, &s.folder, &mut b, Some(&dir));
    if b != planned {
        write_book(sys, &s.folder, &b)?;
    }
    rec["installed_by_agent"] = json!(true);
    rec["installed_version"] = json!(s.version);
    let fresh = origin(value, s, &dir);
    let old = prev
        .map(|p| &p["origin"])
        .filter(|o| o["sha256"] == json!(sha) && o["folders"][0] == json!(at(&home, &dir)));
    rec["origin"] = old.cloned().unwrap_or_else(|| json!(fresh));
    let mut r = Applied::ok(changed, Some(rec.clone()));
    r.detail = note;
    if r.detail.is_none() && b.dirs.len() > 1 {
        r.detail = Some("an earlier version is still running; its files go once it ends".into());
    }
    Ok(r)
}

impl Plugin for ArchiveApps {
    fn name(&self) -> &'static str {
        archive_app::TYPE_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let s = match Spec::parse(value) {
            Ok(s) => s,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        // A record of another folder would lose track of that app.
        if let Some(old) = prev.and_then(|p| p["folder"].as_str()) {
            if old != s.folder {
                return Applied::failed(
                    format!("the app's folder can't change from {old} to {}", s.folder),
                    prev.cloned(),
                );
            }
        }
        if s.removes() {
            let mut b = match read_book(sys, &s.folder) {
                Ok(Some(b)) => b,
                Ok(None) => return Applied::ok(false, None),
                Err(e) => return Applied::failed(e, prev.cloned()),
            };
            let app = value.pointer("/mdm/app_id").and_then(Value::as_str);
            if app.is_some() && b.app_id.is_some() && app != b.app_id.as_deref() {
                return Applied::ok(false, None);
            }
            return match uninstall(sys, &s.folder, &mut b) {
                Ok(true) => Applied::ok(true, None),
                Ok(false) => Applied {
                    state: SettingState::Pending,
                    detail: Some("removed; its files go once its programs have ended".into()),
                    record: None,
                },
                Err(e) => Applied::failed(e, prev.cloned()),
            };
        }
        if let Some(e) = crate::cpu::mismatch(sys, value) {
            return Applied {
                state: SettingState::Unsupported,
                detail: Some(e),
                record: prev.cloned(),
            };
        }
        let mut rec = prev.cloned().unwrap_or_else(|| json!({}));
        rec["folder"] = json!(s.folder);
        rec["uninstall_on_removal"] = json!(s.uninstall_on_removal);
        match install(sys, id, value, &s, prev, &mut rec) {
            Ok(a) => a,
            Err(e) => Applied::failed(e, Some(rec)),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if record["uninstall_on_removal"].as_bool() != Some(true) {
            return Ok(());
        }
        let folder = record["folder"].as_str().unwrap_or_default();
        // The name becomes a path: only what the setting allowed.
        if folder != archive_app::folder_name(folder) {
            return Ok(());
        }
        let Some(mut b) = read_book(sys, folder)? else {
            return Ok(());
        };
        if uninstall(sys, folder, &mut b)? {
            Ok(())
        } else {
            Err(format!("a program of {} is still running", b.name))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use std::io::{Cursor, Write};
    use zip::{write::SimpleFileOptions, ZipWriter};

    const ID: &str = "0193a5b2-1c3d-7e4f-8a9b-0c1d2e3f4a5b";
    const APP: &str = "0193a5b2-1c3d-7e4f-8a9b-0c1d2e3f4a5c";

    fn zip(files: &[(&str, &str)]) -> Vec<u8> {
        let mut z = ZipWriter::new(Cursor::new(vec![]));
        for (n, b) in files {
            z.start_file(*n, SimpleFileOptions::default()).unwrap();
            z.write_all(b.as_bytes()).unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    fn pc() -> FakeSys {
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(
            ENVIRONMENT,
            "Path",
            &RegValue::ExpandString(r"%SystemRoot%\system32;C:\Tools\".into()),
        )
        .unwrap();
        sys
    }

    fn path(sys: &FakeSys) -> String {
        match sys.reg_get(ENVIRONMENT, "Path").unwrap().unwrap() {
            RegValue::ExpandString(s) => s,
            o => panic!("{o:?}"),
        }
    }

    /// ripgrep as version `v`, its package in the cache.
    fn value(sys: &FakeSys, v: &str) -> Value {
        let data = zip(&[
            (&format!("rg-{v}/rg64.exe"), &format!("program {v}")),
            (&format!("rg-{v}/doc/read me.txt"), "read"),
        ]);
        let sha = hex::encode(Sha256::digest(&data));
        let file = format!(r"C:\cache\{sha}");
        sys.files.lock().unwrap().insert(file.clone().into(), data);
        json!({"name": "ripgrep", "version": v, "folder": "ripgrep", "root": format!("rg-{v}"),
               "kind": "zip", "commands": [{"path": "rg64.exe", "name": "rg"}],
               "shortcuts": [{"path": "rg64.exe", "name": "Ripgrep", "args": "--help"}],
               "uninstall_on_removal": true,
               "mdm": {"sha256": sha, "size": 1, "app_id": APP, "local_path": file}})
    }

    fn apply(sys: &FakeSys, v: &Value, prev: Option<&Value>) -> Applied {
        ArchiveApps.apply(sys, ID, v, prev)
    }

    fn app(p: &str) -> String {
        at(&home("ripgrep"), p)
    }

    #[test]
    fn installs_updates_and_removes_everything() {
        let sys = pc();
        let old_path = path(&sys);
        let v = value(&sys, "1.0");
        let a = apply(&sys, &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert_eq!(sys.file(&app("1.0/rg64.exe")).unwrap(), "program 1.0");
        assert_eq!(sys.file(&app("1.0/rg.exe")).unwrap(), "program 1.0");
        assert_eq!(
            sys.dir_link(Path::new(&app("current"))).unwrap(),
            Path::new(&app("1.0"))
        );
        assert_eq!(path(&sys), format!(r"{old_path};{}", app("current")));
        let lnk = sys.file(&format!(r"{START_MENU}\Ripgrep.lnk")).unwrap();
        assert!(lnk.contains("--help") && lnk.contains("current"), "{lnk}");
        assert_eq!(installed(&sys, "MyDM-app-ripgrep").as_deref(), Some("1.0"));
        let rec = a.record.unwrap();
        assert_eq!(rec["origin"]["folders"], json!([app("1.0")]));
        let again = apply(&sys, &v, Some(&rec));
        assert_eq!(again.state, SettingState::Compliant, "{:?}", again.detail);
        assert_eq!(again.record.as_ref(), Some(&rec));

        let v2 = value(&sys, "2.0");
        let a = apply(&sys, &v2, Some(&rec));
        assert_eq!((a.state, a.detail), (SettingState::Applied, None));
        assert!(!sys.path_exists(Path::new(&app("1.0"))));
        assert!(
            sys.dir_link(Path::new(&app("current")))
                .unwrap()
                .ends_with("2.0")
                || cfg!(unix)
        );
        assert_eq!(path(&sys).matches("MyDM Apps").count(), 1);

        ArchiveApps.remove(&sys, &a.record.unwrap()).unwrap();
        assert_eq!(path(&sys), old_path);
        assert!(!sys.path_exists(Path::new(APPS)));
        assert!(sys.file(&format!(r"{START_MENU}\Ripgrep.lnk")).is_none());
        assert_eq!(installed(&sys, "MyDM-app-ripgrep"), None);
        assert!(sys.dir_link(Path::new(&app("current"))).is_none());
    }

    #[test]
    fn a_running_program_keeps_its_files_until_it_ends() {
        let sys = pc();
        let rec = apply(&sys, &value(&sys, "1.0"), None).record.unwrap();
        sys.busy.lock().unwrap().push(app("1.0").into());
        let v2 = value(&sys, "2.0");
        let a = apply(&sys, &v2, Some(&rec));
        assert_eq!(a.state, SettingState::Applied);
        assert!(a.detail.unwrap().contains("still running"));
        for f in ["rg64.exe", "doc/read me.txt"] {
            assert!(sys.file(&app(&format!("1.0/{f}"))).is_some(), "{f}");
        }
        sys.busy.lock().unwrap().clear();
        let a = apply(&sys, &v2, a.record.as_ref());
        assert_eq!((a.state, a.detail), (SettingState::Compliant, None));
        assert!(sys.file(&app("1.0/rg64.exe")).is_none());

        sys.busy.lock().unwrap().push(app("2.0").into());
        let mut off = v2.clone();
        off["action"] = json!("remove");
        assert_eq!(apply(&sys, &off, None).state, SettingState::Pending);
        assert!(!path(&sys).contains("MyDM Apps"));
        sys.busy.lock().unwrap().clear();
        assert_eq!(apply(&sys, &off, None).state, SettingState::Applied);
        assert_eq!(apply(&sys, &off, None).state, SettingState::Compliant);
    }

    #[test]
    fn changed_and_missing_files_come_back() {
        let sys = pc();
        let v = value(&sys, "1.0");
        let rec = apply(&sys, &v, None).record.unwrap();
        sys.put(&app("1.0/rg64.exe"), "evil");
        sys.remove(Path::new(&app("1.0/doc/read me.txt"))).unwrap();
        sys.put(&app("1.0/rg.exe"), "evil");
        sys.remove(Path::new(&format!(r"{START_MENU}\Ripgrep.lnk")))
            .unwrap();
        let mut evicted = v.clone();
        evicted["mdm"].as_object_mut().unwrap().remove("local_path");
        assert_eq!(
            apply(&sys, &evicted, Some(&rec)).state,
            SettingState::Pending
        );
        let a = apply(&sys, &v, Some(&rec));
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert_eq!(sys.file(&app("1.0/rg64.exe")).unwrap(), "program 1.0");
        assert_eq!(sys.file(&app("1.0/rg.exe")).unwrap(), "program 1.0");
        assert_eq!(sys.file(&app("1.0/doc/read me.txt")).unwrap(), "read");
        assert!(sys.file(&format!(r"{START_MENU}\Ripgrep.lnk")).is_some());
        assert!(!sys.path_exists(Path::new(&app("1.0.new"))));
        assert_eq!(
            apply(&sys, &evicted, Some(&rec)).state,
            SettingState::Compliant
        );
    }

    #[test]
    fn an_interrupted_change_is_finished() {
        let sys = pc();
        let v = value(&sys, "1.0");
        apply(&sys, &v, None);
        // Stopped right after the new version was unpacked: `ready`, everything else still old.
        let v2 = value(&sys, "2.0");
        apply(&sys, &v2, None);
        let mut b = read_book(&sys, "ripgrep").unwrap().unwrap();
        b.ready = b.current.take();
        b.dirs.insert("1.0".into());
        write_book(&sys, "ripgrep", &b).unwrap();
        sys.set_dir_link(Path::new(&app("current")), Path::new(&app("1.0")))
            .unwrap();
        let a = apply(&sys, &v2, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert_eq!(
            sys.dir_link(Path::new(&app("current"))).unwrap(),
            Path::new(&app("2.0"))
        );
        // Stopped while unpacking: half a folder, no `ready`.
        let v3 = value(&sys, "3.0");
        sys.put(&app("3.0.new/half"), "x");
        sys.put(&app("3.0/half"), "x");
        assert_eq!(apply(&sys, &v3, None).state, SettingState::Applied);
        assert!(sys.file(&app("3.0/half")).is_none());
        assert!(sys.file(&app("3.0/rg64.exe")).is_some());
    }

    #[test]
    fn nothing_is_written_when_it_cannot_work() {
        let sys = pc();
        let v = value(&sys, "1.0");
        // A full PATH.
        let full = RegValue::ExpandString("x".repeat(2040));
        let was = sys.reg_get(ENVIRONMENT, "Path").unwrap().unwrap();
        sys.reg_set(ENVIRONMENT, "Path", &full).unwrap();
        let a = apply(&sys, &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("PATH"));
        assert!(!sys.path_exists(Path::new(APPS)));
        sys.reg_set(ENVIRONMENT, "Path", &was).unwrap();
        // Somebody else's Start menu entry.
        let lnk = format!(r"{START_MENU}\Ripgrep.lnk");
        sys.put(&lnk, "theirs");
        assert_eq!(apply(&sys, &v, None).state, SettingState::Failed);
        assert_eq!(sys.file(&lnk).unwrap(), "theirs");
        sys.remove(Path::new(&lnk)).unwrap();
        // Another package than the policy names.
        let mut wrong = v.clone();
        wrong["mdm"]["sha256"] = json!("0".repeat(64));
        let a = apply(&sys, &wrong, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(!path(&sys).contains("MyDM Apps"));
        // A command another app has.
        assert_eq!(apply(&sys, &v, None).state, SettingState::Applied);
        let mut other = v.clone();
        other["folder"] = json!("other");
        other["name"] = json!("Other");
        other["mdm"]["app_id"] = json!(ID);
        let a = apply(&sys, &other, None);
        assert!(a.detail.unwrap().contains("belongs to ripgrep"));
        // The same folder for another app.
        other["folder"] = json!("ripgrep");
        let a = apply(&sys, &other, None);
        assert!(a.detail.unwrap().contains("another app"));
    }

    #[test]
    fn a_single_program_and_another_package_of_the_same_version() {
        let sys = pc();
        let put = |text: &str| {
            let sha = hex::encode(Sha256::digest(text));
            sys.put(&format!(r"C:\cache\{sha}"), text);
            json!({"name": "jq", "version": "1.8", "folder": "jq", "kind": "program",
                   "commands": [{"path": "jq.exe", "name": "jq"}],
                   "mdm": {"sha256": sha, "local_path": format!(r"C:\cache\{sha}")}})
        };
        let rec = apply(&sys, &put("one"), None).record.unwrap();
        assert_eq!(rec["origin"], Value::Null, "no catalog app");
        let a = apply(&sys, &put("two"), Some(&rec));
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let dir = sys
            .dir_link(Path::new(&at(&home("jq"), "current")))
            .unwrap();
        let dir = dir.to_string_lossy();
        assert!(dir.contains("1.8-"), "{dir}");
        assert_eq!(sys.file(&format!(r"{dir}\jq.exe")).unwrap(), "two");
        // Without `uninstall_on_removal` the app stays, and a later setting still knows it.
        ArchiveApps
            .remove(&sys, a.record.as_ref().unwrap())
            .unwrap();
        assert_eq!(
            apply(&sys, &put("two"), None).state,
            SettingState::Compliant
        );
    }

    #[test]
    fn path_keeps_everything_else_as_it_is() {
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let none = set(&[]);
        assert_eq!(new_path(r"a;;C:\X\;b", &none, &set(&[r"c:\x"])), None);
        assert_eq!(
            new_path("a;b;", &none, &set(&["c"])).as_deref(),
            Some("a;b;c")
        );
        assert_eq!(
            new_path("a;c;b", &set(&["C"]), &none).as_deref(),
            Some("a;b")
        );
        assert_eq!(new_path("a;c;b", &set(&["c"]), &set(&["c"])), None);
    }
}
