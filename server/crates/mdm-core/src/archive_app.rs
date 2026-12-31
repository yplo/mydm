// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.archive_app@1` (docs/design/archive-apps-and-script-packages.md): apps that come as a
//! zip file or a single program. What the setting may say and what an archive must not do, in one
//! place for staging, the server and the agent: an archive is refused as a whole, before anything
//! is written, and its sizes are counted while unpacking, never believed.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const SETTING_TYPE: &str = "windows.archive_app@1";
pub const TYPE_NAME: &str = "windows.archive_app";
pub const MAX_FILES: usize = 20_000;
pub const MAX_BYTES: u64 = 4 << 30;
pub const MAX_PATH: usize = 200;
pub const MAX_COMMANDS: usize = 32;
pub const MAX_SHORTCUTS: usize = 16;
/// Folders one app may put on the machine's `PATH`.
pub const MAX_PATH_FOLDERS: usize = 4;

/// A program people can start by name in a terminal; `name` without `.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub path: String,
    pub name: String,
}

impl Command {
    /// The file people start it by, beside the program: the program itself, or a link to it.
    pub fn link(&self) -> String {
        match parent(&self.path) {
            "" => format!("{}.exe", self.name),
            dir => format!("{dir}/{}.exe", self.name),
        }
    }
}

/// A Start menu entry for all users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shortcut {
    pub path: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub args: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Zip,
    /// A single `.exe`.
    Program,
}

/// The setting's value, without the `mdm` part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    pub name: String,
    #[serde(default)]
    pub publisher: Option<String>,
    pub version: String,
    #[serde(default)]
    pub action: Option<String>,
    pub folder: String,
    #[serde(default)]
    pub root: String,
    pub kind: Kind,
    #[serde(default)]
    pub commands: Vec<Command>,
    #[serde(default)]
    pub shortcuts: Vec<Shortcut>,
    #[serde(default)]
    pub uninstall_on_removal: bool,
}

/// A name Windows keeps for a device, with or without an extension.
fn reserved(part: &str) -> bool {
    let base = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_uppercase();
    let numbered = |p: &str| {
        base.strip_prefix(p).is_some_and(|n| {
            let mut c = n.chars();
            matches!((c.next(), c.next()), (Some(d), None) if "123456789¹²³".contains(d))
        })
    };
    matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || numbered("COM")
        || numbered("LPT")
}

/// One name of a folder or file on Windows.
pub(crate) fn check_part(part: &str) -> Result<(), &'static str> {
    if part.is_empty() || part == "." || part == ".." {
        return Err("isn't a plain relative path");
    }
    if part
        .chars()
        .any(|c| c.is_control() || "<>:\"|?*\\/".contains(c))
    {
        return Err("has a character Windows doesn't allow in names");
    }
    if part.ends_with(['.', ' ']) {
        return Err("ends in a dot or a space");
    }
    if reserved(part) {
        return Err("is a name Windows keeps for devices");
    }
    Ok(())
}

/// A path inside an archive, with `/`: relative, without anything that could lead elsewhere.
pub fn check_path(path: &str) -> Result<(), String> {
    let bad = |why: &str| {
        Err(format!(
            "{:?} {why}",
            path.chars().take(120).collect::<String>()
        ))
    };
    if path.chars().count() > MAX_PATH {
        return bad("is longer than 200 characters");
    }
    for part in path.split('/') {
        if let Err(why) = check_part(part) {
            return bad(why);
        }
    }
    Ok(())
}

/// Every file name of an archive together: at most [`MAX_FILES`], each allowed, no two that are
/// the same to Windows, and no name that is a file here and a folder there.
pub fn check_files<'a>(files: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut folders: BTreeSet<String> = BTreeSet::new();
    for f in files {
        check_path(f)?;
        let key = f.to_lowercase();
        let mut at = 0;
        while let Some(i) = key[at..].find('/') {
            folders.insert(key[..at + i].to_string());
            at += i + 1;
        }
        if !seen.insert(key) {
            return Err(format!("two files are named {f:?} (capitals don't count)"));
        }
        if seen.len() > MAX_FILES {
            return Err(format!("more than {MAX_FILES} files"));
        }
    }
    match seen.intersection(&folders).next() {
        Some(f) => Err(format!("{f:?} is a file and a folder")),
        None => Ok(()),
    }
}

/// The folder a version's files go in: the version, with anything unusual as `-`.
pub fn version_folder(version: &str) -> String {
    let s: String = version
        .chars()
        .take(60)
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._+-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect();
    let s = s.trim_matches('.').to_string();
    // `current` and `<version>.new` are the agent's own names there.
    if s.is_empty() || s.eq_ignore_ascii_case("current") || reserved(&s) || s.ends_with(".new") {
        format!("v-{}", s.replace('.', "-"))
    } else {
        s
    }
}

/// The app folder's name made from an app's name, for a new catalog app.
pub fn folder_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let out: String = out.trim_matches('-').chars().take(64).collect();
    let out = out.trim_matches('-').to_string();
    if out.is_empty() || reserved(&out) {
        format!("app-{out}").trim_end_matches('-').to_string()
    } else {
        out
    }
}

fn valid_folder(f: &str) -> bool {
    (1..=64).contains(&f.len())
        && f.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !f.starts_with('-')
        && !f.ends_with('-')
        && !reserved(f)
}

/// The folder part of a path, `""` at the top.
pub fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

fn is_exe(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".exe")
}

impl Spec {
    pub fn parse(value: &Value) -> Result<Spec, String> {
        let s: Spec = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        s.check()?;
        Ok(s)
    }

    pub fn removes(&self) -> bool {
        self.action.as_deref() == Some("remove")
    }

    /// Everything that can be judged without the archive. The schema says most of it too; it is
    /// checked again because the values become paths, registry values and shortcuts.
    pub fn check(&self) -> Result<(), String> {
        if !matches!(self.action.as_deref(), None | Some("install" | "remove")) {
            return Err("`action` must be install or remove".into());
        }
        let clean = |s: &str| !s.trim().is_empty() && !s.chars().any(char::is_control);
        if !clean(&self.name) || !clean(&self.version) {
            return Err("`name` and `version` are required".into());
        }
        if !valid_folder(&self.folder) {
            return Err("`folder` must be 1 to 64 lowercase letters, digits and hyphens".into());
        }
        if !self.root.is_empty() {
            check_path(&self.root)?;
        }
        if self.commands.len() > MAX_COMMANDS || self.shortcuts.len() > MAX_SHORTCUTS {
            return Err(format!(
                "at most {MAX_COMMANDS} commands and {MAX_SHORTCUTS} shortcuts"
            ));
        }
        let mut names = BTreeSet::new();
        for c in &self.commands {
            check_path(&c.path)?;
            if !is_exe(&c.path) {
                return Err(format!("the command {:?} isn't a program (.exe)", c.path));
            }
            check_part(&c.name).map_err(|w| format!("the command name {:?} {w}", c.name))?;
            if c.name.chars().count() > 60 || is_exe(&c.name) {
                return Err(format!(
                    "the command name {:?} must be at most 60 characters, without .exe",
                    c.name
                ));
            }
            if !names.insert(c.name.to_lowercase()) {
                return Err(format!("two commands are named {:?}", c.name));
            }
        }
        if self.path_folders().len() > MAX_PATH_FOLDERS {
            return Err(format!(
                "the commands lie in more than {MAX_PATH_FOLDERS} folders"
            ));
        }
        let mut names = BTreeSet::new();
        for s in &self.shortcuts {
            check_path(&s.path)?;
            check_part(&s.name).map_err(|w| format!("the shortcut name {:?} {w}", s.name))?;
            if s.name.chars().count() > 80 || !names.insert(s.name.to_lowercase()) {
                return Err(format!(
                    "the shortcut name {:?} is too long or used twice",
                    s.name
                ));
            }
            if s.args.chars().count() > 500 || s.args.chars().any(char::is_control) {
                return Err(format!("the arguments of {:?} are too long", s.name));
            }
        }
        if self.kind == Kind::Program {
            self.program()?;
        }
        Ok(())
    }

    /// `kind` `program`: the name the single file gets, the one path everything names.
    pub fn program(&self) -> Result<&str, String> {
        let paths: BTreeSet<&str> = self
            .commands
            .iter()
            .map(|c| c.path.as_str())
            .chain(self.shortcuts.iter().map(|s| s.path.as_str()))
            .collect();
        match paths.iter().next() {
            Some(p) if paths.len() == 1 && is_exe(p) && !p.contains('/') => Ok(p),
            _ => Err("a single program needs a command or shortcut, all naming one .exe".into()),
        }
    }

    /// The folders that go on `PATH`, in order.
    pub fn path_folders(&self) -> Vec<&str> {
        let mut out: Vec<&str> = vec![];
        for c in &self.commands {
            let p = parent(&c.path);
            if !out.iter().any(|o| o.eq_ignore_ascii_case(p)) {
                out.push(p);
            }
        }
        out
    }

    /// Hard links a version needs beside its programs: (link, program), both relative.
    pub fn links(&self) -> Vec<(String, String)> {
        self.commands
            .iter()
            .filter_map(|c| {
                let link = c.link();
                (link.to_lowercase() != c.path.to_lowercase()).then(|| (link, c.path.clone()))
            })
            .collect()
    }

    /// Against the files below `root` ([`below`]): what commands and shortcuts name must be there,
    /// and a link must not take a file's place.
    pub fn check_against(&self, files: &BTreeSet<String>) -> Result<(), String> {
        let lower: BTreeSet<String> = files.iter().map(|f| f.to_lowercase()).collect();
        if files.is_empty() {
            return Err(format!("the archive has no files in {:?}", self.root));
        }
        for p in self
            .commands
            .iter()
            .map(|c| &c.path)
            .chain(self.shortcuts.iter().map(|s| &s.path))
        {
            if !lower.contains(&p.to_lowercase()) {
                return Err(format!("the archive has no file {p:?}"));
            }
        }
        for (link, _) in self.links() {
            if lower.contains(&link.to_lowercase()) {
                return Err(format!(
                    "the command name {link:?} is another file of the archive"
                ));
            }
        }
        Ok(())
    }
}

/// A file's path below `root`; `None` when it lies elsewhere.
pub fn below<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    if root.is_empty() {
        return Some(path);
    }
    let head = path.get(..root.len())?;
    if !head.eq_ignore_ascii_case(root) {
        return None;
    }
    path[root.len()..]
        .strip_prefix('/')
        .filter(|p| !p.is_empty())
}

/// The folder a whole archive lies in, when there is just one and nothing beside it.
pub fn common_root(files: &[String]) -> String {
    let mut it = files.iter().map(|f| f.split_once('/').map(|(d, _)| d));
    match it.next() {
        Some(Some(first)) if it.all(|d| d == Some(first)) => first.to_string(),
        _ => String::new(),
    }
}

/// What a new version changes that an admin should see first (never approved automatically):
/// commands and shortcuts that came or went.
pub fn changes(before: &Spec, after: &Spec) -> Vec<String> {
    changes_in(
        (&before.commands, &before.shortcuts),
        (&after.commands, &after.shortcuts),
    )
}

type Named<'a> = (&'a [Command], &'a [Shortcut]);

pub fn changes_in(before: Named, after: Named) -> Vec<String> {
    let mut out = vec![];
    let mut diff = |what: &str, a: BTreeMap<String, &str>, b: BTreeMap<String, &str>| {
        for (k, name) in &b {
            if !a.contains_key(k) {
                out.push(format!("adds the {what} {name}"));
            }
        }
        for (k, name) in &a {
            if !b.contains_key(k) {
                out.push(format!("no longer has the {what} {name}"));
            }
        }
    };
    fn commands<'a>(n: Named<'a>) -> BTreeMap<String, &'a str> {
        n.0.iter()
            .map(|c| (c.name.to_lowercase(), c.name.as_str()))
            .collect()
    }
    fn shortcuts<'a>(n: Named<'a>) -> BTreeMap<String, &'a str> {
        n.1.iter()
            .map(|c| (c.name.to_lowercase(), c.name.as_str()))
            .collect()
    }
    diff("command", commands(before), commands(after));
    diff("shortcut", shortcuts(before), shortcuts(after));
    out
}

/// A file unpacked, with what was really written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Written {
    /// Below the version's folder, with `/`.
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[cfg(feature = "archive")]
pub use reading::{list, read_file, unpack, Listed};

#[cfg(feature = "archive")]
mod reading {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::{self, Read, Seek, Write};
    use zip::{CompressionMethod, ZipArchive};

    /// A file of an archive as its directory lists it (the size is the archive's own word).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Listed {
        pub path: String,
        pub size: u64,
        /// Its place in the archive.
        pub index: usize,
    }

    fn open<R: Read + Seek>(r: R) -> Result<ZipArchive<R>, String> {
        ZipArchive::new(r).map_err(|e| format!("not a readable zip file: {e}"))
    }

    fn entries<R: Read + Seek>(z: &mut ZipArchive<R>) -> Result<Vec<Listed>, String> {
        // Folders count too, so the directory can't be endless.
        if z.len() > MAX_FILES * 2 {
            return Err(format!("more than {MAX_FILES} files"));
        }
        let mut out = vec![];
        let mut total = 0u64;
        for index in 0..z.len() {
            let f = z.by_index_raw(index).map_err(|e| e.to_string())?;
            // Archives made on Windows sometimes separate folders with `\`.
            let name = std::str::from_utf8(f.name_raw())
                .map(str::to_string)
                .unwrap_or_else(|_| f.name().to_string())
                .replace('\\', "/");
            if f.is_symlink() {
                return Err(format!("{name:?} is a link"));
            }
            if name.ends_with('/') {
                check_path(name.trim_end_matches('/'))?;
                continue;
            }
            if f.encrypted() {
                return Err("the archive is encrypted".into());
            }
            if !matches!(
                f.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            ) {
                return Err(format!("{name:?} is compressed in a way MyDM doesn't read"));
            }
            total = total.saturating_add(f.size());
            if total > MAX_BYTES {
                return Err("more than 4 GB unpacked".into());
            }
            out.push(Listed {
                path: name,
                size: f.size(),
                index,
            });
        }
        check_files(out.iter().map(|f| f.path.as_str()))?;
        Ok(out)
    }

    /// The archive's files, after every check that can be made without unpacking.
    pub fn list<R: Read + Seek>(r: R) -> Result<Vec<Listed>, String> {
        entries(&mut open(r)?)
    }

    /// One file, at most `max` bytes.
    pub fn read_file<R: Read + Seek>(r: R, path: &str, max: u64) -> Result<Vec<u8>, String> {
        let mut z = open(r)?;
        let at = entries(&mut z)?
            .into_iter()
            .find(|f| f.path.eq_ignore_ascii_case(path))
            .ok_or_else(|| format!("the archive has no file {path:?}"))?;
        let mut out = vec![];
        z.by_index(at.index)
            .map_err(|e| e.to_string())?
            .take(max + 1)
            .read_to_end(&mut out)
            .map_err(|e| e.to_string())?;
        if out.len() as u64 > max {
            return Err(format!("{path:?} is too large"));
        }
        Ok(out)
    }

    /// Unpack what lies below `root` (only the files in `only`, when given). `make` opens the
    /// target of a checked relative path. Sizes are counted here, so an archive that lies about
    /// them stops at the limit; the CRC is checked by the reader.
    pub fn unpack<R: Read + Seek>(
        r: R,
        root: &str,
        only: Option<&BTreeSet<String>>,
        make: &mut dyn FnMut(&str) -> io::Result<Box<dyn Write>>,
    ) -> Result<Vec<Written>, String> {
        let mut z = open(r)?;
        let mut left = MAX_BYTES;
        let mut out = vec![];
        let mut buf = vec![0u8; 128 * 1024];
        for e in entries(&mut z)? {
            let Some(path) = below(&e.path, root) else {
                continue;
            };
            if only.is_some_and(|o| !o.contains(path)) {
                continue;
            }
            let say = |err: &dyn std::fmt::Display| format!("{path}: {err}");
            let mut f = z.by_index(e.index).map_err(|err| say(&err))?;
            let mut w = make(path).map_err(|err| say(&err))?;
            let mut hash = Sha256::new();
            let mut size = 0u64;
            loop {
                let n = f.read(&mut buf).map_err(|err| say(&err))?;
                if n == 0 {
                    break;
                }
                size += n as u64;
                left = left
                    .checked_sub(n as u64)
                    .ok_or("more than 4 GB unpacked")?;
                hash.update(&buf[..n]);
                w.write_all(&buf[..n]).map_err(|err| say(&err))?;
            }
            w.flush().map_err(|err| say(&err))?;
            out.push(Written {
                path: path.to_string(),
                size,
                sha256: hex::encode(hash.finalize()),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(v: Value) -> Result<Spec, String> {
        let mut base = json!({"name": "ripgrep", "version": "15.1.0", "folder": "ripgrep",
            "kind": "zip", "commands": [{"path": "rg.exe", "name": "rg"}]});
        for (k, x) in v.as_object().unwrap() {
            base[k] = x.clone();
        }
        Spec::parse(&base)
    }

    #[test]
    fn forbidden_names_are_refused() {
        for bad in [
            "../x",
            "a/../b",
            "/x",
            "C:/x",
            "a:b",
            "CON",
            "a/nul.txt",
            "com1",
            "LPT³.log",
            "x.",
            "x ",
            "a//b",
            "a/./b",
            "",
            "a\\b",
            "a\u{1}b",
            "what?",
            "con .txt",
        ] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
        assert!(check_path(&"a".repeat(201)).is_err());
        for good in [
            "a",
            "bin/tool.exe",
            "console.txt",
            "com10",
            ".config/x",
            "日本/語.txt",
        ] {
            check_path(good).unwrap();
        }
    }

    #[test]
    fn names_that_collide_on_windows_are_refused() {
        assert!(check_files(["a/B.txt", "A/b.TXT"]).is_err());
        assert!(check_files(["a", "a/b"]).is_err());
        assert!(check_files(["a/b", "A"]).is_err());
        check_files(["a/b", "a/c", "ab"]).unwrap();
        let many: Vec<String> = (0..=MAX_FILES).map(|i| i.to_string()).collect();
        assert!(check_files(many.iter().map(String::as_str)).is_err());
    }

    #[test]
    fn values_are_checked() {
        spec(json!({})).unwrap();
        for bad in [
            json!({"folder": "Rip"}),
            json!({"folder": "a/b"}),
            json!({"folder": "nul"}),
            json!({"version": " "}),
            json!({"root": "../x"}),
            json!({"action": "available"}),
            json!({"commands": [{"path": "rg.bat", "name": "rg"}]}),
            json!({"commands": [{"path": "rg.exe", "name": "rg.exe"}]}),
            json!({"commands": [{"path": "rg.exe", "name": "a/b"}]}),
            json!({"commands": [{"path": "a.exe", "name": "x"}, {"path": "b.exe", "name": "X"}]}),
            json!({"shortcuts": [{"path": "a.exe", "name": "a:b"}]}),
            json!({"kind": "program", "commands": []}),
            json!({"kind": "program", "commands": [{"path": "bin/a.exe", "name": "a"}]}),
        ] {
            assert!(spec(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn commands_need_their_files_and_links_take_no_place() {
        let s = spec(json!({"commands": [{"path": "bin/rg64.exe", "name": "rg"}]})).unwrap();
        assert_eq!(s.links(), [("bin/rg.exe".into(), "bin/rg64.exe".into())]);
        assert_eq!(s.path_folders(), ["bin"]);
        let files = |f: &[&str]| f.iter().map(|x| x.to_string()).collect::<BTreeSet<_>>();
        s.check_against(&files(&["BIN/RG64.exe"])).unwrap();
        assert!(s.check_against(&files(&["other.exe"])).is_err());
        assert!(s
            .check_against(&files(&["bin/rg64.exe", "bin/RG.exe"]))
            .is_err());
        assert!(spec(json!({})).unwrap().links().is_empty());
    }

    #[test]
    fn folders_and_changes() {
        assert_eq!(
            folder_name("Sysinternals Suite (x64)"),
            "sysinternals-suite-x64"
        );
        assert_eq!(folder_name("日本"), "app");
        assert_eq!(folder_name("Con"), "app-con");
        assert_eq!(version_folder("1.2 beta/3"), "1.2-beta-3");
        assert_eq!(version_folder("current"), "v-current");
        assert_eq!(version_folder("1.new"), "v-1-new");
        assert_eq!(below("Rip/doc/a", "rip"), Some("doc/a"));
        assert_eq!(below("Ripper/a", "rip"), None);
        assert_eq!(common_root(&["a/b".into(), "a/c/d".into()]), "a");
        assert_eq!(common_root(&["a/b".into(), "c".into()]), "");
        let a = spec(json!({})).unwrap();
        let b = spec(json!({"commands": [{"path": "x.exe", "name": "x"}]})).unwrap();
        assert!(changes(&a, &a).is_empty());
        assert_eq!(
            changes(&a, &b),
            ["adds the command x", "no longer has the command rg"]
        );
    }

    #[cfg(feature = "archive")]
    mod archives {
        use super::*;
        use std::io::{Cursor, Write};
        use std::sync::{Arc, Mutex};
        use zip::{write::SimpleFileOptions, ZipWriter};

        fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
            let mut z = ZipWriter::new(Cursor::new(vec![]));
            for (n, b) in files {
                z.start_file(*n, SimpleFileOptions::default()).unwrap();
                z.write_all(b).unwrap();
            }
            z.finish().unwrap().into_inner()
        }

        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        #[test]
        fn unpacks_what_lies_below_the_root() {
            let z = zip(&[
                ("rip/rg.exe", b"MZ"),
                ("rip/doc/a.txt", b"hi"),
                ("x", b"no"),
            ]);
            let mut made: Vec<(String, Sink)> = vec![];
            let w = unpack(Cursor::new(&z), "rip", None, &mut |p| {
                let s = Sink::default();
                made.push((p.into(), s.clone()));
                Ok(Box::new(s))
            })
            .unwrap();
            let paths: Vec<&str> = w.iter().map(|w| w.path.as_str()).collect();
            assert_eq!(paths, ["rg.exe", "doc/a.txt"]);
            assert_eq!(w[0].size, 2);
            assert_eq!(*made[1].1 .0.lock().unwrap(), b"hi");
            assert_eq!(read_file(Cursor::new(&z), "x", 10).unwrap(), b"no");
            assert!(read_file(Cursor::new(&z), "x", 1).is_err());
        }

        #[test]
        fn a_bad_name_or_link_refuses_the_whole_archive() {
            for bad in ["../evil.exe", "a/../../b", "C:/x", "aux.txt", "a:stream"] {
                let z = zip(&[("good.exe", b"MZ"), (bad, b"x")]);
                let mut wrote = false;
                let r = unpack(Cursor::new(&z), "", None, &mut |_| {
                    wrote = true;
                    Ok(Box::new(Sink::default()))
                });
                assert!(r.is_err() && !wrote, "{bad}");
            }
            let mut z = ZipWriter::new(Cursor::new(vec![]));
            z.add_symlink("link", "/etc", SimpleFileOptions::default())
                .unwrap();
            let z = z.finish().unwrap().into_inner();
            assert!(list(Cursor::new(&z)).unwrap_err().contains("link"));
            assert!(list(Cursor::new(b"7z not a zip")).is_err());
        }
    }
}
