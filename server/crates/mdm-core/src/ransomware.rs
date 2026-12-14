// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ransomware protection (docs/design/ransomware-protection.md; contract §47; security path):
//! the rules that tell a program destroying people's files from one that only writes a lot, the
//! setting `desktop.ransomware_protection@1`, which addresses stay reachable while a device is
//! cut off, and the wire types of `POST /device/v1/ransomware/incidents`.
//!
//! Nothing here touches the OS: the agent's watchers say which program group changed which file
//! ([`Change`]) and [`Group::judge`] says what that amounts to.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

use crate::app_control::ProgramIdentity;

pub const SETTING: &str = "desktop.ransomware_protection@1";
/// Capability in the `mdm` inventory section: the agent carries out `ransomware_action`.
pub const CAPABILITY: &str = "ransomware_protection";
/// The longest a device stays cut off.
pub const MAX_ISOLATE_MINUTES: i64 = 10_080;

// =============================================================================================
// Setting
// =============================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Off,
    #[default]
    Audit,
    Enforce,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Low,
    High,
    #[default]
    #[serde(other)]
    Normal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FolderAccess {
    Audit,
    On,
    #[default]
    #[serde(other)]
    Unchanged,
}

/// A program that may change many files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Allowed {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

impl Allowed {
    /// What is filled in must all fit; an entry with nothing filled in allows nothing.
    pub fn matches(&self, p: &ProgramIdentity) -> bool {
        fn filled(v: &Option<String>) -> Option<&str> {
            v.as_deref().map(str::trim).filter(|s| !s.is_empty())
        }
        let (path, sha256, publisher) = (
            filled(&self.path),
            filled(&self.sha256),
            filled(&self.publisher),
        );
        if path.is_none() && sha256.is_none() && publisher.is_none() {
            return false;
        }
        let same = |a: &str, b: &Option<String>| {
            b.as_deref()
                .is_some_and(|b| a.to_lowercase() == b.to_lowercase())
        };
        if sha256.is_some_and(|h| !same(h, &p.sha256)) {
            return false;
        }
        if publisher.is_some_and(|w| !p.signed || !same(w, &p.publisher)) {
            return false;
        }
        let Some(want) = path else { return true };
        // Where anyone can write, anyone could put another program under the same name.
        if p.user_writable && sha256.is_none() {
            return false;
        }
        let Some(have) = p.path.as_deref().map(norm) else {
            return false;
        };
        let want = norm(want);
        match want.strip_suffix("/*") {
            Some(dir) => have.starts_with(&format!("{dir}/")),
            None => want == have,
        }
    }
}

/// `desktop.ransomware_protection@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Setting {
    pub mode: Mode,
    pub learning_days: u32,
    pub sensitivity: Sensitivity,
    pub files: u32,
    pub window_seconds: u32,
    pub cpu_percent: u32,
    pub stop_fast_writers: bool,
    pub decoy_files: bool,
    pub block_program: bool,
    pub allowed_programs: Vec<Allowed>,
    pub extra_folders: Vec<String>,
    pub ignored_folders: Vec<String>,
    pub isolate: bool,
    pub isolate_minutes: u32,
    pub controlled_folder_access: FolderAccess,
}

impl Default for Setting {
    fn default() -> Self {
        Setting {
            mode: Mode::Audit,
            learning_days: 0,
            sensitivity: Sensitivity::Normal,
            files: 20,
            window_seconds: 10,
            cpu_percent: 50,
            stop_fast_writers: false,
            decoy_files: true,
            block_program: true,
            allowed_programs: vec![],
            extra_folders: vec![],
            ignored_folders: vec![],
            isolate: false,
            isolate_minutes: 240,
            controlled_folder_access: FolderAccess::Unchanged,
        }
    }
}

impl Setting {
    pub fn active(&self) -> bool {
        matches!(self.mode, Mode::Audit | Mode::Enforce)
    }

    fn limit(&self) -> u32 {
        match self.sensitivity {
            Sensitivity::Low => 75,
            Sensitivity::Normal => 60,
            Sensitivity::High => 50,
        }
    }
}

// =============================================================================================
// Which files count
// =============================================================================================

/// Lower case with `/`, for comparing paths of both systems.
pub fn norm(path: &str) -> String {
    let p = path.replace('\\', "/").to_lowercase();
    match p.strip_prefix("//?/") {
        Some(rest) => rest.to_string(),
        None => p,
    }
}

/// Folders programs keep for themselves, wherever they lie.
const OWN_FOLDERS: &[&str] = &[
    "appdata",
    "node_modules",
    "target",
    "__pycache__",
    "venv",
    "$recycle.bin",
    "system volume information",
    "library",
    "caches",
    "cache",
    "tmp",
    "temp",
    "snap",
];

/// Whether a file is one of a person's: below a watched folder (`roots`, normalised), not in a
/// folder left out and not in one that programs use for themselves.
pub fn counts(path: &str, roots: &[String], ignored: &[String]) -> bool {
    let p = norm(path);
    let below = |dir: &String| {
        let dir = dir.trim_end_matches('/');
        !dir.is_empty()
            && p.strip_prefix(dir)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    if ignored.iter().any(below) {
        return false;
    }
    let Some(root) = roots.iter().filter(|r| below(r)).max_by_key(|r| r.len()) else {
        return false;
    };
    let rest = &p[root.trim_end_matches('/').len()..];
    let Some((dirs, _)) = rest.rsplit_once('/') else {
        return false;
    };
    let mut dirs = dirs.split('/').filter(|d| !d.is_empty());
    !dirs.any(|d| d.starts_with('.') || OWN_FOLDERS.contains(&d))
}

/// What a file of a type looks like inside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inside {
    Starts(&'static [&'static [u8]]),
    Text,
    /// A common type whose content isn't checked.
    Any,
}

const ZIP: &[&[u8]] = &[b"PK\x03\x04", b"PK\x05\x06"];
/// Office documents; with a password they are an OLE file around the encrypted document.
const OOXML: &[&[u8]] = &[b"PK\x03\x04", b"PK\x05\x06", b"\xd0\xcf\x11\xe0"];
const OLE: &[&[u8]] = &[
    b"\xd0\xcf\x11\xe0",
    b"PK\x03\x04",
    b"{\\rtf",
    b"\x09\x08",
    b"\xdb\xa5",
];

/// The type an ending stands for; `None` for an ending nobody knows.
fn inside(ending: &str) -> Option<Inside> {
    use Inside::{Any, Starts, Text};
    Some(match ending {
        "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "dotx" | "xltx" | "potx" | "ppsx"
        | "vsdx" | "xlsb" => Starts(OOXML),
        "odt" | "ods" | "odp" | "odg" | "zip" | "jar" | "epub" | "apk" | "pages" | "numbers"
        | "key" => Starts(ZIP),
        "doc" | "xls" | "ppt" | "msg" | "vsd" | "pub" | "mpp" => Starts(OLE),
        "pdf" => Starts(&[b"%PDF", b"\xef\xbb\xbf%PDF", b"%!PS"]),
        "jpg" | "jpeg" => Starts(&[b"\xff\xd8\xff"]),
        "png" => Starts(&[b"\x89PNG"]),
        "gif" => Starts(&[b"GIF8"]),
        "bmp" => Starts(&[b"BM"]),
        "tif" | "tiff" => Starts(&[b"II", b"MM"]),
        "webp" | "wav" | "avi" => Starts(&[b"RIFF"]),
        "psd" => Starts(&[b"8BPS"]),
        "gz" | "tgz" => Starts(&[b"\x1f\x8b"]),
        "7z" => Starts(&[b"7z\xbc\xaf"]),
        "rar" => Starts(&[b"Rar!"]),
        "xz" => Starts(&[b"\xfd7zXZ"]),
        "bz2" => Starts(&[b"BZh"]),
        "zst" => Starts(&[b"\x28\xb5\x2f\xfd"]),
        "kdbx" => Starts(&[b"\x03\xd9\xa2\x9a"]),
        "sqlite" | "sqlite3" => Starts(&[b"SQLite"]),
        "accdb" | "mdb" => Starts(&[b"\x00\x01\x00\x00"]),
        "pst" | "ost" => Starts(&[b"!BDN"]),
        "flac" => Starts(&[b"fLaC"]),
        "rtf" => Starts(&[b"{\\rtf"]),
        "txt" | "csv" | "tsv" | "md" | "json" | "xml" | "html" | "htm" | "yaml" | "yml" | "ini"
        | "cfg" | "conf" | "log" | "sql" | "svg" | "tex" | "ics" | "vcf" | "eml" | "c" | "h"
        | "cpp" | "cs" | "java" | "py" | "js" | "ts" | "tsx" | "rs" | "go" | "rb" | "php"
        | "sh" | "ps1" | "bat" | "cmd" | "css" | "toml" | "kt" | "swift" | "vb" | "lua" | "r" => {
            Text
        }
        "mp3" | "mp4" | "m4a" | "m4v" | "mov" | "mkv" | "wmv" | "webm" | "ogg" | "heic"
        | "heif" | "raw" | "cr2" | "cr3" | "nef" | "arw" | "dng" | "ai" | "eps" | "indd"
        | "dwg" | "dxf" | "stl" | "step" | "stp" | "skp" | "blend" | "sldprt" | "sldasm"
        | "slddrw" | "ipt" | "iam" | "idw" | "rvt" | "3dm" | "3mf" | "f3d" | "aac" | "mpg"
        | "mpeg" | "aiff" | "ppk" | "ova" | "db" | "dat" | "bin" | "iso" | "vhd" | "vhdx"
        | "vmdk" | "vdi" | "qcow2" | "bak" | "tmp" | "part" | "lnk" | "url" | "exe" | "dll"
        | "msi" | "so" | "o" | "obj" | "pdb" | "class" | "pyc" | "ttf" | "otf" | "woff"
        | "woff2" | "ico" | "tar" | "deb" | "rpm" | "gpg" | "asc" | "age" | "pem" | "pfx"
        | "p12" | "crt" | "cer" | "lock" | "swp" | "old" | "orig" | "one" | "onepkg" | "xmind"
        | "drawio" | "ipynb" | "parquet" | "crdownload" | "download" | "partial" | "torrent"
        | "srt" | "dic" | "reg" | "lst" | "map" | "patch" | "diff" => Any,
        _ => return None,
    })
}

/// Endings of files that matter to a person or a company and can't be made again: documents,
/// mail, pictures, recordings, drawings, archives, databases, disks and keys. Source code, build
/// output, settings and logs are left out (owner, 12 Dec 2026): developers' tools rewrite
/// hundreds of them in seconds, and version control has them.
const CRITICAL: &[&[&str]] = &[
    // Documents and notes
    &[
        "docx", "docm", "dotx", "doc", "odt", "rtf", "pdf", "txt", "md", "tex", "epub", "pages",
        "one", "onepkg", "xmind", "drawio", "pub", "eps",
    ],
    // Tables
    &[
        "xlsx", "xlsm", "xlsb", "xltx", "xls", "ods", "csv", "tsv", "numbers",
    ],
    // Slides and plans
    &[
        "pptx", "pptm", "potx", "ppsx", "ppt", "odp", "key", "vsdx", "vsd", "odg", "mpp",
    ],
    // Mail, calendars and contacts
    &["msg", "eml", "pst", "ost", "ics", "vcf"],
    // Pictures
    &[
        "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic", "heif", "raw", "cr2",
        "cr3", "nef", "arw", "dng", "svg",
    ],
    // Design and drawings
    &[
        "psd", "ai", "indd", "dwg", "dxf", "stl", "step", "stp", "skp", "blend", "sldprt",
        "sldasm", "slddrw", "ipt", "iam", "idw", "rvt", "3dm", "3mf", "f3d",
    ],
    // Sound and film
    &[
        "mp3", "m4a", "wav", "flac", "ogg", "aac", "aiff", "mp4", "m4v", "mov", "mkv", "wmv",
        "webm", "avi", "mpg", "mpeg",
    ],
    // Archives and backups
    &[
        "zip", "7z", "rar", "gz", "tgz", "xz", "bz2", "zst", "tar", "bak",
    ],
    // Databases
    &["accdb", "mdb", "sqlite", "sqlite3", "db"],
    // Disks of virtual machines
    &["vhd", "vhdx", "vmdk", "vdi", "qcow2", "ova", "iso"],
    // Keys and passwords
    &["kdbx", "pem", "pfx", "p12", "ppk", "gpg", "age"],
];

/// Whether the file is one of [`CRITICAL`], going by its own ending or the one it had before an
/// unknown one was put behind it.
fn critical(path: &str) -> bool {
    let is = |p: &str| {
        let e = split(name_of(p)).0;
        CRITICAL.iter().any(|g| g.contains(&e.as_str()))
    };
    is(path) || original(path).is_some_and(is)
}

fn name_of(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn folder_of(path: &str) -> String {
    let p = norm(path);
    p.rsplit_once('/')
        .map(|(d, _)| d.to_string())
        .unwrap_or_default()
}

/// A file name's last ending in lower case, and what comes before it.
fn split(name: &str) -> (String, &str) {
    match name.rsplit_once('.') {
        Some((stem, e)) if !stem.is_empty() && !e.is_empty() => (e.to_lowercase(), stem),
        _ => (String::new(), name),
    }
}

/// `report.docx.locked` → `report.docx`: the path the file had before an unknown ending was put
/// behind its own. `None` where that isn't what the name says.
pub fn original(path: &str) -> Option<&str> {
    let name = name_of(path);
    let (last, mut stem) = split(name);
    if last.is_empty() || inside(&last).is_some() {
        return None;
    }
    // Some put an ID or an address between: `report.docx.[id-123].[mail@host].locked`.
    for _ in 0..4 {
        let (e, rest) = split(stem);
        if e.is_empty() {
            return None;
        }
        if inside(&e).is_some() {
            return path.get(..path.len() - name.len() + stem.len());
        }
        stem = rest;
    }
    None
}

/// What a look into a changed file said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Content {
    /// Not read, or nothing can be said about its type.
    #[default]
    Unread,
    Intact,
    Destroyed,
}

/// Bits per byte of these bytes.
fn entropy(b: &[u8]) -> f64 {
    let mut n = [0u32; 256];
    for x in b {
        n[*x as usize] += 1;
    }
    let len = b.len() as f64;
    n.iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = f64::from(*c) / len;
            -p * p.log2()
        })
        .sum()
}

/// Whether bytes look like the output of a cipher. Fewer bytes can't reach 8 bits each, so the
/// limit goes with their number.
pub fn looks_random(b: &[u8]) -> bool {
    let limit = match b.len() {
        0..=63 => return false,
        64..=127 => 5.6,
        128..=255 => 6.3,
        256..=511 => 6.9,
        512..=1023 => 7.3,
        1024..=2047 => 7.55,
        _ => 7.75,
    };
    entropy(b) >= limit
}

/// Looks at the start and a piece from the middle of a file (the middle may be empty).
pub fn look(path: &str, start: &[u8], middle: &[u8]) -> Content {
    let kind = inside(&split(name_of(path)).0)
        .or_else(|| original(path).and_then(|o| inside(&split(name_of(o)).0)));
    let destroyed = match kind {
        None | Some(Inside::Any) => return Content::Unread,
        Some(Inside::Starts(known)) => {
            !known.iter().any(|k| start.starts_with(k)) && looks_random(start)
        }
        // Text in other encodings isn't UTF-8 either, but far from random.
        Some(Inside::Text) => [start, middle]
            .iter()
            .any(|b| looks_random(b) && !readable(b)),
    };
    if destroyed {
        Content::Destroyed
    } else {
        Content::Intact
    }
}

/// UTF-8, apart from a character cut in two at either end of the piece.
fn readable(b: &[u8]) -> bool {
    let start = b.iter().take(3).take_while(|x| **x & 0xc0 == 0x80).count();
    match std::str::from_utf8(&b[start..]) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    }
}

// =============================================================================================
// Judging a program group
// =============================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A file that was there before was written to.
    Rewritten,
    /// A new file took the place of one that was there before.
    Replaced,
    /// A file that was there before got another name.
    Renamed,
    /// A new file. Counts only as a note, or when it took a real one's place.
    Created,
}

/// One file a program group changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Milliseconds on a clock that only goes forward.
    pub at: u64,
    pub path: String,
    /// Renamed: the name before.
    pub was: Option<String>,
    pub kind: Kind,
    pub content: Content,
    pub decoy: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sign {
    ContentDestroyed,
    DecoyChanged,
    NewEnding,
    NoteInFolders,
    ManyFolders,
    HighCpu,
    UserWritableProgram,
    #[serde(other)]
    Unknown,
}

impl Sign {
    /// Signs that files are being taken from their owner, not only changed quickly.
    fn strong(self) -> bool {
        matches!(
            self,
            Sign::ContentDestroyed | Sign::DecoyChanged | Sign::NewEnding
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Fast, with high CPU use, through several folders, but the files look intact.
    FastWriter,
    Ransomware,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub verdict: Verdict,
    pub points: u32,
    pub signs: Vec<Sign>,
    pub files: usize,
    pub folders: usize,
    pub destroyed: usize,
    /// The ending most of the files got.
    pub ending: Option<String>,
    pub examples: Vec<String>,
    /// How long it took, in milliseconds.
    pub took: u64,
}

/// Facts about the program that go with its changes.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Program {
    /// CPU use in percent of one core since the group's first change in the window.
    pub cpu: f64,
    /// Its file lies where standard users can write.
    pub user_writable: bool,
}

/// The slow window: this long, and this many times the files.
const SLOW_MS: u64 = 600_000;
const SLOW_TIMES: usize = 4;
/// With a decoy changed, so many files are enough.
const WITH_DECOY: usize = 3;
/// Changes kept per group.
const MAX_KEPT: usize = 4000;
pub const MAX_EXAMPLES: usize = 10;

/// What one program group changed lately.
#[derive(Debug, Clone, Default)]
pub struct Group {
    /// By normalised path: a file written a hundred times is one file.
    files: HashMap<String, Change>,
}

fn window(now: u64, s: &Setting) -> u64 {
    now.saturating_sub(u64::from(s.window_seconds) * 1000)
}

impl Group {
    pub fn add(&mut self, mut c: Change) {
        if let Some(before) = c.was.as_deref().and_then(|w| self.files.remove(&norm(w))) {
            if c.content == Content::Unread {
                c.content = before.content;
            }
            c.decoy |= before.decoy;
            if before.kind == Kind::Created {
                // Its own new file got its final name.
                c.kind = Kind::Created;
            }
            c.was = before.was.or(c.was);
        }
        if let Some(b) = self.files.get(&norm(&c.path)) {
            if c.content == Content::Unread {
                c.content = b.content;
            }
            c.decoy |= b.decoy;
            if c.was.is_none() {
                c.was.clone_from(&b.was);
            }
            // First made, then written: still a new file. What it replaced stays replaced.
            if c.kind == Kind::Rewritten {
                c.kind = b.kind;
            }
        }
        self.files.insert(norm(&c.path), c);
        if self.files.len() > MAX_KEPT {
            // A quarter at once, so this isn't done for every file. What doesn't count goes first:
            // a build must not push the documents out.
            let mut order: Vec<(bool, u64, String)> = self
                .files
                .iter()
                .map(|(k, c)| (matters(c), c.at, k.clone()))
                .collect();
            order.sort_unstable();
            for (_, _, k) in order.drain(..MAX_KEPT / 4) {
                self.files.remove(&k);
            }
        }
    }

    /// A new file named after an original that is gone took its place. Called before
    /// [`Group::judge`], since the original often goes after the new file is written.
    pub fn settle(&mut self, exists: impl Fn(&str) -> bool) {
        for c in self.files.values_mut() {
            if c.kind == Kind::Created && original(&c.path).is_some_and(|o| !exists(o)) {
                c.kind = Kind::Replaced;
            }
        }
    }

    /// Forgets what is older than the slow window; whether anything is left.
    pub fn prune(&mut self, now: u64) -> bool {
        self.files.retain(|_, c| c.at + SLOW_MS >= now);
        !self.files.is_empty()
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// The first change in the window that ends now.
    pub fn since(&self, now: u64, s: &Setting) -> Option<u64> {
        let from = window(now, s);
        let recent = self.files.values().map(|c| c.at).filter(|at| *at >= from);
        recent.min()
    }

    /// Whether it is worth finding out more (the program, its CPU use) and judging.
    pub fn due(&self, now: u64, s: &Setting) -> bool {
        let from = window(now, s);
        let (mut fast, mut slow, mut decoy) = (0usize, 0usize, false);
        for c in self.files.values() {
            if matters(c) && (takes(c) || original(&c.path).is_some()) {
                slow += 1;
                fast += usize::from(c.at >= from);
                decoy |= c.decoy;
            }
        }
        fast >= s.files as usize
            || slow >= s.files as usize * SLOW_TIMES
            || (decoy && slow >= WITH_DECOY)
    }

    /// What the changes amount to; `None` = nothing to act on or report.
    pub fn judge(&self, now: u64, s: &Setting, p: Program) -> Option<Finding> {
        let from = window(now, s);
        let all: Vec<&Change> = self
            .files
            .values()
            .filter(|c| matters(c) && takes(c) && c.at + SLOW_MS >= now)
            .collect();
        let recent: Vec<&Change> = all.iter().filter(|c| c.at >= from).copied().collect();
        let decoy = all.iter().any(|c| c.decoy);
        if recent.len() >= s.files as usize {
            if let Some(f) = self.weigh(&recent, decoy, s, p, true) {
                return Some(f);
            }
        }
        if decoy && all.len() >= WITH_DECOY {
            if let Some(f) = self.weigh(&all, decoy, s, p, false) {
                return Some(f);
            }
        }
        // Slowly, to stay below the limit: only where nearly everything it touched is destroyed.
        if all.len() >= s.files as usize * SLOW_TIMES {
            let of = |x: Content| all.iter().filter(|c| c.content == x).count();
            let (bad, good) = (of(Content::Destroyed), of(Content::Intact));
            if bad >= s.files as usize && bad >= good * 4 {
                return self.weigh(&all, decoy, s, p, false);
            }
        }
        None
    }

    fn weigh(
        &self,
        files: &[&Change],
        decoy: bool,
        s: &Setting,
        p: Program,
        fast: bool,
    ) -> Option<Finding> {
        let mut signs = vec![];
        let mut points = 0;
        let mut add = |sign: Sign, n: u32| {
            signs.push(sign);
            points += n;
        };
        let of = |x: Content| files.iter().filter(|c| c.content == x).count();
        let destroyed = of(Content::Destroyed);
        if destroyed >= 3 && destroyed >= of(Content::Intact) {
            add(Sign::ContentDestroyed, 50);
        }
        if decoy {
            add(Sign::DecoyChanged, 40);
        }
        let mut endings: BTreeMap<String, usize> = BTreeMap::new();
        for c in files {
            if let Some(e) = new_ending(&c.path, c.was.as_deref()) {
                *endings.entry(e).or_default() += 1;
            }
        }
        let changed: usize = endings.values().sum();
        let mut ending = None;
        if changed >= 3 && changed * 2 >= files.len() {
            let top = endings.iter().max_by_key(|(_, n)| **n);
            ending = top
                .filter(|(_, n)| **n * 10 >= changed * 9)
                .map(|(e, _)| e.clone());
            add(Sign::NewEnding, if ending.is_some() { 35 } else { 25 });
        }
        let mut notes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for c in self.files.values().filter(|c| c.kind == Kind::Created) {
            let name = name_of(&c.path).to_lowercase();
            if is_note(&name) {
                notes.entry(name).or_default().insert(folder_of(&c.path));
            }
        }
        if notes.values().any(|f| f.len() >= 3) {
            add(Sign::NoteInFolders, 15);
        }
        let folders: BTreeSet<String> = files.iter().map(|c| folder_of(&c.path)).collect();
        if folders.len() >= 3 {
            add(Sign::ManyFolders, 10);
        }
        let hot = p.cpu >= f64::from(s.cpu_percent);
        if hot {
            add(Sign::HighCpu, 10);
        }
        if p.user_writable {
            add(Sign::UserWritableProgram, 10);
        }
        let verdict = if signs.iter().any(|x| x.strong()) && points >= s.limit() {
            Verdict::Ransomware
        } else if fast && hot && folders.len() >= 3 && p.user_writable {
            Verdict::FastWriter
        } else {
            return None;
        };
        let mut sorted = files.to_vec();
        sorted.sort_by(|a, b| (a.at, &a.path).cmp(&(b.at, &b.path)));
        Some(Finding {
            verdict,
            points,
            signs,
            files: files.len(),
            folders: folders.len(),
            destroyed,
            ending,
            took: sorted.last()?.at - sorted.first()?.at,
            examples: sorted
                .iter()
                .take(MAX_EXAMPLES)
                .map(|c| c.path.clone())
                .collect(),
        })
    }
}

/// Whether the file is a critical one, by its name now or before.
fn matters(c: &Change) -> bool {
    c.decoy || critical(&c.path) || c.was.as_deref().is_some_and(critical)
}

/// Whether a change took something a person had.
fn takes(c: &Change) -> bool {
    match c.kind {
        Kind::Rewritten | Kind::Replaced | Kind::Renamed => true,
        // A "new" document full of noise took the place of a real one: many write next to the
        // file and then rename over it. An encrypted copy beside an original that stays is
        // somebody's backup.
        Kind::Created => {
            c.content == Content::Destroyed && inside(&split(name_of(&c.path)).0).is_some()
        }
    }
}

/// The ending nobody knows that a file of a known type got.
fn new_ending(path: &str, was: Option<&str>) -> Option<String> {
    let (last, _) = split(name_of(path));
    if last.is_empty() || inside(&last).is_some() {
        return None;
    }
    let before = was.is_some_and(|w| inside(&split(name_of(w)).0).is_some());
    (before || original(path).is_some()).then_some(last)
}

/// Names that programs themselves put into many folders.
const NO_NOTES: &[&str] = &[
    "index.html",
    "license.txt",
    "requirements.txt",
    "cmakelists.txt",
    "robots.txt",
];

fn is_note(name: &str) -> bool {
    matches!(
        split(name).0.as_str(),
        "txt" | "html" | "htm" | "hta" | "rtf"
    ) && !NO_NOTES.contains(&name)
}

// =============================================================================================
// Programs that are ended but never blocked, or never ended
// =============================================================================================

/// The program's name without `.exe`, in lower case.
fn program_name(path: &str) -> String {
    let n = norm(path);
    let n = name_of(&n);
    n.strip_suffix(".exe").unwrap_or(n).to_string()
}

const INTERPRETERS: &[&str] = &[
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "python",
    "pythonw",
    "py",
    "pypy",
    "perl",
    "ruby",
    "node",
    "php",
    "lua",
    "java",
    "javaw",
    "dotnet",
    "deno",
    "bun",
    "bash",
    "sh",
    "dash",
    "zsh",
    "ksh",
    "fish",
    "busybox",
    "rundll",
    "regsvr",
    "msbuild",
];

/// Runs other people's scripts: blocking it would hit everything that uses it.
pub fn interpreter(path: &str) -> bool {
    let n = program_name(path);
    let stem = n.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    INTERPRETERS.contains(&stem)
}

/// Compilers, assemblers and linkers. Not build tools that run scripts (`make`, `cmake`,
/// `msbuild`): those can be told to write anything anywhere.
const COMPILERS: &[&str] = &[
    "cc",
    "c++",
    "gcc",
    "g++",
    "cc1",
    "cc1plus",
    "collect2",
    "lto1",
    "gfortran",
    "f951",
    "gnat1",
    "gccgo",
    "gdc",
    "clang",
    "clang++",
    "clang-cl",
    "flang",
    "cl",
    "c1",
    "c1xx",
    "c2",
    "link",
    "lib",
    "lld",
    "lld-link",
    "ld",
    "ld.lld",
    "ld.gold",
    "ld.bfd",
    "mold",
    "as",
    "ar",
    "ranlib",
    "llvm-ar",
    "ml",
    "ml64",
    "nasm",
    "yasm",
    "rc",
    "cvtres",
    "midl",
    "icx",
    "icpx",
    "rustc",
    "javac",
    "csc",
    "vbc",
    "fsc",
    "vbcscompiler",
    "swiftc",
    "swift-frontend",
    "ghc",
    "ocamlopt",
    "fpc",
    "dmd",
    "ldc2",
    "tcc",
];

/// Whether a program is a compiler whose changes don't count (owner, 12 Dec 2026). Anybody can
/// call a program `gcc`, so it must be signed or the distribution's own, and lie where standard
/// users can't write. One in a person's folder (rustup) isn't known by this, but what it writes
/// doesn't count either ([`CRITICAL`]).
pub fn compiler(p: &ProgramIdentity) -> bool {
    if p.user_writable || !(p.signed || p.package_verified) {
        return false;
    }
    let Some(name) = p.path.as_deref().map(program_name) else {
        return false;
    };
    // `x86_64-linux-gnu-g++-13`, `clang-18`
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    let known = |n: &str| COMPILERS.contains(&n);
    known(&program_name(p.path.as_deref().unwrap_or_default()))
        || known(name)
        || name
            .rsplit_once('-')
            .is_some_and(|(target, n)| target.contains('-') && known(n))
}

impl Finding {
    /// No compiler scrambles documents or opens a decoy: then its name protects nothing.
    pub fn fits_a_compiler(&self) -> bool {
        !self
            .signs
            .iter()
            .any(|s| matches!(s, Sign::ContentDestroyed | Sign::DecoyChanged))
    }
}

const NEVER_END: &[&str] = &[
    "",
    "system",
    "registry",
    "smss",
    "csrss",
    "wininit",
    "winlogon",
    "services",
    "lsass",
    "lsaiso",
    "svchost",
    "dwm",
    "fontdrvhost",
    "explorer",
    "systemd",
    "init",
    "systemd-logind",
    "systemd-udevd",
    "systemd-journald",
    "dbus-daemon",
    "dbus-broker",
    "gdm3",
    "gdm",
    "sddm",
    "lightdm",
    "gnome-shell",
    "kwin_wayland",
    "plasmashell",
    "xorg",
    "sshd",
    "login",
    "mydm-agent",
    "mydm-tray",
    "mydm-sync",
];

/// Ending one of these takes the OS or the person's whole session down. A name says little (any
/// program can be called `svchost`), so the caller also makes sure it is the system's own file.
pub fn never_end(path: &str) -> bool {
    NEVER_END.contains(&program_name(path).as_str())
}

// =============================================================================================
// Cutting a device off
// =============================================================================================

/// The ranges between these, up to `last`.
fn between(keep: &BTreeSet<(u128, u128)>, last: u128) -> Vec<(u128, u128)> {
    let mut out = vec![];
    let mut next = Some(0u128);
    for (a, b) in keep {
        let Some(n) = next else { return out };
        if *a > n {
            out.push((n, a - 1));
        }
        next = if *b >= last { None } else { Some(n.max(b + 1)) };
    }
    if let Some(n) = next {
        out.push((n, last));
    }
    out
}

/// Every address except these, as ranges: what a firewall has to block so only they are left.
/// Loopback stays, and what a device needs to find its neighbours over IPv6.
pub fn all_but(keep: &[IpAddr]) -> Vec<(IpAddr, IpAddr)> {
    let v4 = |a: Ipv4Addr| u128::from(u32::from(a));
    let v6 = |a: &str| a.parse::<Ipv6Addr>().map(u128::from).unwrap_or(1);
    let mut four = BTreeSet::from([(
        v4(Ipv4Addr::new(127, 0, 0, 0)),
        v4(Ipv4Addr::new(127, 255, 255, 255)),
    )]);
    let mut six = BTreeSet::from([
        (1, 1),
        (v6("fe80::"), v6("fe80::ffff:ffff:ffff:ffff")),
        (v6("ff02::"), v6("ff02::1:ffff:ffff")),
    ]);
    for ip in keep {
        match ip.to_canonical() {
            IpAddr::V4(a) => four.insert((v4(a), v4(a))),
            IpAddr::V6(a) => six.insert((a.into(), a.into())),
        };
    }
    let mut out: Vec<(IpAddr, IpAddr)> = vec![];
    for (a, b) in between(&four, u32::MAX.into()) {
        out.push((
            Ipv4Addr::from(a as u32).into(),
            Ipv4Addr::from(b as u32).into(),
        ));
    }
    for (a, b) in between(&six, u128::MAX) {
        out.push((Ipv6Addr::from(a).into(), Ipv6Addr::from(b).into()));
    }
    out
}

// =============================================================================================
// Wire types (contract §47)
// =============================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Only reported: audit mode, learning days, or a fast writer.
    #[default]
    Reported,
    Stopped,
    /// It had to be stopped and couldn't be; `detail` says why.
    NotStopped,
    #[serde(other)]
    Unknown,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Reported => "reported",
            Action::Stopped => "stopped",
            Action::NotStopped => "not_stopped",
            Action::Unknown => "unknown",
        }
    }
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::FastWriter => "fast_writer",
            Verdict::Ransomware => "ransomware",
            Verdict::Unknown => "unknown",
        }
    }
}

/// What happened on a device. File names only, never contents or command lines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    /// Made on the device; sent again after a lost answer, it counts once.
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub verdict: Verdict,
    #[serde(default)]
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The program's file can't start again.
    #[serde(default)]
    pub blocked: bool,
    /// The device was cut off from the network.
    #[serde(default)]
    pub isolated: bool,
    #[serde(default)]
    pub points: u32,
    #[serde(default)]
    pub signs: Vec<Sign>,
    #[serde(default)]
    pub files: u32,
    #[serde(default)]
    pub folders: u32,
    #[serde(default)]
    pub destroyed: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ending: Option<String>,
    #[serde(default)]
    pub examples: Vec<String>,
    #[serde(default)]
    pub cpu_percent: u32,
    #[serde(default)]
    pub took_ms: u64,
    pub program: ProgramIdentity,
    /// For an interpreter: the script it ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    /// The program that started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// The account it ran as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// `POST /device/v1/ransomware/incidents`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentsRequest {
    pub incidents: Vec<Incident>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentsResponse {
    /// How many were new.
    pub accepted: usize,
}

pub const MAX_PER_CALL: usize = 50;

fn sha256_ok(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks a report; text that is too long is refused, since the agent cuts it.
pub fn check_request(r: &IncidentsRequest, now: DateTime<Utc>) -> Result<(), String> {
    if r.incidents.len() > MAX_PER_CALL {
        return Err(format!("at most {MAX_PER_CALL} incidents per call"));
    }
    let long = |v: &Option<String>, n: usize| v.as_deref().is_some_and(|s| s.chars().count() > n);
    for (i, x) in r.incidents.iter().enumerate() {
        let bad = |what: &str| Err(format!("incidents[{i}]: {what}"));
        if x.at > now + chrono::Duration::days(1) {
            return bad("`at` is in the future");
        }
        if x.examples.len() > MAX_EXAMPLES || x.examples.iter().any(|e| e.chars().count() > 1024) {
            return bad("`examples` holds at most 10 paths of 1024 characters");
        }
        if x.signs.len() > 32 || long(&x.ending, 64) || long(&x.detail, 500) {
            return bad("`signs`, `ending` or `detail` is too long");
        }
        let p = &x.program;
        if [&x.script, &x.parent, &p.path, &p.file_name]
            .iter()
            .any(|v| long(v, 1024))
            || [&x.user, &p.publisher, &p.product, &p.version, &p.package]
                .iter()
                .any(|v| long(v, 256))
        {
            return bad("a name or path is too long");
        }
        if p.sha256.as_deref().is_some_and(|h| !sha256_ok(h)) {
            return bad("`program.sha256` must be 64 hex digits");
        }
    }
    Ok(())
}

/// Parameters of the signed command `ransomware_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum CommandParams {
    /// The program with this SHA-256 may run again on this device.
    Release { sha256: String },
    /// Cut the device off from the network for at most so long.
    Isolate { minutes: i64 },
    /// Back onto the network.
    Reconnect,
}

pub fn check_command(p: &serde_json::Value) -> Result<CommandParams, String> {
    let c: CommandParams = serde_json::from_value(p.clone())
        .map_err(|_| "`params.action` must be release, isolate or reconnect".to_string())?;
    match &c {
        CommandParams::Release { sha256 } if !sha256_ok(sha256) => {
            Err("`params.sha256` must be 64 hex digits".into())
        }
        CommandParams::Isolate { minutes } if !(5..=MAX_ISOLATE_MINUTES).contains(minutes) => {
            Err(format!("`params.minutes` must be 5-{MAX_ISOLATE_MINUTES}"))
        }
        _ => Ok(c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Bytes that look like a cipher's, the same on every run.
    fn noise(n: usize) -> Vec<u8> {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    fn change(at: u64, path: &str, kind: Kind, content: Content) -> Change {
        Change {
            at,
            path: path.into(),
            was: None,
            kind,
            content,
            decoy: false,
        }
    }

    const HOT: Program = Program {
        cpu: 95.0,
        user_writable: true,
    };
    const COLD: Program = Program {
        cpu: 3.0,
        user_writable: false,
    };
    const HOT_INSTALLED: Program = Program {
        cpu: 99.0,
        user_writable: false,
    };

    fn judge(g: &Group, now: u64, p: Program) -> Option<Finding> {
        g.judge(now, &Setting::default(), p)
    }

    #[test]
    fn content() {
        let n = noise(4096);
        assert_eq!(look("a.docx", b"PK\x03\x04rest", &[]), Content::Intact);
        assert_eq!(look("a.docx", &n, &[]), Content::Destroyed);
        assert_eq!(look("a.docx.locked", &n, &[]), Content::Destroyed);
        assert_eq!(look("notes.txt", &n, &[]), Content::Destroyed);
        assert_eq!(look("small.txt", &noise(100), &[]), Content::Destroyed);
        // Only the middle is encrypted.
        let text = "The quick brown fox jumps over the lazy dog. ".repeat(90);
        assert_eq!(look("notes.txt", text.as_bytes(), &n), Content::Destroyed);
        assert_eq!(look("notes.txt", text.as_bytes(), &[]), Content::Intact);
        let chinese = "所有人都应该知道备份的重要性，文件可能随时丢失。".repeat(60);
        // A piece of a file may start and end inside a character.
        let cut = &chinese.as_bytes()[1..chinese.len() - 1];
        assert_eq!(look("notes.txt", cut, &[]), Content::Intact);
        // Compressed is not encrypted.
        let mut gz = b"\x1f\x8b\x08".to_vec();
        gz.extend(&n);
        assert_eq!(look("notes.txt.gz", &gz, &[]), Content::Intact);
        // A text saved as .doc, an empty file, a file made ahead and still zero.
        assert_eq!(look("a.doc", text.as_bytes(), &[]), Content::Intact);
        assert_eq!(look("a.docx", &[], &[]), Content::Intact);
        assert_eq!(look("a.pdf", &[0; 4096], &[]), Content::Intact);
        assert_eq!(look("a.mp4", &n, &[]), Content::Unread);
        assert_eq!(look("a.whatever", &n, &[]), Content::Unread);
    }

    #[test]
    fn the_name_before() {
        assert_eq!(original("/h/a.docx.locked"), Some("/h/a.docx"));
        assert_eq!(
            original(r"C:\x\a.b.pdf.[id-7].[me@x].crypt"),
            Some(r"C:\x\a.b.pdf")
        );
        assert_eq!(original("/h/a.txt.gz"), None);
        assert_eq!(original("/h/a.locked"), None);
        assert_eq!(original("/h/.profile"), None);
    }

    #[test]
    fn which_files_count() {
        let roots = vec!["c:/users/ann".to_string(), "d:/projects".to_string()];
        let no = vec!["d:/projects/scratch".to_string()];
        let c = |p: &str| counts(p, &roots, &no);
        assert!(c(r"C:\Users\Ann\Documents\a.docx"));
        assert!(!c(r"C:\Users\Ann\.config\a.docx"));
        assert!(c(r"C:\Users\Ann\Documents\.0 a.docx"));
        assert!(c(r"D:\Projects\x\a.txt"));
        assert!(!c(r"D:\Projects\scratch\a.txt"));
        assert!(c(r"D:\Projects\scratch2\a.txt"));
        assert!(!c(r"C:\Users\Ann\AppData\Local\x\a.json"));
        assert!(!c(r"C:\Users\Ann\src\app\node_modules\x\a.js"));
        assert!(!c(r"C:\Users\Ann\src\.git\objects\a"));
        assert!(!c(r"C:\Users\Anna\Documents\a.docx"));
        assert!(!c(r"C:\Windows\Temp\a.txt"));
    }

    fn in_place(n: u64, step: u64) -> Group {
        let mut g = Group::default();
        for i in 0..n {
            g.add(change(
                i * step,
                &format!("/home/ann/d{}/f{i}.docx", i % 5),
                Kind::Rewritten,
                Content::Destroyed,
            ));
        }
        g
    }

    #[test]
    fn encrypting_in_place_is_caught() {
        let g = in_place(20, 100);
        assert!(g.due(2000, &Setting::default()));
        let f = judge(&g, 2000, HOT).unwrap();
        assert_eq!(f.verdict, Verdict::Ransomware);
        assert_eq!((f.files, f.folders, f.destroyed), (20, 5, 20));
        assert_eq!((f.examples.len(), f.took), (MAX_EXAMPLES, 1900));
        // Even by a program of the system with little CPU.
        assert_eq!(judge(&g, 2000, COLD).unwrap().verdict, Verdict::Ransomware);
    }

    #[test]
    fn a_new_file_in_the_place_of_the_old_one_is_caught() {
        // On a share whose files can't be read.
        let mut g = Group::default();
        for i in 0..25 {
            g.add(change(
                i * 50,
                &format!("/srv/share/d{}/f{i}.xlsx.lock3d", i % 4),
                Kind::Created,
                Content::Unread,
            ));
        }
        assert!(g.due(1500, &Setting::default()));
        // The originals are still there: somebody's encrypted copies.
        g.settle(|_| true);
        assert!(judge(&g, 1500, HOT).is_none());
        g.settle(|o| !o.ends_with(".xlsx"));
        let f = judge(&g, 1500, HOT).unwrap();
        assert_eq!(f.verdict, Verdict::Ransomware);
        assert_eq!(f.ending.as_deref(), Some("lock3d"));
    }

    #[test]
    fn renaming_afterwards_is_one_file() {
        let mut g = in_place(20, 50);
        for i in 0..20 {
            let was = format!("/home/ann/d{}/f{i}.docx", i % 5);
            let now = format!("{was}.x9");
            g.add(Change {
                was: Some(was),
                ..change(1100, &now, Kind::Renamed, Content::Unread)
            });
        }
        let f = judge(&g, 1500, COLD).unwrap();
        assert_eq!((f.files, f.destroyed), (20, 20));
        assert!(f.signs.contains(&Sign::NewEnding));
    }

    #[test]
    fn writing_beside_and_renaming_over_is_caught() {
        let mut g = Group::default();
        for i in 0..20 {
            let tmp = format!("/home/ann/d{}/f{i}.tmp", i % 5);
            g.add(change(i * 50, &tmp, Kind::Created, Content::Unread));
            let to = format!("/home/ann/d{}/f{i}.pdf", i % 5);
            g.add(Change {
                was: Some(tmp),
                ..change(i * 50 + 1, &to, Kind::Renamed, Content::Destroyed)
            });
        }
        assert_eq!(judge(&g, 1500, HOT).unwrap().verdict, Verdict::Ransomware);
    }

    #[test]
    fn a_decoy_gives_it_away_early() {
        let mut g = in_place(2, 100);
        assert!(!g.due(300, &Setting::default()));
        g.add(Change {
            decoy: true,
            ..change(
                300,
                "/home/ann/.0 plans/a.docx",
                Kind::Rewritten,
                Content::Destroyed,
            )
        });
        assert!(g.due(300, &Setting::default()));
        assert_eq!(judge(&g, 300, COLD).unwrap().verdict, Verdict::Ransomware);
    }

    #[test]
    fn decoys_alone_are_enough() {
        // The first files of a folder are decoys: stopped before a real one is lost.
        let mut g = Group::default();
        for (i, n) in ["accounts.csv", "invoice.pdf", "letter.txt"]
            .iter()
            .enumerate()
        {
            let path = format!("/home/ann/Documents/.0 {n}");
            assert!(counts(&path, &["/home/ann".into()], &[]));
            g.add(Change {
                decoy: true,
                ..change(i as u64, &path, Kind::Rewritten, Content::Destroyed)
            });
        }
        assert!(g.due(5, &Setting::default()));
        assert_eq!(judge(&g, 5, COLD).unwrap().verdict, Verdict::Ransomware);
    }

    #[test]
    fn slowly_is_caught_too() {
        // One file every five seconds never fills the short window.
        let g = in_place(79, 5000);
        assert!(judge(&g, 79 * 5000, HOT).is_none());
        let g = in_place(80, 5000);
        assert_eq!(
            judge(&g, 80 * 5000, COLD).unwrap().verdict,
            Verdict::Ransomware
        );
    }

    #[test]
    fn honest_work_is_left_alone() {
        let many = |n: u64, kind: Kind, content: Content, name: &str| {
            let mut g = Group::default();
            for i in 0..n {
                let path = format!("/home/ann/p{}/f{i}{name}", i % 20);
                g.add(change(i, &path, kind, content));
            }
            g
        };
        // A build or a download: new files, however many and however hot.
        let g = many(500, Kind::Created, Content::Intact, ".txt");
        assert!(!g.due(600, &Setting::default()));
        assert!(judge(&g, 600, HOT).is_none());
        // gzip over a tree: replaced, but the ending is known and the content is gzip.
        let g = many(50, Kind::Replaced, Content::Intact, ".txt.gz");
        assert!(judge(&g, 600, HOT_INSTALLED).is_none());
        // Converting pictures.
        let g = many(300, Kind::Rewritten, Content::Intact, ".jpg");
        assert!(judge(&g, 600, HOT_INSTALLED).is_none());
        // The same from a program in someone's own folder is worth a report, not more.
        assert_eq!(judge(&g, 600, HOT).unwrap().verdict, Verdict::FastWriter);
        // One file written over and over.
        let mut g = Group::default();
        for i in 0..1000 {
            g.add(change(
                i,
                "/home/ann/a.db",
                Kind::Rewritten,
                Content::Unread,
            ));
        }
        assert_eq!(g.len(), 1);
        assert!(g.prune(SLOW_MS + 999) && !g.prune(SLOW_MS + 1000));
    }

    #[test]
    fn documents_count_and_source_code_does_not() {
        // Formatting a project, checking out another branch, a build: not even worth a report,
        // whoever does it and whatever happens to the content.
        for name in [
            ".rs",
            ".py",
            ".json",
            ".html",
            ".o",
            ".dll",
            ".rs.locked",
            ".lock",
        ] {
            let mut g = Group::default();
            for i in 0..300 {
                let path = format!("/home/ann/p{}/f{i}{name}", i % 20);
                g.add(change(i, &path, Kind::Rewritten, Content::Destroyed));
            }
            assert!(!g.due(600, &Setting::default()), "{name}");
            assert!(judge(&g, 600, HOT).is_none(), "{name}");
        }
        // Documents among the source code still count, and only they are counted.
        let mut g = in_place(20, 10);
        for i in 0..300 {
            let path = format!("/home/ann/src/f{i}.rs");
            g.add(change(i, &path, Kind::Rewritten, Content::Destroyed));
        }
        let f = judge(&g, 600, COLD).unwrap();
        assert_eq!((f.verdict, f.files), (Verdict::Ransomware, 20));
        // A document stays one under a name that says nothing.
        let mut g = Group::default();
        for i in 0..20 {
            let to = format!("/home/ann/d{}/{i}x7.q9", i % 5);
            g.add(Change {
                was: Some(format!("/home/ann/d{}/f{i}.docx", i % 5)),
                ..change(i, &to, Kind::Renamed, Content::Unread)
            });
        }
        assert!(g.due(600, &Setting::default()));
        assert_eq!(judge(&g, 600, HOT).unwrap().files, 20);
    }

    #[test]
    fn a_build_does_not_push_documents_out() {
        let mut g = in_place(20, 10);
        for i in 0..MAX_KEPT as u64 * 2 {
            let path = format!("/home/ann/src/f{i}.o");
            g.add(change(300 + i, &path, Kind::Created, Content::Unread));
        }
        assert!(g.len() <= MAX_KEPT);
        assert_eq!(judge(&g, 8500, COLD).unwrap().files, 20);
    }

    #[test]
    fn every_critical_type_is_a_known_one() {
        for e in CRITICAL.iter().copied().flatten() {
            assert!(inside(e).is_some(), "{e}");
        }
    }

    #[test]
    fn sensitivity_and_notes() {
        // Endings only, all different, from an installed program: 25 + 15 + 10 = 50.
        let mut g = Group::default();
        for i in 0..24 {
            g.add(change(
                i,
                &format!("/home/ann/d{}/f{i}.jpg.q{i}z", i % 4),
                Kind::Replaced,
                Content::Unread,
            ));
        }
        for d in 0..4 {
            g.add(change(
                30,
                &format!("/home/ann/d{d}/HOW_TO_GET_FILES_BACK.txt"),
                Kind::Created,
                Content::Intact,
            ));
        }
        assert!(judge(&g, 100, COLD).is_none());
        let high = Setting {
            sensitivity: Sensitivity::High,
            ..Setting::default()
        };
        let f = g.judge(100, &high, COLD).unwrap();
        assert_eq!(f.points, 50);
        assert!(f.signs.contains(&Sign::NoteInFolders));
    }

    #[test]
    fn allowed_programs() {
        const PATH: &str = r"C:\Program Files\Backup\agent.exe";
        let mut p = ProgramIdentity {
            path: Some(PATH.into()),
            sha256: Some("ab".repeat(32)),
            signed: true,
            publisher: Some("Backup GmbH".into()),
            ..Default::default()
        };
        let path = |p: &str| Allowed {
            path: Some(p.into()),
            ..Default::default()
        };
        let publisher = Allowed {
            publisher: Some("backup gmbh".into()),
            ..Default::default()
        };
        let hash = Allowed {
            path: Some(String::new()),
            sha256: Some("AB".repeat(32)),
            ..Default::default()
        };
        assert!(!Allowed::default().matches(&p));
        assert!(path(PATH).matches(&p));
        assert!(path(r"c:\program files\backup\*").matches(&p));
        assert!(!path(r"c:\program files\back\*").matches(&p));
        assert!(publisher.matches(&p) && hash.matches(&p));
        // Anyone could have put it there.
        p.user_writable = true;
        assert!(!path(PATH).matches(&p) && hash.matches(&p));
        p.signed = false;
        assert!(!publisher.matches(&p));
    }

    #[test]
    fn compilers() {
        let id = |path: &str| ProgramIdentity {
            path: Some(path.into()),
            signed: true,
            ..Default::default()
        };
        for p in [
            r"C:\Program Files\Microsoft Visual Studio\2022\VC\bin\cl.exe",
            r"C:\Program Files\LLVM\bin\clang++.exe",
            "/usr/bin/x86_64-linux-gnu-g++-13",
            "/usr/lib/llvm-18/bin/clang-18",
            "/usr/libexec/gcc/x86_64-linux-gnu/13/cc1plus",
            "/usr/bin/ld.lld",
        ] {
            assert!(compiler(&id(p)), "{p}");
        }
        for p in [
            "/usr/bin/python3",
            "/usr/bin/make",
            "/usr/bin/evil-gcc",
            r"C:\x\MSBuild.exe",
        ] {
            assert!(!compiler(&id(p)), "{p}");
        }
        // The name alone is worth nothing.
        let unsigned = ProgramIdentity {
            signed: false,
            ..id("/usr/bin/gcc")
        };
        let anywhere = ProgramIdentity {
            user_writable: true,
            ..id("/home/ann/gcc")
        };
        assert!(!compiler(&unsigned) && !compiler(&anywhere));
        // Nor does it cover what no compiler does.
        assert!(!judge(&in_place(20, 10), 600, HOT)
            .unwrap()
            .fits_a_compiler());
    }

    #[test]
    fn ended_but_not_blocked() {
        assert!(interpreter("/usr/bin/python3.12"));
        assert!(interpreter(r"C:\Windows\System32\rundll32.exe"));
        assert!(interpreter("/bin/bash"));
        assert!(!interpreter("/home/ann/pythonish"));
        assert!(never_end(r"C:\Windows\System32\svchost.exe"));
        assert!(never_end("/usr/lib/systemd/systemd"));
        assert!(!never_end("/home/ann/evil"));
    }

    #[test]
    fn everything_but_the_server() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let r = all_but(&[ip("10.0.0.5"), ip("10.0.0.6"), ip("2001:db8::9")]);
        let blocked = |s: &str| {
            let x = ip(s);
            r.iter()
                .any(|(a, b)| a.is_ipv4() == x.is_ipv4() && *a <= x && x <= *b)
        };
        for ok in [
            "10.0.0.5",
            "10.0.0.6",
            "127.0.0.1",
            "::1",
            "fe80::1",
            "ff02::1",
            "ff02::1:ff00:7",
            "2001:db8::9",
        ] {
            assert!(!blocked(ok), "{ok}");
        }
        for no in [
            "0.0.0.0",
            "10.0.0.4",
            "10.0.0.7",
            "8.8.8.8",
            "255.255.255.255",
            "::",
            "2001:db8::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(blocked(no), "{no}");
        }
        let r = all_but(&[ip("255.255.255.255")]);
        assert!(r.iter().any(|(_, b)| *b == ip("255.255.255.254")));
        assert!(!r.iter().any(|(_, b)| *b == ip("255.255.255.255")));
    }

    #[test]
    fn wire() {
        let i: Incident = serde_json::from_value(json!({
            "id": Uuid::nil(), "at": "2026-12-12T08:00:00Z", "verdict": "something_new",
            "signs": ["high_cpu", "later"], "program": {"path": "/x"}, "more": 1
        }))
        .unwrap();
        assert_eq!(i.verdict, Verdict::Unknown);
        assert_eq!(i.signs, [Sign::HighCpu, Sign::Unknown]);
        let now = "2026-12-12T09:00:00Z".parse().unwrap();
        let mut r = IncidentsRequest { incidents: vec![i] };
        check_request(&r, now).unwrap();
        r.incidents[0].examples = vec![String::new(); 11];
        assert!(check_request(&r, now).is_err());
        assert_eq!(
            check_command(&json!({"action": "isolate", "minutes": 60})),
            Ok(CommandParams::Isolate { minutes: 60 })
        );
        assert!(check_command(&json!({"action": "isolate", "minutes": 1})).is_err());
        assert!(check_command(&json!({"action": "release", "sha256": "x"})).is_err());
        assert!(check_command(&json!({"action": "other"})).is_err());
        let s: Setting = serde_json::from_value(json!({"mode": "enforce"})).unwrap();
        assert!(s.decoy_files && s.files == 20 && s.active());
    }
}
