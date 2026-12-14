// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Which programs an installer the agent runs writes (docs/design/app-provenance-tracing.md,
//! "Install trace"; security path: app control allows traced programs of an approved app).
//!
//! The registry only names an app's folder, and only where it lies below Program Files. While one
//! of the agent's installers runs, Windows' own event tracing (ETW: the kernel's process and file
//! providers) says which process wrote which file. [`Tracker`] keeps the files that the installer
//! and the programs it started made, and nobody else touched; each is recorded with its hashes,
//! so a program changed later is no longer the one that was installed.
//!
//! What counts:
//! - the process the agent started and everything started by it; for an MSI also the Windows
//!   Installer service, which does the work, unless it also worked for somebody else meanwhile
//!   (its own event log names the client of every install): then there is no trace;
//! - only files made during the trace (created, or renamed into place from such a file). One that
//!   existed before and was overwritten in place is left out: someone may have had it open;
//! - a file any other process wrote, renamed or hard-linked during the trace is left out, under
//!   whatever name it did so;
//! - if Windows lost events, there is no trace: the folder from the registry is all there is.
//!
//! The tracker and the hashes are plain Rust, tested on every platform; only the event session is
//! Windows code. Linux needs none of this: the package database names a package's files.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;

/// The most programs kept per install.
pub const MAX_FILES: usize = 4000;
/// Programs larger than this are not hashed.
const MAX_SIZE: u64 = 1 << 30;

/// Where the agent's installers unpack their helper programs while a list is enforced: a folder
/// of the agent's own below Program Files. Only administrators can write there and app control
/// always allows it; in the shared temporary folder Windows would refuse the helpers. `None`:
/// the agent isn't installed there (a developer's run), and the installer uses the usual one.
pub fn unpack_dir(exe: &std::path::Path) -> Option<String> {
    let dir = exe.parent()?.to_str()?.trim_end_matches('\\');
    let low = key(dir);
    [r"c:\program files\", r"c:\program files (x86)\"]
        .iter()
        .any(|p| low.starts_with(p))
        .then(|| format!(r"{dir}\unpack"))
}

/// Whether the path lies in that folder: gone after the install, so never part of a trace.
pub fn unpacked(path: &str, dir: Option<&str>) -> bool {
    dir.is_some_and(|d| key(path).starts_with(&format!(r"{}\", key(d))))
}

/// One program an installer wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Traced {
    pub path: String,
    /// Of the whole file, as the process watch computes it.
    pub sha256: String,
    /// The Authenticode digest (SHA-256), which App Control and AppLocker hash rules use.
    pub authenticode: String,
    /// The same with SHA-1: App Control didn't match an unsigned program by SHA-256 alone
    /// (Windows 11 25H2), and Microsoft's own hash rules name both.
    pub authenticode_sha1: String,
}

/// What the event session reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Started {
        pid: u32,
        parent: u32,
        /// Full path of the program.
        image: String,
    },
    /// A file or folder was opened; `new` = it didn't exist before.
    Opened {
        pid: u32,
        file: u64,
        path: String,
        new: bool,
    },
    /// Written through an open file, whichever process the kernel does it for.
    Written { file: u64 },
    /// The open file or folder was renamed to `path`.
    Renamed { pid: u32, file: u64, path: String },
    /// The open file got another name as well (a hard link).
    Linked { pid: u32, file: u64, path: String },
}

#[derive(Debug, Clone)]
struct Process {
    pid: u32,
    parent: Option<usize>,
    image: String,
}

#[derive(Debug, Clone, Default)]
struct File {
    path: String,
    /// Made during the trace.
    new: bool,
    by: BTreeSet<usize>,
}

/// Who wrote what while an installer ran.
#[derive(Debug, Default)]
pub struct Tracker {
    processes: Vec<Process>,
    /// Process ID → the process that has it now (Windows uses IDs again).
    now: HashMap<u32, usize>,
    open: HashMap<u64, (usize, String)>,
    /// By lower-case path.
    files: BTreeMap<String, File>,
}

fn key(path: &str) -> String {
    path.to_lowercase()
}

impl Tracker {
    fn process(&mut self, pid: u32) -> usize {
        if let Some(i) = self.now.get(&pid) {
            return *i;
        }
        // Running before the trace began.
        self.add(pid, None, String::new())
    }

    fn add(&mut self, pid: u32, parent: Option<usize>, image: String) -> usize {
        self.processes.push(Process { pid, parent, image });
        let i = self.processes.len() - 1;
        self.now.insert(pid, i);
        i
    }

    fn touch(&mut self, path: &str, by: usize) -> &mut File {
        let f = self.files.entry(key(path)).or_default();
        if f.path.is_empty() {
            f.path = path.to_string();
        }
        f.by.insert(by);
        f
    }

    pub fn event(&mut self, e: Event) {
        match e {
            Event::Started { pid, parent, image } => {
                let parent = self.process(parent);
                self.add(pid, Some(parent), image);
            }
            Event::Opened {
                pid,
                file,
                path,
                new,
            } => {
                let p = self.process(pid);
                if new {
                    // Made again after it was deleted: who wrote the earlier one doesn't matter,
                    // unless it was someone else; that stays on the record.
                    self.touch(&path, p).new = true;
                }
                self.open.insert(file, (p, path));
            }
            Event::Written { file } => {
                // A file opened before the trace began isn't one the installer made.
                if let Some((p, path)) = self.open.get(&file).cloned() {
                    self.touch(&path, p);
                }
            }
            Event::Renamed { pid, file, path } => {
                let p = self.process(pid);
                let Some((_, old)) = self.open.get(&file).cloned() else {
                    // Where it came from isn't known: not one the installer made.
                    self.files.remove(&key(&path));
                    self.touch(&path, p);
                    return;
                };
                let (from, to) = (key(&old), key(&path));
                // A folder takes what is in it along.
                let inside = format!("{from}\\");
                let moved: Vec<String> = self
                    .files
                    .range(inside.clone()..)
                    .take_while(|(k, _)| k.starts_with(&inside))
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in moved {
                    if let Some(mut f) = self.files.remove(&k) {
                        f.by.insert(p);
                        f.path = format!("{path}{}", f.path.get(old.len()..).unwrap_or_default());
                        self.files.insert(key(&f.path), f);
                    }
                }
                let mut f = self.files.remove(&from).unwrap_or_default();
                f.by.insert(p);
                if let Some(there) = self.files.get(&to) {
                    f.by.extend(there.by.iter().copied());
                }
                f.path = path.clone();
                self.files.insert(to, f);
                if let Some(o) = self.open.get_mut(&file) {
                    o.1 = path;
                }
            }
            Event::Linked { pid, file, path } => {
                let p = self.process(pid);
                if let Some((_, old)) = self.open.get(&file).cloned() {
                    self.touch(&old, p);
                }
                // The new name is the same file: never trusted under that name.
                self.touch(&path, p).new = false;
            }
        }
    }

    /// The processes that belong to the installer started as `root` by `agent`.
    fn tree(&self, root: u32, agent: u32) -> BTreeSet<usize> {
        let Some(first) = self.processes.iter().position(|p| {
            p.pid == root
                && p.parent
                    .is_some_and(|i| self.processes.get(i).is_some_and(|x| x.pid == agent))
        }) else {
            return BTreeSet::new();
        };
        let is = |i: usize, name: &str| key(&self.processes[i].image).ends_with(name);
        let mut tree = BTreeSet::from([first]);
        // Parents come before their children, so one pass finds all of them.
        for (i, p) in self.processes.iter().enumerate().skip(first + 1) {
            if p.parent.is_some_and(|x| tree.contains(&x)) {
                tree.insert(i);
            }
        }
        // The Windows Installer service works for the msiexec client; only one install runs at a
        // time. It may have been running already, from an install shortly before.
        const MSIEXEC: &str = r"\windows\system32\msiexec.exe";
        const MSIEXEC32: &str = r"\windows\syswow64\msiexec.exe";
        if tree.iter().any(|i| is(*i, MSIEXEC) || is(*i, MSIEXEC32)) {
            for (i, p) in self.processes.iter().enumerate() {
                let service = is(i, MSIEXEC)
                    && p.parent.is_some_and(|x| {
                        self.processes[x].parent.is_none() && self.service_host(x)
                    });
                if service || p.parent.is_some_and(|x| tree.contains(&x)) {
                    tree.insert(i);
                }
            }
        }
        tree
    }

    /// The process IDs of the installer, when the Windows Installer service's work counts too.
    pub fn msi_clients(&self, root: u32, agent: u32) -> Option<BTreeSet<u32>> {
        let tree = self.tree(root, agent);
        tree.iter()
            .any(|i| key(&self.processes[*i].image).ends_with(r"\msiexec.exe"))
            .then(|| tree.iter().map(|i| self.processes[*i].pid).collect())
    }

    /// services.exe runs since boot: named by [`Tracker::known`].
    fn service_host(&self, i: usize) -> bool {
        key(&self.processes[i].image).ends_with(r"\windows\system32\services.exe")
    }

    /// Names a process that ran before the trace began.
    pub fn known(&mut self, pid: u32, parent: Option<u32>, image: &str) {
        let parent = parent.map(|p| self.process(p));
        let i = self.process(pid);
        self.processes[i].image = image.to_string();
        self.processes[i].parent = parent;
    }

    /// Files the installer made, and files somebody else touched as well or instead.
    pub fn result(&self, root: u32, agent: u32) -> Outcome {
        let tree = self.tree(root, agent);
        let mut out = Outcome::default();
        for f in self.files.values() {
            if !f.by.is_subset(&tree) {
                out.others.push(f.path.clone());
            } else if f.new {
                out.made.push(f.path.clone());
            }
        }
        out
    }
}

/// Whether the Windows Installer service worked for these processes only: every install it logged
/// (`wevtutil` XML of the events 1040 and 1042, "beginning" and "ending a transaction") names one
/// of them as its client. Any user can have the service install something for themselves, and
/// its files look like ours. No event, or one that can't be read, is a no.
pub fn only_client(xml: &str, clients: &BTreeSet<u32>) -> bool {
    let mut events = xml.split("<Event ").skip(1).peekable();
    events.peek().is_some()
        && events.all(|e| {
            e.split("<Data>")
                .nth(2)
                .and_then(|d| d.split("</Data>").next())
                .and_then(|d| d.trim().parse().ok())
                .is_some_and(|pid: u32| clients.contains(&pid))
        })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub made: Vec<String>,
    pub others: Vec<String>,
}

// =============================================================================================
// Hashes
// =============================================================================================

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The Authenticode digest of a Windows program: everything except the checksum, the
/// certificate table's directory entry and the certificates. `None` = not a program file.
pub fn authenticode<D: sha2::Digest>(b: &[u8]) -> Option<String> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?));
    if b.get(..2)? != b"MZ" {
        return None;
    }
    let pe = u32_at(0x3c)? as usize;
    if b.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let optional = pe + 24;
    let directories = match u16_at(optional)? {
        0x10b => optional + 96,
        0x20b => optional + 112,
        _ => return None,
    };
    let checksum = optional + 64;
    let count = u32_at(directories - 4)?;
    let mut h = D::new();
    h.update(b.get(..checksum)?);
    let mut end = b.len();
    if count > 4 {
        let entry = directories + 4 * 8;
        h.update(b.get(checksum + 4..entry)?);
        let (at, size) = (u32_at(entry)? as usize, u32_at(entry + 4)? as usize);
        if size > 0 {
            // Certificates are the last thing in a signed file; anything else isn't hashed as
            // Windows would, so such a file gets no rule.
            if at.checked_add(size)? != b.len() || at < entry + 8 {
                return None;
            }
            end = at;
        }
        h.update(b.get(entry + 8..end)?);
    } else {
        h.update(b.get(checksum + 4..end)?);
    }
    // A file is hashed in steps of 8 bytes.
    if count > 4 && end == b.len() && !end.is_multiple_of(8) {
        h.update(&[0u8; 8][..8 - end % 8]);
    }
    Some(hex(&h.finalize()))
}

/// Hashes a program file; `None` for anything that isn't one.
pub fn hash(path: &str) -> Option<Traced> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_SIZE {
        return None;
    }
    let mut b = vec![0u8; 2];
    f.read_exact(&mut b).ok()?;
    if b != b"MZ" {
        return None;
    }
    f.read_to_end(&mut b).ok()?;
    hash_bytes(path, &b)
}

fn hash_bytes(path: &str, b: &[u8]) -> Option<Traced> {
    use sha2::{Digest, Sha256};
    Some(Traced {
        path: path.to_string(),
        sha256: hex(&Sha256::digest(b)),
        authenticode: authenticode::<Sha256>(b)?,
        authenticode_sha1: authenticode::<sha1::Sha1>(b)?,
    })
}

// =============================================================================================
// Hand-over to crate::app_origin
// =============================================================================================

static DONE: Mutex<BTreeMap<String, Vec<Traced>>> = Mutex::new(BTreeMap::new());

/// Keeps the trace of the package with this SHA-256 until the round's end.
pub fn put(package: &str, files: Vec<Traced>) {
    let mut d = DONE.lock().unwrap_or_else(|e| e.into_inner());
    d.insert(package.to_string(), files);
}

static HELPERS: Mutex<BTreeMap<String, Vec<Traced>>> = Mutex::new(BTreeMap::new());

/// Keeps the helper libraries that package's installer unpacked until the round's end.
pub fn put_helpers(package: &str, files: Vec<Traced>) {
    let mut d = HELPERS.lock().unwrap_or_else(|e| e.into_inner());
    d.insert(package.to_string(), files);
}

static STARTED: Mutex<BTreeMap<String, DateTime<Utc>>> = Mutex::new(BTreeMap::new());

/// That package's installer starts now.
pub fn put_started(package: &str) {
    let mut d = STARTED.lock().unwrap_or_else(|e| e.into_inner());
    d.insert(package.to_string(), Utc::now());
}

/// When that installer started, once.
pub fn take_started(package: &str) -> Option<DateTime<Utc>> {
    let mut d = STARTED.lock().unwrap_or_else(|e| e.into_inner());
    d.remove(package)
}

/// Those libraries, once.
pub fn take_helpers(package: &str) -> Option<Vec<Traced>> {
    let mut d = HELPERS.lock().unwrap_or_else(|e| e.into_inner());
    d.remove(package)
}

/// The helper libraries an installer unpacked into the agent's folder while it ran. An app's own
/// updater often unpacks the same ones into Windows' temporary folder, where an enforced list
/// refuses them: unsigned, or signed but naming no product (Firefox's). Their hashes let a
/// self-updating app's updater work. Everything larger is the app itself, not a helper.
#[derive(Default)]
pub struct Helpers {
    seen: HashMap<std::path::PathBuf, (u64, Option<std::time::SystemTime>)>,
    found: BTreeMap<std::path::PathBuf, Traced>,
}

impl Helpers {
    const MAX_SIZE: u64 = 2 << 20;
    const MAX: usize = 200;

    /// Looks through the folder once; a file still being written is read again later.
    pub fn look(&mut self, dir: &std::path::Path) {
        let mut open = vec![dir.to_path_buf()];
        while let Some(d) = open.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let (path, Ok(kind)) = (e.path(), e.file_type()) else {
                    continue;
                };
                if kind.is_dir() {
                    open.push(path);
                    continue;
                }
                let dll = path
                    .extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case("dll"));
                let Ok(meta) = e.metadata() else { continue };
                if !kind.is_file() || !dll || meta.len() > Self::MAX_SIZE {
                    continue;
                }
                let state = (meta.len(), meta.modified().ok());
                if self.seen.get(&path) == Some(&state) {
                    continue;
                }
                let Ok(b) = std::fs::read(&path) else {
                    continue;
                };
                self.seen.insert(path.clone(), state);
                self.found.remove(&path);
                if self.found.len() >= Self::MAX {
                    continue;
                }
                if let Some(t) = hash_bytes(&path.to_string_lossy(), &b) {
                    self.found.insert(path, t);
                }
            }
        }
    }

    pub fn done(self) -> Vec<Traced> {
        let mut v: Vec<Traced> = self.found.into_values().collect();
        v.sort_by(|a, b| a.sha256.cmp(&b.sha256));
        v.dedup_by(|a, b| a.sha256 == b.sha256);
        v
    }
}

/// The trace of that package's install, once.
pub fn take(package: &str) -> Option<Vec<Traced>> {
    let mut d = DONE.lock().unwrap_or_else(|e| e.into_inner());
    d.remove(package)
}

// =============================================================================================
// The event session
// =============================================================================================

#[cfg(windows)]
pub use session::run;

#[cfg(windows)]
pub(crate) mod session {
    use super::{hash, key, Event, Traced, Tracker, MAX_FILES};
    use std::collections::HashSet;
    use std::io;
    use std::sync::Mutex;
    use windows_sys::core::GUID;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
        CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
        EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
        EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD,
        PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_VERBOSE, WNODE_FLAG_TRACED_GUID,
    };

    const NAME: &str = "MyDM install trace";
    const PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
    const FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
    /// Process starts.
    const PROCESS_KEYWORDS: u64 = 0x10;
    /// File names with opens, writes, renames and links, and new files.
    const FILE_KEYWORDS: u64 = 0x10 | 0x80 | 0x200 | 0x800 | 0x1000;

    /// Only one session of this name, and one install at a time.
    static ONE: Mutex<()> = Mutex::new(());

    struct Reader<'a> {
        b: &'a [u8],
        at: usize,
    }

    impl Reader<'_> {
        fn u32(&mut self) -> Option<u32> {
            let v = self.b.get(self.at..self.at + 4)?.try_into().ok()?;
            self.at += 4;
            Some(u32::from_le_bytes(v))
        }
        fn u64(&mut self) -> Option<u64> {
            let v = self.b.get(self.at..self.at + 8)?.try_into().ok()?;
            self.at += 8;
            Some(u64::from_le_bytes(v))
        }
        /// A kernel pointer: the kernel's own size, which the event says.
        fn pointer(&mut self, small: bool) -> Option<u64> {
            if small {
                self.u32().map(u64::from)
            } else {
                self.u64()
            }
        }
        fn sid(&mut self) -> Option<()> {
            let parts = *self.b.get(self.at + 1)? as usize;
            self.at += 8 + 4 * parts;
            Some(())
        }
        fn text(&mut self) -> Option<String> {
            let u: Vec<u16> = self
                .b
                .get(self.at..)?
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|c| *c != 0)
                .collect();
            self.at += 2 * (u.len() + 1);
            Some(String::from_utf16_lossy(&u))
        }
    }

    /// One event of the two providers (templates as `Get-WinEvent -ListProvider` prints them).
    /// `Err` = an event that must be understood and wasn't.
    pub fn parse(
        file: bool,
        id: u16,
        version: u8,
        pid: u32,
        small: bool,
        data: &[u8],
    ) -> Result<Option<Event>, ()> {
        let mut r = Reader { b: data, at: 0 };
        let mut get = || -> Option<Event> {
            if !file {
                let pid = r.u32()?;
                if version >= 3 {
                    r.u64()?;
                }
                r.u64()?; // created
                let parent = r.u32()?;
                if version >= 3 {
                    r.u64()?;
                }
                r.u32()?; // session
                if version >= 1 {
                    r.u32()?; // flags
                }
                if version >= 3 {
                    r.u32()?;
                    r.u32()?;
                    r.sid()?;
                }
                return Some(Event::Started {
                    pid,
                    parent,
                    image: r.text()?,
                });
            }
            let written = id == 16;
            if written {
                r.u64()?; // offset
            }
            r.pointer(small)?; // irp
            if version == 0 {
                r.pointer(small)?; // thread
            }
            let file = r.pointer(small)?;
            if written {
                return Some(Event::Written { file });
            }
            if id == 12 || id == 30 {
                if version >= 1 {
                    r.u32()?; // thread
                }
                r.u32()?;
                r.u32()?;
                r.u32()?;
                return Some(Event::Opened {
                    pid,
                    file,
                    path: r.text()?,
                    new: id == 30,
                });
            }
            // Renamed or linked.
            r.pointer(small)?; // key
            r.pointer(small)?; // extra
            if version >= 1 {
                r.u32()?; // thread
            }
            r.u32()?; // class
            let path = r.text()?;
            Some(if id == 27 {
                Event::Renamed { pid, file, path }
            } else {
                Event::Linked { pid, file, path }
            })
        };
        let wanted = if file {
            matches!(id, 12 | 16 | 27 | 28 | 30)
        } else {
            id == 1
        };
        if !wanted {
            return Ok(None);
        }
        get().map(Some).ok_or(())
    }

    #[derive(Default)]
    struct State {
        tracker: Tracker,
        bad: u32,
    }

    /// Reads a record of the two providers; `None` for one of another.
    ///
    /// # Safety
    /// `r` is a record Windows passed to the event callback.
    pub(crate) unsafe fn read(r: &EVENT_RECORD) -> Option<Result<Option<Event>, ()>> {
        let h = &r.EventHeader;
        let same = |a: &GUID, b: &GUID| {
            a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
        };
        let file = same(&h.ProviderId, &FILE);
        if !file && !same(&h.ProviderId, &PROCESS) {
            return None;
        }
        let data = if r.UserData.is_null() {
            &[][..]
        } else {
            std::slice::from_raw_parts(r.UserData as *const u8, r.UserDataLength as usize)
        };
        const SMALL: u16 = 0x20; // EVENT_HEADER_FLAG_32_BIT_HEADER
        Some(parse(
            file,
            h.EventDescriptor.Id,
            h.EventDescriptor.Version,
            h.ProcessId,
            h.Flags & SMALL != 0,
            data,
        ))
    }

    unsafe extern "system" fn on_event(rec: *mut EVENT_RECORD) {
        // SAFETY: Windows passes a valid record whose context is the `Mutex<State>` of `run`,
        // which outlives ProcessTrace; UserData has UserDataLength bytes.
        let Some(r) = rec.as_ref() else { return };
        let Some(state) = (r.UserContext as *const Mutex<State>).as_ref() else {
            return;
        };
        let Some(e) = read(r) else { return };
        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
        match e {
            Ok(Some(e)) => s.tracker.event(e),
            Ok(None) => {}
            Err(()) => s.bad += 1,
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    /// The session's properties with room for its name behind them (8-byte aligned).
    fn properties() -> Vec<u64> {
        let base = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let mut buf = vec![0u64; (base + 512).div_ceil(8)];
        let p = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        // SAFETY: the buffer is zeroed, aligned and larger than the structure.
        unsafe {
            (*p).Wnode.BufferSize = (buf.len() * 8) as u32;
            (*p).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*p).Wnode.ClientContext = 1;
            (*p).BufferSize = 256;
            (*p).MinimumBuffers = 64;
            (*p).MaximumBuffers = 256;
            (*p).FlushTimer = 1;
            (*p).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*p).LoggerNameOffset = base as u32;
        }
        buf
    }

    /// Stops the session; the number of events and buffers Windows lost, or `None` if unknown.
    fn stop(session: CONTROLTRACE_HANDLE, name: &str) -> Option<u32> {
        let mut props = properties();
        let name = wide(name);
        let p = props.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        // SAFETY: valid properties buffer and NUL-terminated name.
        unsafe {
            let rc = ControlTraceW(session, name.as_ptr(), p, EVENT_TRACE_CONTROL_STOP);
            (rc == 0).then(|| (*p).EventsLost + (*p).RealTimeBuffersLost + (*p).LogBuffersLost)
        }
    }

    /// Stops the session however `run` ends.
    pub(crate) struct Session(CONTROLTRACE_HANDLE, bool, &'static str);

    impl Session {
        /// Hands over what Windows still holds back, which it else does once a second.
        pub(crate) fn flush(&self) {
            let mut props = properties();
            let name = wide(self.2);
            let p = props.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            // SAFETY: valid properties buffer and NUL-terminated name.
            unsafe { ControlTraceW(self.0, name.as_ptr(), p, EVENT_TRACE_CONTROL_FLUSH) };
        }

        pub(crate) fn end(&mut self) -> Option<u32> {
            if std::mem::replace(&mut self.1, true) {
                return None;
            }
            stop(self.0, self.2)
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            self.end();
        }
    }

    pub(crate) fn start(called: &'static str) -> Result<Session, String> {
        let name = wide(called);
        let mut session = CONTROLTRACE_HANDLE::default();
        let mut rc = 0;
        for _ in 0..2 {
            let mut props = properties();
            // SAFETY: valid out pointer, NUL-terminated name and properties buffer.
            rc = unsafe {
                StartTraceW(
                    &mut session,
                    name.as_ptr(),
                    props.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                )
            };
            // Left over from an agent that was stopped meanwhile.
            if rc != 183 {
                break;
            }
            stop(CONTROLTRACE_HANDLE::default(), called);
        }
        if rc != 0 {
            return Err(format!("StartTrace: error {rc}"));
        }
        let s = Session(session, false, called);
        for (provider, keywords) in [(PROCESS, PROCESS_KEYWORDS), (FILE, FILE_KEYWORDS)] {
            // SAFETY: the session runs; no filter parameters.
            let rc = unsafe {
                EnableTraceEx2(
                    session,
                    &provider,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_VERBOSE as u8,
                    keywords,
                    0,
                    5000,
                    std::ptr::null(),
                )
            };
            if rc != 0 {
                return Err(format!("EnableTraceEx2: error {rc}"));
            }
        }
        Ok(s)
    }

    /// The name a file has on disk (long, no short names), as Windows shows it.
    fn real(path: &str) -> Option<String> {
        let p = std::fs::canonicalize(path).ok()?;
        let p = p.to_string_lossy();
        Some(p.strip_prefix(r"\\?\").unwrap_or(&p).to_string())
    }

    fn consume(state: &Mutex<State>) -> Result<(), String> {
        // SAFETY: the callback takes a `Mutex<State>`, which outlives the call.
        unsafe { consume_with(NAME, on_event, state as *const Mutex<State> as *mut _) }
    }

    /// Hands the session's events to `callback` until the session is stopped.
    ///
    /// # Safety
    /// `context` is what `callback` expects and outlives the call.
    pub(crate) unsafe fn consume_with(
        name: &str,
        callback: unsafe extern "system" fn(*mut EVENT_RECORD),
        context: *mut core::ffi::c_void,
    ) -> Result<(), String> {
        let mut name = wide(name);
        // Zero is a valid value for every field; the name outlives ProcessTrace.
        let mut log: EVENT_TRACE_LOGFILEW = std::mem::zeroed();
        log.LoggerName = name.as_mut_ptr();
        log.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.Anonymous2.EventRecordCallback = Some(callback);
        log.Context = context;
        let h = OpenTraceW(&mut log);
        if h.Value == u64::MAX {
            return Err(format!("OpenTrace: {}", io::Error::last_os_error()));
        }
        let rc = ProcessTrace(&h, 1, std::ptr::null(), std::ptr::null());
        CloseTrace(h);
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("ProcessTrace: error {rc}"))
        }
    }

    fn application_log(query: &str, more: &[&str]) -> Option<String> {
        let out = std::process::Command::new("wevtutil.exe")
            .args(["qe", "Application", &format!("/q:{query}"), "/f:xml"])
            .args(more)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).to_string())
    }

    /// The newest record of the Application log (a number, so a changed clock doesn't matter).
    fn last_record() -> Option<u64> {
        let x = application_log("*", &["/c:1", "/rd:true"])?;
        let x = x.split("<EventRecordID>").nth(1)?;
        x.split('<').next()?.parse().ok()
    }

    /// What the Windows Installer service logged since that record.
    fn installs_since(record: u64) -> Option<String> {
        application_log(
            &format!(
                "*[System[Provider[@Name='MsiInstaller'] and (EventID=1040 or EventID=1042) and EventRecordID>{record}]]"
            ),
            &[],
        )
    }

    /// The folder for helper programs, removed again afterwards (what is still in use goes
    /// before the next install).
    struct Unpack(Option<String>);

    impl Unpack {
        fn new() -> Unpack {
            let dir = std::env::current_exe()
                .ok()
                .and_then(|e| super::unpack_dir(&e))
                .filter(|_| crate::app_control::judging());
            let Some(d) = dir else { return Unpack(None) };
            let _ = std::fs::remove_dir_all(&d);
            match std::fs::create_dir_all(&d) {
                Ok(()) => Unpack(Some(d)),
                Err(e) => {
                    tracing::warn!(error = %e, "no folder for what installers unpack");
                    Unpack(None)
                }
            }
        }
    }

    impl Drop for Unpack {
        fn drop(&mut self) {
            if let Some(d) = &self.0 {
                let _ = std::fs::remove_dir_all(d);
            }
        }
    }

    /// Runs an installer and traces it. The install never depends on the trace: without one
    /// (an error in the second value) it ran all the same. The third value holds the helper
    /// libraries it unpacked ([`super::Helpers`]).
    pub fn run(
        program: &str,
        args: &[&str],
    ) -> (
        io::Result<std::process::Output>,
        Result<Vec<Traced>, String>,
        Vec<Traced>,
    ) {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let unpack = Unpack::new();
        let Some(dir) = unpack.0.clone() else {
            let (out, trace) = traced_run(program, args, &unpack);
            return (out, trace, vec![]);
        };
        let over = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            // The installer removes them when it ends.
            let watch = scope.spawn(|| {
                let mut h = super::Helpers::default();
                while !over.load(std::sync::atomic::Ordering::Relaxed) {
                    h.look(std::path::Path::new(&dir));
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                h.done()
            });
            let (out, trace) = traced_run(program, args, &unpack);
            over.store(true, std::sync::atomic::Ordering::Relaxed);
            (out, trace, watch.join().unwrap_or_default())
        })
    }

    fn traced_run(
        program: &str,
        args: &[&str],
        unpack: &Unpack,
    ) -> (
        io::Result<std::process::Output>,
        Result<Vec<Traced>, String>,
    ) {
        let command = || {
            let mut c = std::process::Command::new(program);
            c.args(args);
            if let Some(d) = &unpack.0 {
                c.env("TEMP", d).env("TMP", d);
            }
            c
        };
        let plain = || command().output();
        let record = last_record();
        let mut session = match start(NAME) {
            Ok(s) => s,
            Err(e) => return (plain(), Err(e)),
        };
        let state = Mutex::new(State::default());
        {
            let mut all = sysinfo::System::new();
            all.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::All,
                true,
                sysinfo::ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always),
            );
            let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
            for (pid, p) in all.processes() {
                let image = p.exe().map(|e| e.to_string_lossy().to_string());
                // services.exe is protected: its path can't be read, its name can.
                let name = p.name().to_string_lossy().to_lowercase();
                let image = match image {
                    Some(i) if !i.is_empty() => i,
                    _ if name == "services.exe"
                        && p.session_id().map(|s| s.as_u32()) == Some(0) =>
                    {
                        r"C:\Windows\System32\services.exe".into()
                    }
                    _ => name.clone(),
                };
                let parent = p.parent().map(|x| x.as_u32());
                let parent = (name != "services.exe").then_some(parent).flatten();
                s.tracker.known(pid.as_u32(), parent, &image);
            }
        }
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| consume(&state));
            let child = command()
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn();
            let (root, output) = match child {
                Ok(c) => (c.id(), c.wait_with_output()),
                Err(e) => {
                    session.end();
                    let _ = reader.join();
                    return (Err(e), Err("not started".into()));
                }
            };
            // Hashed while the session still runs, so a file changed meanwhile shows.
            std::thread::sleep(std::time::Duration::from_millis(1500));
            let me = std::process::id();
            let made = state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .tracker
                .result(root, me)
                .made;
            let mut seen = HashSet::new();
            let hashed: Vec<Traced> = made
                .iter()
                .filter_map(|p| real(&crate::app_control::windows::dos_path(p)))
                .filter(|p| !super::unpacked(p, unpack.0.as_deref()))
                .filter(|p| seen.insert(key(p)))
                .filter_map(|p| hash(&p))
                .take(MAX_FILES + 1)
                .collect();
            let lost = session.end();
            let read = reader.join().unwrap_or_else(|_| Err("stopped".into()));
            let s = state.lock().unwrap_or_else(|e| e.into_inner());
            let trace = match (read, lost) {
                (Err(e), _) => Err(e),
                (_, None) => Err("the event session ended early".into()),
                (_, Some(n)) if n > 0 => Err(format!("Windows lost {n} events")),
                _ if s.bad > 0 => Err(format!("{} events not understood", s.bad)),
                _ if hashed.len() > MAX_FILES => Err("too many programs".into()),
                _ if s.tracker.msi_clients(root, me).is_some_and(|c| {
                    !record
                        .and_then(installs_since)
                        .is_some_and(|x| super::only_client(&x, &c))
                }) =>
                {
                    Err("Windows Installer may have worked for somebody else too".into())
                }
                _ => {
                    let others: HashSet<String> = s
                        .tracker
                        .result(root, me)
                        .others
                        .iter()
                        .flat_map(|p| {
                            let p = crate::app_control::windows::dos_path(p);
                            let r = real(&p);
                            [Some(key(&p)), r.map(|r| key(&r))]
                        })
                        .flatten()
                        .collect();
                    Ok(hashed
                        .into_iter()
                        .filter(|t| !others.contains(&key(&t.path)))
                        .collect())
                }
            };
            (output, trace)
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn text(s: &str) -> Vec<u8> {
            wide(s).iter().flat_map(|c| c.to_le_bytes()).collect()
        }

        #[test]
        fn events_of_the_kernel_providers_are_read() {
            // Process start, version 3: a SID of two parts before the image.
            let mut b = vec![];
            b.extend(42u32.to_le_bytes());
            b.extend([0u8; 16]);
            b.extend(7u32.to_le_bytes());
            b.extend([0u8; 8]);
            b.extend([0u8; 16]);
            b.extend([1, 2, 0, 0, 0, 0, 0, 16]);
            b.extend([0u8; 8]);
            b.extend(text(r"\Device\HarddiskVolume3\setup.exe"));
            b.extend([0u8; 8]);
            assert_eq!(
                parse(false, 1, 3, 4, false, &b),
                Ok(Some(Event::Started {
                    pid: 42,
                    parent: 7,
                    image: r"\Device\HarddiskVolume3\setup.exe".into()
                }))
            );
            // A new file, version 1.
            let mut b = vec![0u8; 8];
            b.extend(0xffff_0000_1234u64.to_le_bytes());
            b.extend([0u8; 16]);
            b.extend(text(r"\Device\x\a.exe"));
            assert_eq!(
                parse(true, 30, 1, 42, false, &b),
                Ok(Some(Event::Opened {
                    pid: 42,
                    file: 0xffff_0000_1234,
                    path: r"\Device\x\a.exe".into(),
                    new: true
                }))
            );
            // A rename, version 1.
            let mut b = vec![0u8; 8];
            b.extend(9u64.to_le_bytes());
            b.extend([0u8; 24]);
            b.extend(text("b.exe"));
            assert_eq!(
                parse(true, 27, 1, 42, false, &b),
                Ok(Some(Event::Renamed {
                    pid: 42,
                    file: 9,
                    path: "b.exe".into()
                }))
            );
            // Cut short: not silently skipped; events of no interest are.
            assert_eq!(parse(true, 27, 1, 42, false, &b[..20]), Err(()));
            assert_eq!(parse(true, 15, 1, 42, false, &[]), Ok(None));
        }

        /// Needs administrator rights: an installer (cmd) and a program it starts write files.
        #[test]
        #[ignore]
        fn a_real_session_names_the_programs_an_installer_wrote() {
            let dir = std::env::temp_dir().join(format!("mydm-trace-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let d = dir.to_string_lossy().to_string();
            let src = r"C:\Windows\System32\where.exe";
            let script = format!(
                r"copy {src} {d}\one.tmp & ren {d}\one.tmp one.exe & cmd /c copy {src} {d}\two.exe & mkdir {d}\sub & copy {src} {d}\sub\three.exe & ren {d}\sub moved & echo x> {d}\text.txt"
            );
            let (out, trace, _) = run("cmd.exe", &["/c", &script]);
            assert!(out.unwrap().status.success());
            let trace = trace.unwrap();
            let mut names: Vec<String> = trace
                .iter()
                .map(|t| t.path.rsplit('\\').next().unwrap().to_string())
                .collect();
            names.sort();
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(names, ["one.exe", "three.exe", "two.exe"], "{trace:?}");
            assert!(trace.iter().any(|t| t.path.contains(r"\moved\")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installers_unpack_into_the_agents_own_folder_only() {
        let dir = |p: &str| unpack_dir(std::path::Path::new(p));
        // Windows paths only split on Windows.
        if cfg!(windows) {
            let d = dir(r"C:\Program Files\MyDM\mydm-agent.exe");
            assert_eq!(d.as_deref(), Some(r"C:\Program Files\MyDM\unpack"));
            assert_eq!(dir(r"D:\src\target\debug\mdm-agent.exe"), None);
            assert_eq!(dir(r"C:\Program Files Fake\mydm-agent.exe"), None);
        }
        let d = Some(r"C:\Program Files\MyDM\unpack");
        assert!(unpacked(r"c:\program files\mydm\UNPACK\7zS1\setup.exe", d));
        assert!(!unpacked(r"C:\Program Files\MyDM\unpacked.exe", d));
        assert!(!unpacked(r"C:\Program Files\MyDM\unpack\a.exe", None));
    }

    const AGENT: u32 = 100;
    const SETUP: u32 = 200;
    const CHILD: u32 = 201;
    const USER: u32 = 300;

    fn started(pid: u32, parent: u32, image: &str) -> Event {
        Event::Started {
            pid,
            parent,
            image: image.into(),
        }
    }
    fn new(pid: u32, file: u64, path: &str) -> Event {
        Event::Opened {
            pid,
            file,
            path: path.into(),
            new: true,
        }
    }
    fn open(pid: u32, file: u64, path: &str) -> Event {
        Event::Opened {
            pid,
            file,
            path: path.into(),
            new: false,
        }
    }
    fn trace(events: Vec<Event>) -> Outcome {
        let mut t = Tracker::default();
        t.known(AGENT, None, r"C:\Program Files\MyDM\mydm-agent.exe");
        for e in events {
            t.event(e);
        }
        t.result(SETUP, AGENT)
    }

    #[test]
    fn files_of_the_installer_and_its_children_count() {
        let o = trace(vec![
            started(SETUP, AGENT, r"C:\x\setup.exe"),
            started(CHILD, SETUP, r"C:\x\unpack.exe"),
            new(SETUP, 1, r"C:\Tools\App\a.exe"),
            Event::Written { file: 1 },
            new(CHILD, 2, r"C:\Tools\App\b.tmp"),
            Event::Written { file: 2 },
            Event::Renamed {
                pid: CHILD,
                file: 2,
                path: r"C:\Tools\App\b.exe".into(),
            },
            new(USER, 3, r"C:\Users\u\Downloads\c.exe"),
            Event::Written { file: 3 },
        ]);
        assert_eq!(o.made, [r"C:\Tools\App\a.exe", r"C:\Tools\App\b.exe"]);
        assert_eq!(o.others, [r"C:\Users\u\Downloads\c.exe"]);
    }

    #[test]
    fn what_anyone_else_touched_does_not_count() {
        let setup = || started(SETUP, AGENT, "setup.exe");
        let a = r"C:\Tools\a.exe";
        for other in [
            vec![open(USER, 9, r"c:\tools\A.EXE"), Event::Written { file: 9 }],
            vec![
                new(USER, 9, r"C:\Users\u\evil.exe"),
                Event::Renamed {
                    pid: USER,
                    file: 9,
                    path: a.into(),
                },
            ],
            vec![
                open(USER, 9, a),
                Event::Linked {
                    pid: USER,
                    file: 9,
                    path: r"C:\Users\u\link.exe".into(),
                },
            ],
            // From a place the trace never saw.
            vec![Event::Renamed {
                pid: USER,
                file: 77,
                path: a.into(),
            }],
        ] {
            let mut events = vec![setup(), new(SETUP, 1, a), Event::Written { file: 1 }];
            events.extend(other);
            assert_eq!(
                trace(events.clone()).made,
                Vec::<String>::new(),
                "{events:?}"
            );
        }
        // The installer moves a file someone else prepared.
        let o = trace(vec![
            setup(),
            new(USER, 9, r"C:\Temp\evil.exe"),
            open(SETUP, 1, r"C:\Temp\evil.exe"),
            Event::Renamed {
                pid: SETUP,
                file: 1,
                path: a.into(),
            },
        ]);
        assert!(o.made.is_empty());
        // Overwritten in place: it was there before, someone may have had it open.
        let o = trace(vec![setup(), open(SETUP, 1, a), Event::Written { file: 1 }]);
        assert!(o.made.is_empty());
    }

    #[test]
    fn a_renamed_folder_takes_its_files_along() {
        let o = trace(vec![
            started(SETUP, AGENT, "setup.exe"),
            new(SETUP, 1, r"C:\Temp\new"),
            new(SETUP, 2, r"C:\Temp\new\bin\a.exe"),
            new(SETUP, 3, r"C:\Temp\newer.exe"),
            Event::Renamed {
                pid: SETUP,
                file: 1,
                path: r"C:\Tools\App".into(),
            },
        ]);
        assert!(o.made.contains(&r"C:\Tools\App\bin\a.exe".to_string()));
        assert!(o.made.contains(&r"C:\Temp\newer.exe".to_string()));
        assert!(!o.made.iter().any(|p| p.starts_with(r"C:\Temp\new\")));
    }

    #[test]
    fn only_the_installer_the_agent_started_counts() {
        // The same process ID, started by someone else.
        let o = trace(vec![
            started(SETUP, USER, "setup.exe"),
            new(SETUP, 1, r"C:\Tools\a.exe"),
        ]);
        assert!(o.made.is_empty());
        // The ID used again after the installer's child ended.
        let o = trace(vec![
            started(SETUP, AGENT, "setup.exe"),
            started(CHILD, SETUP, "child.exe"),
            started(CHILD, USER, "other.exe"),
            new(CHILD, 1, r"C:\Tools\a.exe"),
        ]);
        assert!(o.made.is_empty());
    }

    #[test]
    fn the_windows_installer_service_works_for_an_msi_only() {
        const SERVICES: u32 = 8;
        const SERVICE: u32 = 400;
        const ACTION: u32 = 401;
        let msiexec = r"\Device\HarddiskVolume3\Windows\System32\msiexec.exe";
        let run = |client: &str, image: &str, before: bool| {
            let mut t = Tracker::default();
            t.known(SERVICES, None, r"C:\Windows\System32\services.exe");
            t.known(AGENT, Some(SERVICES), "mydm-agent.exe");
            if before {
                t.known(SERVICE, Some(SERVICES), image);
            }
            t.event(started(SETUP, AGENT, client));
            if !before {
                t.event(started(SERVICE, SERVICES, image));
            }
            t.event(started(ACTION, SERVICE, image));
            t.event(new(SERVICE, 1, r"C:\App\a.exe"));
            t.event(new(ACTION, 2, r"C:\App\b.exe"));
            t.result(SETUP, AGENT).made.len()
        };
        assert_eq!(run(msiexec, msiexec, false), 2);
        assert_eq!(run(msiexec, msiexec, true), 2);
        assert_eq!(run("setup.exe", msiexec, false), 0);
        // Another service, or a copy of msiexec in another folder.
        assert_eq!(run(msiexec, r"C:\Windows\System32\spoolsv.exe", false), 0);
        assert_eq!(run(msiexec, r"C:\Temp\msiexec.exe", false), 0);
    }

    #[test]
    fn another_client_of_the_windows_installer_shows_in_its_log() {
        let event = |id: u32, client: &str| {
            format!(
                "<Event xmlns='x'><System><EventID Qualifiers='0'>{id}</EventID></System><EventData><Data>C:\\a.msi</Data><Data>{client}</Data><Data>(NULL)</Data></EventData></Event>"
            )
        };
        let ours = BTreeSet::from([SETUP, CHILD]);
        let mine = event(1040, "200") + &event(1042, "200");
        assert!(only_client(&mine, &ours));
        // Somebody's install that ended just after ours was started.
        assert!(!only_client(&(event(1042, "300") + &mine), &ours));
        assert!(!only_client(&(mine + &event(1040, "?")), &ours));
        assert!(!only_client("", &ours));
    }

    /// A minimal 64-bit program image, optionally "signed" with `cert` behind it.
    fn program(body: &[u8], cert: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c] = 64;
        b.extend(b"PE\0\0");
        b.extend([0u8; 20]);
        let mut opt = vec![0u8; 112 + 16 * 8];
        opt[..2].copy_from_slice(&0x20bu16.to_le_bytes());
        opt[108..112].copy_from_slice(&16u32.to_le_bytes());
        let at = 64 + 24 + opt.len() + body.len();
        if !cert.is_empty() {
            opt[112 + 32..112 + 36].copy_from_slice(&(at as u32).to_le_bytes());
            opt[112 + 36..112 + 40].copy_from_slice(&(cert.len() as u32).to_le_bytes());
        }
        b.extend(opt);
        b.extend(body);
        b.extend(cert);
        b
    }

    #[test]
    fn helper_libraries_are_remembered() {
        let dir = std::env::temp_dir().join(format!("mdm-helpers-{}", uuid::Uuid::new_v4()));
        let sub = dir.join("nsx1.tmp");
        std::fs::create_dir_all(&sub).unwrap();
        let plain = program(&[7u8; 64], &[]);
        std::fs::write(sub.join("System.dll"), &plain[..40]).unwrap();
        std::fs::write(sub.join("Signed.dll"), program(&[8u8; 64], &[1u8; 16])).unwrap();
        std::fs::write(sub.join("setup.exe"), program(&[9u8; 64], &[])).unwrap();
        std::fs::write(sub.join("text.dll"), "no program").unwrap();
        let mut h = Helpers::default();
        h.look(&dir);
        // Read again once it is written completely, and kept after the installer removed it.
        std::fs::write(sub.join("System.dll"), &plain).unwrap();
        h.look(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        h.look(&dir);
        let found = h.done();
        assert_eq!(found.len(), 2, "{found:?}");
        let digest = authenticode::<sha2::Sha256>(&plain).unwrap();
        assert!(found.iter().any(|f| f.authenticode == digest));
    }

    #[test]
    fn the_authenticode_digest_leaves_out_signature_and_checksum() {
        let plain = program(&[7u8; 64], &[]);
        let digest = authenticode::<sha2::Sha256>(&plain).unwrap();
        assert_eq!(digest.len(), 64);
        assert_eq!(authenticode::<sha1::Sha1>(&plain).unwrap().len(), 40);
        assert_eq!(
            authenticode::<sha2::Sha256>(&program(&[7u8; 64], &[1u8; 16])).unwrap(),
            digest
        );
        let mut checksum = plain.clone();
        checksum[64 + 24 + 64] = 9;
        assert_eq!(authenticode::<sha2::Sha256>(&checksum).unwrap(), digest);
        assert_ne!(
            authenticode::<sha2::Sha256>(&program(&[8u8; 64], &[])).unwrap(),
            digest
        );
        // Data behind the signature isn't covered by it.
        let mut more = program(&[7u8; 64], &[1u8; 16]);
        more.extend([0u8; 8]);
        assert_eq!(authenticode::<sha2::Sha256>(&more), None);
        assert_eq!(authenticode::<sha2::Sha256>(b"MZ"), None);
        assert_eq!(authenticode::<sha2::Sha256>(b"#!/bin/sh"), None);
    }
}
