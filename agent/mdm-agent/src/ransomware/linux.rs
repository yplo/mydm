// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The Linux watcher of ransomware protection (docs/design/ransomware-protection.md).
//!
//! fanotify tells of every file that was written and closed on the real filesystems, with the
//! process and an open file to read; program starts are followed so a process that is gone by the
//! time its file is looked at is still known. A second fanotify group refuses to start blocked
//! programs; a copy of one is ended as it starts.

use super::{Host, Proc, Raw, Runtime};
use crate::app_control::linux as fan;
use crate::sys::{OsSys, Sys};
use mdm_core::app_control::ProgramIdentity;
use mdm_core::ransomware::{look, Content, Kind};
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const FAN_CLOSE_WRITE: u64 = 0x8;
const FAN_MARK_FLUSH: u32 = 0x80;
/// How long a written file rests before it is looked at: a rename often follows.
const REST: Duration = Duration::from_millis(100);
/// A file older than this wasn't made just now.
const NEW: Duration = Duration::from_secs(10);

const SIGKILL: i32 = 9;
const SIGCONT: i32 = 18;
const SIGSTOP: i32 = 19;

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn sysconf(name: i32) -> std::os::raw::c_long;
}

/// Fields of `/proc/<pid>/stat` after the program's name (state is 0, parent 1).
fn stat(pid: u32) -> Option<Vec<String>> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = s.rsplit_once(')')?;
    Some(rest.split_whitespace().map(String::from).collect())
}

fn parent(pid: u32) -> Option<u32> {
    stat(pid)?.get(1)?.parse().ok()
}

fn process(pid: u32) -> Option<Proc> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let exe = exe.to_string_lossy();
    Some(Proc {
        pid,
        parent: parent(pid)?,
        exe: exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string(),
    })
}

struct Os {
    resolver: fan::Resolver,
    /// Milliseconds per clock tick.
    tick: f64,
}

impl Os {
    fn new() -> Os {
        // SAFETY: plain call; 2 is _SC_CLK_TCK.
        let hz = unsafe { sysconf(2) }.max(1);
        Os {
            resolver: fan::Resolver::new(),
            tick: 1000.0 / hz as f64,
        }
    }
}

fn signal(pids: &BTreeSet<u32>, sig: i32) {
    for p in pids {
        // SAFETY: plain call with a positive process ID.
        unsafe { kill(*p as i32, sig) };
    }
}

impl Host for Os {
    fn process(&self, pid: u32) -> Option<Proc> {
        process(pid)
    }

    fn image(&self, pid: u32) -> Option<String> {
        process(pid).map(|p| p.exe)
    }

    fn cpu_ms(&self, pid: u32) -> Option<u64> {
        let s = stat(pid)?;
        // utime, stime, and those of ended children.
        let n: u64 = s
            .get(11..15)?
            .iter()
            .filter_map(|x| x.parse::<u64>().ok())
            .sum();
        Some((n as f64 * self.tick) as u64)
    }

    fn descendants(&self, pids: &BTreeSet<u32>) -> BTreeSet<u32> {
        let all: HashMap<u32, u32> = std::fs::read_dir("/proc")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .filter_map(|p| Some((p, parent(p)?)))
            .collect();
        super::below(&all, pids)
    }

    fn exists(&self, path: &str) -> bool {
        Path::new(path).symlink_metadata().is_ok()
    }

    fn user_writable(&self, exe: &str) -> bool {
        fan::user_writable(Path::new(exe))
    }

    fn identify(&self, exe: &str) -> ProgramIdentity {
        match File::open(exe) {
            Ok(f) => self.resolver.identify(&f, exe),
            Err(_) => ProgramIdentity {
                path: Some(exe.to_string()),
                user_writable: true,
                ..Default::default()
            },
        }
    }

    fn suspend(&self, pids: &BTreeSet<u32>) {
        signal(pids, SIGSTOP);
    }

    fn resume(&self, pids: &BTreeSet<u32>) {
        signal(pids, SIGCONT);
    }

    fn end(&self, pids: &BTreeSet<u32>) -> Result<(), String> {
        signal(pids, SIGKILL);
        let alive = |p: &u32| stat(*p).is_some_and(|s| !matches!(s[0].as_str(), "Z" | "X"));
        let until = Instant::now() + Duration::from_secs(3);
        while pids.iter().any(alive) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        let left: Vec<String> = pids
            .iter()
            .filter(|p| alive(p))
            .map(u32::to_string)
            .collect();
        if left.is_empty() {
            Ok(())
        } else {
            Err(format!("still running: process {}", left.join(", ")))
        }
    }

    fn user(&self, pid: u32) -> Option<String> {
        let (id, name) = fan::user_of(pid as i32);
        name.or(id)
    }

    fn script(&self, pid: u32) -> Option<String> {
        let b = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let args: Vec<String> = b
            .split(|c| *c == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let cwd = std::fs::read_link(format!("/proc/{pid}/cwd")).ok();
        super::script_of(&args, cwd.as_deref())
    }
}

enum Job {
    Started {
        p: Proc,
        file: File,
    },
    Written {
        pid: u32,
        by: Option<Proc>,
        path: String,
        file: File,
        at: Instant,
    },
}

pub struct Watcher {
    group: i32,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

/// A new fanotify group, or why not.
fn group(class: u32) -> Result<i32, String> {
    let flags = fan::FAN_CLOEXEC | fan::FAN_NONBLOCK | fan::FAN_UNLIMITED_QUEUE | class;
    // SAFETY: plain syscall; the result is checked.
    let fd =
        unsafe { fan::fanotify_init(flags, fan::O_RDONLY | fan::O_LARGEFILE | fan::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!("fanotify: {}", std::io::Error::last_os_error()));
    }
    Ok(fd)
}

/// Waits for events and hands each to `f`, until `stop`.
fn events(group: i32, stop: &AtomicBool, mut f: impl FnMut(u64, u32, File, i32)) {
    let mut buf = vec![0u64; 512];
    while !stop.load(Ordering::SeqCst) {
        let mut p = fan::PollFd {
            fd: group,
            events: 1,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        if unsafe { fan::poll(&mut p, 1, 500) } <= 0 {
            continue;
        }
        // SAFETY: reads into our buffer.
        let n = unsafe { fan::read(group, buf.as_mut_ptr() as *mut _, buf.len() * 8) };
        if n <= 0 {
            continue;
        }
        let (mut off, meta) = (0usize, std::mem::size_of::<fan::EventMeta>());
        while off + meta <= n as usize {
            // SAFETY: the kernel wrote whole records.
            let m: fan::EventMeta = unsafe {
                std::ptr::read_unaligned((buf.as_ptr() as *const u8).add(off) as *const _)
            };
            if (m.event_len as usize) < meta {
                break;
            }
            off += m.event_len as usize;
            if m.fd < 0 {
                continue;
            }
            // SAFETY: the event's descriptor is ours; the File closes it.
            let file = unsafe { File::from_raw_fd(m.fd) };
            f(m.mask, m.pid.max(0) as u32, file, m.fd);
        }
    }
}

fn path_of(file: &File) -> Option<String> {
    use std::os::fd::AsRawFd;
    let p = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
    Some(p.to_string_lossy().into_owned())
}

impl Watcher {
    pub fn start(rt: Arc<Runtime>) -> Result<Watcher, String> {
        if !fan::is_root() {
            return Err("the agent doesn't run as root".into());
        }
        let group = group(0)?;
        let mut w = Watcher {
            group,
            stop: Arc::new(AtomicBool::new(false)),
            threads: vec![],
        };
        w.refresh()?;
        // Each waiting event holds an open file, so there is a limit; the kernel queues the rest.
        let (tx, rx) = std::sync::mpsc::sync_channel(256);
        let (stop, r) = (w.stop.clone(), rt.clone());
        let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| {
            std::thread::Builder::new()
                .name(name.into())
                .spawn(f)
                .map_err(|e| e.to_string())
        };
        w.threads.push(spawn(
            "ransomware-read",
            Box::new(move || reader(group, &r, &stop, tx)),
        )?);
        w.threads
            .push(spawn("ransomware-judge", Box::new(move || judge(&rt, rx)))?);
        tracing::info!("ransomware protection watches");
        Ok(w)
    }

    pub fn alive(&self) -> bool {
        self.threads.len() == 2 && self.threads.iter().all(|t| !t.is_finished())
    }

    /// Marks every real filesystem, also those mounted since.
    pub fn refresh(&self) -> Result<(), String> {
        let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let mut n = 0;
        for point in fan::mount_points(&info) {
            let Ok(c) = std::ffi::CString::new(point) else {
                continue;
            };
            // SAFETY: valid descriptor and NUL-terminated path.
            let r = unsafe {
                fan::fanotify_mark(
                    self.group,
                    fan::FAN_MARK_ADD | fan::FAN_MARK_MOUNT,
                    FAN_CLOSE_WRITE | fan::FAN_OPEN_EXEC,
                    -100,
                    c.as_ptr(),
                )
            };
            n += usize::from(r == 0);
        }
        if n == 0 {
            return Err(format!(
                "no filesystem could be watched: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub fn stop(self) {
        drop(self);
        tracing::info!("ransomware protection stopped watching");
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        // SAFETY: our own descriptor, and nobody reads it any more.
        unsafe { fan::close(self.group) };
    }
}

fn reader(group: i32, rt: &Runtime, stop: &AtomicBool, tx: SyncSender<Job>) {
    let me = std::process::id() as i32;
    events(group, stop, |mask, pid, file, _| {
        let Some(path) = path_of(&file) else { return };
        if mask & fan::FAN_OPEN_EXEC != 0 && !fan::is_loader(&path) {
            // The process still shows the program it was before; the parent is right already.
            let p = Proc {
                pid,
                parent: parent(pid).unwrap_or(0),
                exe: path.clone(),
            };
            if let Ok(file) = file.try_clone() {
                let _ = tx.send(Job::Started { p, file });
            }
        }
        if mask & FAN_CLOSE_WRITE != 0 && rt.wants(&path) && !fan::ours(pid as i32, me) {
            let by = process(pid);
            let _ = tx.send(Job::Written {
                pid,
                by,
                path,
                file,
                at: Instant::now(),
            });
        }
    });
}

fn judge(rt: &Runtime, rx: Receiver<Job>) {
    let (os, sys) = (Os::new(), OsSys::new());
    let mut ticked = Instant::now();
    loop {
        if ticked.elapsed() > Duration::from_secs(5) {
            rt.tick(&sys);
            ticked = Instant::now();
        }
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Job::Started { p, file }) => {
                let size = file.metadata().map(|m| m.len()).unwrap_or(0);
                if rt.is_blocked(size, || sha256(&file)) && p.pid > 1 {
                    // A copy of a blocked program: the original doesn't get this far.
                    signal(&BTreeSet::from([p.pid]), SIGKILL);
                    tracing::warn!(path = %p.exe, "a blocked program was ended");
                }
                rt.started(p);
            }
            Ok(Job::Written {
                pid,
                by,
                path,
                file,
                at,
            }) => {
                std::thread::sleep(REST.saturating_sub(at.elapsed()));
                if let Some(p) = by {
                    rt.started(p);
                }
                if let Some(raw) = change(pid, path, &file) {
                    rt.change(raw, &os, &sys);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// What happened to a written file, as it is now.
fn change(pid: u32, then: String, file: &File) -> Option<Raw> {
    let path = path_of(file)?;
    if path.ends_with(" (deleted)") {
        return None;
    }
    let m = file.metadata().ok()?;
    // Made a moment ago, or there before? Without a birth time, the content has to tell.
    let new = m
        .created()
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age < NEW);
    let (kind, was) = match (new, then != path) {
        (true, true) => (Kind::Replaced, None),
        (true, false) => (Kind::Created, None),
        (false, true) => (Kind::Renamed, Some(then)),
        (false, false) => (Kind::Rewritten, None),
    };
    let piece = |at: u64| {
        let mut b = vec![0u8; 4096];
        let n = file.read_at(&mut b, at).unwrap_or(0);
        b.truncate(n);
        b
    };
    let content = if m.len() == 0 {
        Content::Unread
    } else {
        let middle = if m.len() > 16_384 {
            piece(m.len() / 2)
        } else {
            vec![]
        };
        look(&path, &piece(0), &middle)
    };
    Some(Raw {
        pid,
        path,
        was,
        kind,
        content,
    })
}

fn sha256(file: &File) -> Option<String> {
    use sha2::{Digest, Sha256};
    let (mut h, mut at, mut b) = (Sha256::new(), 0u64, vec![0u8; 1 << 16]);
    loop {
        match file.read_at(&mut b, at).ok()? {
            0 => return Some(hex::encode(h.finalize())),
            n => {
                h.update(&b[..n]);
                at += n as u64;
            }
        }
    }
}

// =============================================================================================
// Blocked programs
// =============================================================================================

/// The group whose marks ask before a blocked program starts.
struct Gate {
    group: i32,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

static GATE: Mutex<Option<Gate>> = Mutex::new(None);

/// Puts the marks on the blocked programs' files, or takes them off.
pub fn block(rt: &Runtime, sys: &dyn Sys) -> Vec<String> {
    if !sys.is_real() || !fan::is_root() {
        return vec![];
    }
    let blocked = rt.blocked();
    let mut gate = GATE.lock().unwrap_or_else(|e| e.into_inner());
    if blocked.is_empty() {
        if let Some(mut g) = gate.take() {
            g.stop.store(true, Ordering::SeqCst);
            if let Some(t) = g.thread.take() {
                let _ = t.join();
            }
            // SAFETY: nobody reads it any more; closing lets every waiting program run.
            unsafe { fan::close(g.group) };
        }
        return vec![];
    }
    if gate.is_none() {
        let fd = match group(fan::FAN_CLASS_CONTENT) {
            Ok(fd) => fd,
            Err(e) => return vec![e],
        };
        let stop = Arc::new(AtomicBool::new(false));
        let (s, rt) = (stop.clone(), super::runtime_for(&rt.dir));
        let thread = std::thread::Builder::new()
            .name("ransomware-gate".into())
            .spawn(move || {
                events(fd, &s, |mask, _, file, event| {
                    if mask & fan::FAN_OPEN_EXEC_PERM == 0 {
                        return;
                    }
                    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
                    let deny = rt.is_blocked(size, || sha256(&file));
                    fan::respond(fd, event, !deny);
                })
            });
        match thread {
            Ok(t) => {
                *gate = Some(Gate {
                    group: fd,
                    stop,
                    thread: Some(t),
                })
            }
            Err(e) => {
                // SAFETY: our own descriptor.
                unsafe { fan::close(fd) };
                return vec![e.to_string()];
            }
        }
    }
    let Some(g) = &*gate else { return vec![] };
    let mark = |flags: u32, mask: u64, path: &str| {
        let c = std::ffi::CString::new(path).unwrap_or_default();
        // SAFETY: valid descriptor and NUL-terminated path.
        unsafe { fan::fanotify_mark(g.group, flags, mask, -100, c.as_ptr()) == 0 }
    };
    mark(FAN_MARK_FLUSH, 0, "/");
    blocked
        .iter()
        .filter(|b| Path::new(&b.path).exists())
        .filter(|b| !mark(fan::FAN_MARK_ADD, fan::FAN_OPEN_EXEC_PERM, &b.path))
        .map(|b| format!("{}: {}", b.path, std::io::Error::last_os_error()))
        .collect()
}
