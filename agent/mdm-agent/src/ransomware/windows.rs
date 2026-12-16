// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The Windows watcher of ransomware protection (docs/design/ransomware-protection.md).
//!
//! Windows' own event tracing (the kernel's file and process providers, read as in
//! crate::install_trace) says which process opened, wrote and renamed which file. No driver is
//! needed; the price is that a program is stopped a moment after the fact, so some files are
//! always lost. A blocked program can't start because its file's permissions deny it; a copy is
//! ended as it starts.

use super::{Host, Proc, Raw, Runtime};
use crate::app_control::windows as apps;
use crate::install_trace::{session, Event};
use crate::sys::{OsSys, Sys};
use mdm_core::app_control::ProgramIdentity;
use mdm_core::ransomware::{look, Content, Kind};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

const NAME: &str = "MyDM ransomware protection";
/// How long a written file rests before it is read.
const REST: Duration = Duration::from_millis(300);
/// A file still held open is tried so often.
const TRIES: u8 = 3;

// =============================================================================================
// Processes
// =============================================================================================

#[link(name = "ntdll")]
extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> i32;
    fn NtResumeProcess(process: HANDLE) -> i32;
}

/// Whether Windows says ending this process would not stop the computer; `false` when it can't
/// tell. Looked up at run time: `IsProcessCritical` came with Windows 8.1, and a direct import
/// would keep the agent from starting at all on Windows 7 and 8 (where this protection is off).
fn may_end(process: HANDLE) -> bool {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    type IsCritical = unsafe extern "system" fn(HANDLE, *mut i32) -> i32;
    let name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
    // SAFETY: kernel32 is always loaded; the function has this signature wherever it exists; the
    // process is open with query access and there is one out parameter.
    unsafe {
        let Some(f) = GetProcAddress(
            GetModuleHandleW(name.as_ptr()),
            c"IsProcessCritical".as_ptr().cast(),
        ) else {
            return false;
        };
        let is_critical: IsCritical = std::mem::transmute(f);
        let mut critical = 0;
        is_critical(process, &mut critical) != 0 && critical == 0
    }
}

/// An open process or token, closed when dropped.
struct Handle(HANDLE);

impl Handle {
    fn open(pid: u32, access: u32) -> Option<Handle> {
        // SAFETY: plain call; the result is checked.
        let h = unsafe { OpenProcess(access, 0, pid) };
        (!h.is_null()).then_some(Handle(h))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: our own handle.
        unsafe { CloseHandle(self.0) };
    }
}

fn image(pid: u32) -> Option<String> {
    let h = Handle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut b = vec![0u16; 4096];
    let mut n = b.len() as u32;
    // SAFETY: an open process and a buffer of the stated size.
    let ok = unsafe { QueryFullProcessImageNameW(h.0, 0, b.as_mut_ptr(), &mut n) };
    (ok != 0).then(|| String::from_utf16_lossy(&b[..n as usize]))
}

fn processes() -> sysinfo::System {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let mut s = System::new();
    s.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    s
}

struct Os {
    own_dir: Option<std::path::PathBuf>,
}

impl Host for Os {
    fn process(&self, pid: u32) -> Option<Proc> {
        let exe = image(pid)?;
        let s = processes();
        let parent = s.process(sysinfo::Pid::from_u32(pid))?.parent();
        Some(Proc {
            pid,
            parent: parent.map(|p| p.as_u32()).unwrap_or(0),
            exe,
        })
    }

    fn image(&self, pid: u32) -> Option<String> {
        image(pid)
    }

    fn cpu_ms(&self, pid: u32) -> Option<u64> {
        let h = Handle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        let mut t = [FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        }; 4];
        let [a, b, c, d] = &mut t;
        // SAFETY: an open process and four out parameters.
        if unsafe { GetProcessTimes(h.0, a, b, c, d) } == 0 {
            return None;
        }
        let v = |f: &FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
        Some((v(&t[2]) + v(&t[3])) / 10_000)
    }

    fn descendants(&self, pids: &BTreeSet<u32>) -> BTreeSet<u32> {
        let s = processes();
        let all: HashMap<u32, u32> = s
            .processes()
            .iter()
            .filter_map(|(pid, p)| {
                let up = p.parent()?;
                // Windows uses IDs again: a parent younger than its child is somebody else.
                let young = s
                    .process(up)
                    .is_some_and(|u| u.start_time() > p.start_time());
                (!young).then_some((pid.as_u32(), up.as_u32()))
            })
            .collect();
        super::below(&all, pids)
    }

    fn exists(&self, path: &str) -> bool {
        Path::new(path).symlink_metadata().is_ok()
    }

    fn user_writable(&self, exe: &str) -> bool {
        apps::user_writable_path(exe)
    }

    fn identify(&self, exe: &str) -> ProgramIdentity {
        let sha256 = apps::sha256_file(Path::new(exe));
        match apps::ps_infos(&[exe.to_string()]).into_iter().next() {
            Some(i) => apps::identity_from(&i, sha256, self.own_dir.as_deref()),
            None => ProgramIdentity {
                path: Some(exe.to_string()),
                file_name: exe.rsplit('\\').next().map(String::from),
                sha256,
                user_writable: apps::user_writable_path(exe),
                ..Default::default()
            },
        }
    }

    fn suspend(&self, pids: &BTreeSet<u32>) {
        for h in pids
            .iter()
            .filter_map(|p| Handle::open(*p, PROCESS_SUSPEND_RESUME))
        {
            // SAFETY: an open process with the access this needs.
            unsafe { NtSuspendProcess(h.0) };
        }
    }

    fn resume(&self, pids: &BTreeSet<u32>) {
        for h in pids
            .iter()
            .filter_map(|p| Handle::open(*p, PROCESS_SUSPEND_RESUME))
        {
            // SAFETY: as above.
            unsafe { NtResumeProcess(h.0) };
        }
    }

    fn end(&self, pids: &BTreeSet<u32>) -> Result<(), String> {
        let mut left = vec![];
        for pid in pids {
            let access =
                PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
            let Some(h) = Handle::open(*pid, access) else {
                // Gone already, or one nobody may end.
                if image(*pid).is_some() {
                    self.resume(&BTreeSet::from([*pid]));
                    left.push(pid.to_string());
                }
                continue;
            };
            // SAFETY: an open process with the access these need.
            let ended = unsafe {
                may_end(h.0)
                    && (TerminateProcess(h.0, 1) != 0 || WaitForSingleObject(h.0, 0) == 0)
                    && WaitForSingleObject(h.0, 3000) == 0
            };
            if !ended && unsafe { WaitForSingleObject(h.0, 0) } != 0 {
                // Not left standing still for ever.
                self.resume(&BTreeSet::from([*pid]));
                left.push(pid.to_string());
            }
        }
        if left.is_empty() {
            Ok(())
        } else {
            Err(format!("still running: process {}", left.join(", ")))
        }
    }

    fn user(&self, pid: u32) -> Option<String> {
        use windows_sys::Win32::Security::{
            GetTokenInformation, LookupAccountSidW, TokenUser, TOKEN_QUERY, TOKEN_USER,
        };
        let h = Handle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        let mut t: HANDLE = std::ptr::null_mut();
        // SAFETY: an open process; the token is closed by its Handle.
        if unsafe { OpenProcessToken(h.0, TOKEN_QUERY, &mut t) } == 0 {
            return None;
        }
        let t = Handle(t);
        let mut b = vec![0u64; 64];
        let mut n = 0u32;
        let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
        let (mut nl, mut dl, mut kind) = (256u32, 256u32, 0);
        // SAFETY: an aligned buffer and lengths as stated; the SID lies in that buffer.
        let ok = unsafe {
            GetTokenInformation(t.0, TokenUser, b.as_mut_ptr() as *mut _, 512, &mut n) != 0
                && LookupAccountSidW(
                    std::ptr::null(),
                    (*(b.as_ptr() as *const TOKEN_USER)).User.Sid,
                    name.as_mut_ptr(),
                    &mut nl,
                    domain.as_mut_ptr(),
                    &mut dl,
                    &mut kind,
                ) != 0
        };
        ok.then(|| {
            format!(
                r"{}\{}",
                String::from_utf16_lossy(&domain[..dl as usize]),
                String::from_utf16_lossy(&name[..nl as usize])
            )
        })
    }

    fn script(&self, pid: u32) -> Option<String> {
        use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
        let mut s = System::new();
        let pid = Pid::from_u32(pid);
        s.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            true,
            ProcessRefreshKind::nothing()
                .with_cmd(UpdateKind::Always)
                .with_cwd(UpdateKind::Always),
        );
        let p = s.process(pid)?;
        let args: Vec<String> = p
            .cmd()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        super::script_of(&args, p.cwd())
    }
}

// =============================================================================================
// Events
// =============================================================================================

/// A file some process has open.
struct Open {
    pid: u32,
    path: String,
    new: bool,
    written: bool,
}

struct Changed {
    pid: u32,
    path: String,
    was: Option<String>,
    kind: Kind,
    at: Instant,
    tries: u8,
}

/// Kernel names of volumes and shares to the names people know.
#[derive(Default)]
struct Names {
    volumes: HashMap<String, String>,
    read: Option<Instant>,
}

impl Names {
    fn known(&mut self, p: &str) -> String {
        if let Some(rest) = p.strip_prefix(r"\Device\Mup\") {
            // A mapped drive adds parts that begin with a semicolon.
            let parts: Vec<&str> = rest
                .split('\\')
                .enumerate()
                .filter(|(i, x)| !(x.starts_with(';') && *i < 2))
                .map(|(_, x)| x)
                .collect();
            return format!(r"\\{}", parts.join("\\"));
        }
        let Some(rest) = p.strip_prefix(r"\Device\") else {
            return p.to_string();
        };
        let volume = rest.split('\\').next().unwrap_or("");
        let path = &rest[volume.len()..];
        if self
            .read
            .is_none_or(|t| t.elapsed() > Duration::from_secs(30))
        {
            self.volumes.clear();
            self.read = Some(Instant::now());
        }
        let drive = self
            .volumes
            .entry(volume.to_string())
            .or_insert_with(|| drive(volume));
        format!("{drive}{path}")
    }
}

/// `HarddiskVolume3` → `C:`, or the kernel's name where no drive letter has it.
fn drive(volume: &str) -> String {
    let kernel = format!(r"\Device\{volume}");
    apps::dos_path(&format!(r"{kernel}\"))
        .trim_end_matches('\\')
        .to_string()
}

#[derive(Default)]
struct Files {
    open: HashMap<u64, Open>,
    names: Names,
}

/// What the event callback works with.
struct Sink {
    rt: Arc<Runtime>,
    files: Mutex<Files>,
    starts: Sender<Proc>,
    changes: Sender<Changed>,
    me: u32,
}

impl Sink {
    fn event(&self, e: Event) {
        let mut f = self.files.lock().unwrap_or_else(|e| e.into_inner());
        let f = &mut *f;
        match e {
            Event::Started { pid, parent, image } => {
                let exe = f.names.known(&image);
                let _ = self.starts.send(Proc { pid, parent, exe });
            }
            Event::Opened {
                pid,
                file,
                path,
                new,
            } => {
                let path = f.names.known(&path);
                if pid == self.me || !self.rt.wants(&path) {
                    // The number may have stood for another file until now.
                    f.open.remove(&file);
                    return;
                }
                // Opening and making a file are two events about the same one.
                if let Some(o) = f.open.get_mut(&file) {
                    if o.path == path && o.pid == pid && !o.written && (new || o.new) {
                        o.new = true;
                        return;
                    }
                }
                if f.open.len() > 200_000 {
                    f.open.clear();
                }
                f.open.insert(
                    file,
                    Open {
                        pid,
                        path,
                        new,
                        written: false,
                    },
                );
            }
            Event::Written { file } => {
                let Some(o) = f.open.get_mut(&file).filter(|o| !o.written) else {
                    return;
                };
                o.written = true;
                let kind = if o.new {
                    Kind::Created
                } else {
                    Kind::Rewritten
                };
                self.changed(o.pid, o.path.clone(), None, kind);
            }
            Event::Renamed { pid, file, path } => {
                let path = f.names.known(&path);
                let Some(o) = f.open.get_mut(&file) else {
                    return;
                };
                let was = std::mem::replace(&mut o.path, path.clone());
                if pid != self.me && self.rt.wants(&path) {
                    self.changed(pid, path, Some(was), Kind::Renamed);
                }
            }
            Event::Linked { .. } => {}
        }
    }

    fn changed(&self, pid: u32, path: String, was: Option<String>, kind: Kind) {
        let _ = self.changes.send(Changed {
            pid,
            path,
            was,
            kind,
            at: Instant::now(),
            tries: 0,
        });
    }
}

unsafe extern "system" fn on_event(rec: *mut EVENT_RECORD) {
    // SAFETY: Windows passes a valid record whose context is the `Sink` of `Watcher::start`,
    // which the reading thread keeps until ProcessTrace has returned.
    let Some(r) = rec.as_ref() else { return };
    let Some(sink) = (r.UserContext as *const Sink).as_ref() else {
        return;
    };
    if let Some(Ok(Some(e))) = session::read(r) {
        sink.event(e);
    }
}

pub struct Watcher {
    session: Arc<Mutex<session::Session>>,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Watcher {
    pub fn start(rt: Arc<Runtime>) -> Result<Watcher, String> {
        let s = Arc::new(Mutex::new(session::start(NAME)?));
        let stop = Arc::new(AtomicBool::new(false));
        let mut w = Watcher {
            session: s.clone(),
            stop: stop.clone(),
            threads: vec![],
        };
        let (starts, rs) = std::sync::mpsc::channel();
        let (changes, rc) = std::sync::mpsc::channel();
        let sink = Arc::new(Sink {
            rt: rt.clone(),
            files: Mutex::default(),
            starts,
            changes,
            me: std::process::id(),
        });
        let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| {
            std::thread::Builder::new()
                .name(name.into())
                .spawn(f)
                .map_err(|e| e.to_string())
        };
        w.threads.push(spawn(
            "ransomware-read",
            Box::new(move || {
                // SAFETY: the callback expects a Sink, which lives until the call returns.
                let r =
                    unsafe { session::consume_with(NAME, on_event, Arc::as_ptr(&sink) as *mut _) };
                if let Err(e) = r {
                    tracing::warn!(error = %e, "ransomware protection: reading events");
                }
            }),
        )?);
        let r = rt.clone();
        w.threads.push(spawn(
            "ransomware-starts",
            Box::new(move || started(&r, rs)),
        )?);
        let r = rt.clone();
        w.threads
            .push(spawn("ransomware-judge", Box::new(move || judge(&r, rc)))?);
        w.threads.push(spawn(
            "ransomware-tick",
            Box::new(move || {
                let (sys, mut ticked) = (OsSys::new(), Instant::now());
                while !stop.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(250));
                    // Windows hands events over once a second at best, unless asked to.
                    s.lock().unwrap_or_else(|e| e.into_inner()).flush();
                    if ticked.elapsed() > Duration::from_secs(5) {
                        rt.tick(&sys);
                        ticked = Instant::now();
                    }
                }
            }),
        )?);
        tracing::info!("ransomware protection watches");
        Ok(w)
    }

    /// The reading thread ends when somebody stops the session.
    pub fn alive(&self) -> bool {
        self.threads.len() == 4 && self.threads.iter().all(|t| !t.is_finished())
    }

    pub fn refresh(&self) -> Result<(), String> {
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
        self.session.lock().unwrap_or_else(|e| e.into_inner()).end();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn started(rt: &Runtime, rx: Receiver<Proc>) {
    for p in rx {
        let size = std::fs::metadata(&p.exe).map(|m| m.len()).unwrap_or(0);
        if p.pid > 4 && rt.is_blocked(size, || apps::sha256_file(Path::new(&p.exe))) {
            // A copy of a blocked program: the original can't start.
            if let Some(h) = Handle::open(p.pid, PROCESS_TERMINATE) {
                // SAFETY: an open process with the access this needs.
                unsafe { TerminateProcess(h.0, 1) };
            }
            tracing::warn!(path = %p.exe, "a blocked program was ended");
        }
        rt.started(p);
    }
}

fn judge(rt: &Runtime, rx: Receiver<Changed>) {
    let sys = OsSys::new();
    let os = Os {
        own_dir: std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(Path::to_path_buf)),
    };
    let mut wait: VecDeque<Changed> = VecDeque::new();
    loop {
        let rest = wait.front().map_or(Duration::from_secs(60), |c| {
            REST.saturating_sub(c.at.elapsed())
        });
        if !rest.is_zero() {
            match rx.recv_timeout(rest) {
                Ok(c) => wait.push_back(c),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            continue;
        }
        let Some(mut c) = wait.pop_front() else {
            continue;
        };
        let content = match read(&c.path) {
            Some(x) => x,
            None if c.tries < TRIES && Path::new(&c.path).exists() => {
                c.tries += 1;
                c.at = Instant::now();
                wait.push_back(c);
                continue;
            }
            None => Content::Unread,
        };
        let raw = Raw {
            pid: c.pid,
            path: c.path,
            was: c.was,
            kind: c.kind,
            content,
        };
        rt.change(raw, &os, &sys);
    }
}

/// Looks into a file; `None` when it can't be opened now.
fn read(path: &str) -> Option<Content> {
    use std::os::windows::fs::{FileExt, MetadataExt, OpenOptionsExt};
    /// Reading it would download it, or it is a link.
    const ELSEWHERE: u32 = 0x400 | 0x1000 | 0x0004_0000 | 0x0040_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    if path.starts_with(r"\\") {
        return Some(Content::Unread);
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.len() == 0 || m.file_attributes() & ELSEWHERE != 0 {
        return Some(Content::Unread);
    }
    let piece = |at: u64| {
        let mut b = vec![0u8; 4096];
        let n = f.seek_read(&mut b, at).unwrap_or(0);
        b.truncate(n);
        b
    };
    let middle = if m.len() > 16_384 {
        piece(m.len() / 2)
    } else {
        vec![]
    };
    Some(look(path, &piece(0), &middle))
}

// =============================================================================================
// Blocked programs
// =============================================================================================

/// Denies everyone to execute the blocked programs' files, and takes that back for the rest.
pub fn block(rt: &Runtime, sys: &dyn Sys) -> Vec<String> {
    let want: BTreeSet<String> = rt.blocked().into_iter().map(|b| b.path).collect();
    let had: BTreeSet<String> = rt.denied().into_iter().collect();
    if want == had {
        return vec![];
    }
    let mut problems = vec![];
    let mut now = had.clone();
    for p in had.difference(&want) {
        if sys.is_real() && !Path::new(p).exists() {
            now.remove(p);
            continue;
        }
        match sys.run("icacls.exe", &[p, "/remove:d", "*S-1-1-0"]) {
            Ok(o) if o.ok() => {
                now.remove(p);
            }
            Ok(o) => problems.push(format!("{p}: {}", o.text().trim())),
            Err(e) => problems.push(format!("{p}: {e}")),
        }
    }
    for p in want.difference(&had) {
        match sys.run("icacls.exe", &[p, "/deny", "*S-1-1-0:(X)"]) {
            Ok(o) if o.ok() => {
                now.insert(p.clone());
            }
            // Gone meanwhile; a copy is still ended as it starts.
            _ if !Path::new(p).exists() => {}
            Ok(o) => problems.push(format!("{p}: {}", o.text().trim())),
            Err(e) => problems.push(format!("{p}: {e}")),
        }
    }
    if now != had {
        rt.set_denied(now.into_iter().collect());
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ordinary_process_may_be_ended() {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        // SAFETY: the pseudo handle of this process.
        assert!(may_end(unsafe { GetCurrentProcess() }));
        // What Windows can't judge is never ended.
        assert!(!may_end(std::ptr::null_mut()));
    }

    #[test]
    fn names_of_volumes_and_shares() {
        let mut n = Names::default();
        assert_eq!(n.known(r"\Device\Mup\nas\docs\a.txt"), r"\\nas\docs\a.txt");
        assert_eq!(
            n.known(r"\Device\Mup\;LanmanRedirector\;Z:0000000000012345\nas\docs\a.txt"),
            r"\\nas\docs\a.txt"
        );
        assert_eq!(n.known(r"C:\x"), r"C:\x");
        let here = std::env::current_exe().unwrap();
        let here = here.to_string_lossy();
        let kernel = {
            use windows_sys::Win32::System::Threading::PROCESS_NAME_NATIVE;
            let h = Handle::open(std::process::id(), PROCESS_QUERY_LIMITED_INFORMATION).unwrap();
            let mut b = vec![0u16; 2048];
            let mut len = 2048;
            // SAFETY: an open process and a buffer of the stated size.
            unsafe {
                QueryFullProcessImageNameW(h.0, PROCESS_NAME_NATIVE, b.as_mut_ptr(), &mut len)
            };
            String::from_utf16_lossy(&b[..len as usize])
        };
        assert!(kernel.starts_with(r"\Device\"), "{kernel}");
        assert_eq!(n.known(&kernel).to_lowercase(), here.to_lowercase());
    }

    #[test]
    fn facts_about_a_process() {
        let os = Os { own_dir: None };
        let me = std::process::id();
        let p = os.process(me).unwrap();
        assert!(p.exe.ends_with(".exe") && p.parent != 0);
        assert!(os.user(me).unwrap().contains('\\'));
        assert!(os.cpu_ms(me).is_some());
        // A child of ours is found, stands still, goes on and ends.
        let mut c = std::process::Command::new("ping.exe")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let one = BTreeSet::from([c.id()]);
        assert!(os.descendants(&BTreeSet::from([me])).contains(&c.id()));
        os.suspend(&one);
        os.resume(&one);
        os.end(&one).unwrap();
        assert!(c.try_wait().unwrap().is_some());
    }
}
