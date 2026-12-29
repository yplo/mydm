// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The network drives of `windows.mapped_drives@1` for the person this tray runs for
//! (docs/design/windows-group-policy-without-a-domain.md, contract §74).
//!
//! The agent service names the drives; the tray connects them, because a drive letter belongs to
//! one sign-in session and Windows then uses the person's own sign-in: MyDM knows no password,
//! never asks for one and has Windows save nothing. Connections are temporary, so they end when
//! the person signs out, whatever happens to the tray.
//!
//! What the tray connected is kept in `%LOCALAPPDATA%\MyDM\drives.json`, by sign-in session. Only
//! that is ever disconnected: a letter in use by anything else, or remembered by Windows for the
//! person, is left alone. A share that doesn't answer is tried again with the shared backoff; one
//! that refuses the sign-in only once an hour at most, so nobody's account gets locked.

use mdm_core::backoff;
use mdm_core::mapped_drives::{DriveReport, DriveState, MappedDrive};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What a letter is now.
#[derive(Debug, Clone, PartialEq)]
enum Letter {
    Free,
    /// A connected share.
    Share(String),
    /// A disk, a substituted folder, or a connection Windows remembers but doesn't have.
    Other,
}

/// Windows, or a made-up PC in tests. Errors are Windows' own numbers.
trait Net {
    fn letter(&self, l: char) -> Letter;
    /// Windows remembers a connection for this letter: the person made it.
    fn remembered(&self, l: char) -> bool;
    fn connect(&self, l: char, path: &str) -> Result<(), u32>;
    /// Without force: fails while files are open.
    fn disconnect(&self, l: char) -> Result<(), u32>;
    /// The name Explorer shows for the share, if one was set.
    fn label(&self, path: &str) -> Option<String>;
    fn set_label(&self, path: &str, label: Option<&str>);
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Label {
    set: String,
    #[serde(default)]
    before: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Session {
    /// The sign-in session's number in Windows.
    id: String,
    /// Letter to share, for what the tray connected there.
    drives: BTreeMap<String, String>,
}

/// `drives.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Kept {
    /// The newest last.
    #[serde(default)]
    sessions: Vec<Session>,
    /// Names given to shares in Explorer, by address; these outlive the session.
    #[serde(default)]
    labels: BTreeMap<String, Label>,
}

const SESSIONS_KEPT: usize = 8;

struct Try {
    path: String,
    failures: u32,
    next: u64,
    state: DriveState,
}

struct Engine {
    kept: Kept,
    session: String,
    tries: BTreeMap<char, Try>,
}

/// What an error means, and how long to wait before the next try: first and longest, in seconds.
fn meaning(error: u32) -> (DriveState, u64, u64) {
    match error {
        // Access denied, wrong or expired password, other account in use for the server, sign-in
        // not allowed there or now, account locked or turned off, no matching account.
        5 | 65 | 86 | 1219 | 1311 | 1317 | 1326..=1331 | 1385 | 1396 | 1397 | 1907 | 1909 => {
            (DriveState::Refused, 3600, 6 * 3600)
        }
        // The letter was taken in the meantime.
        85 | 1202 => (DriveState::LetterTaken, 60, 900),
        _ => (DriveState::Unreachable, 60, 900),
    }
}

impl Engine {
    fn new(mut kept: Kept, session: String) -> Self {
        if !kept.sessions.iter().any(|s| s.id == session) {
            kept.sessions.push(Session {
                id: session.clone(),
                ..Default::default()
            });
            let old = kept.sessions.len().saturating_sub(SESSIONS_KEPT);
            kept.sessions.drain(..old);
        }
        Engine {
            kept,
            session,
            tries: BTreeMap::new(),
        }
    }

    fn ours(&mut self) -> &mut BTreeMap<String, String> {
        let i = match self.kept.sessions.iter().position(|s| s.id == self.session) {
            Some(i) => i,
            None => {
                self.kept.sessions.push(Session {
                    id: self.session.clone(),
                    ..Default::default()
                });
                self.kept.sessions.len() - 1
            }
        };
        &mut self.kept.sessions[i].drives
    }

    /// Bring the session's drives to `want`. `now` is in seconds on a clock that only goes
    /// forward, `unit` a random number in `[0, 1)`.
    fn step(
        &mut self,
        net: &dyn Net,
        want: &[MappedDrive],
        now: u64,
        unit: f64,
    ) -> Vec<DriveReport> {
        // The service checked the list; a letter or address that isn't one is never used.
        let want: Vec<(char, &MappedDrive)> = want
            .iter()
            .filter(|d| d.check().is_ok())
            .filter_map(|d| Some((d.letter()?, d)))
            .collect();
        self.tries
            .retain(|l, t| want.iter().any(|(w, d)| w == l && d.is_at(&t.path)));
        self.drop_old(net, &want);
        self.drop_labels(net, &want);
        want.into_iter()
            .map(|(l, d)| DriveReport {
                letter: l.to_string(),
                state: self.one(net, l, d, now, unit),
            })
            .collect()
    }

    /// Disconnect what the tray connected and the policy no longer names.
    fn drop_old(&mut self, net: &dyn Net, want: &[(char, &MappedDrive)]) {
        let old: Vec<(char, String)> = self
            .ours()
            .iter()
            .filter_map(|(l, p)| Some((l.chars().next()?, p.clone())))
            .filter(|(l, p)| !want.iter().any(|(w, d)| w == l && d.is_at(p)))
            .collect();
        for (l, path) in old {
            let still_ours = !net.remembered(l)
                && matches!(net.letter(l), Letter::Share(p) if p.to_lowercase() == path.to_lowercase());
            if still_ours && net.disconnect(l).is_err() {
                continue; // files are open: again later
            }
            self.ours().remove(&l.to_string());
        }
    }

    /// Give shares the policy no longer names their earlier name in Explorer back.
    fn drop_labels(&mut self, net: &dyn Net, want: &[(char, &MappedDrive)]) {
        let old: Vec<String> = self
            .kept
            .labels
            .keys()
            .filter(|p| !want.iter().any(|(_, d)| d.label.is_some() && d.is_at(p)))
            .cloned()
            .collect();
        for path in old {
            if let Some(l) = self.kept.labels.remove(&path) {
                // Renamed by the person since: theirs.
                if net.label(&path).as_ref() == Some(&l.set) {
                    net.set_label(&path, l.before.as_deref());
                }
            }
        }
    }

    fn one(&mut self, net: &dyn Net, l: char, d: &MappedDrive, now: u64, unit: f64) -> DriveState {
        let key = l.to_string();
        let mine = self.ours().get(&key).cloned();
        match net.letter(l) {
            Letter::Share(p) if d.is_at(&p) => {
                self.tries.remove(&l);
                if mine.is_some() {
                    self.name(net, d);
                }
                return DriveState::Connected;
            }
            // The old address of this letter, which `drop_old` couldn't disconnect.
            Letter::Share(_) if mine.as_ref().is_some_and(|m| !d.is_at(m)) => {
                return DriveState::InUse
            }
            Letter::Share(_) | Letter::Other => return DriveState::LetterTaken,
            Letter::Free if net.remembered(l) => return DriveState::LetterTaken,
            Letter::Free if mine.is_some() && !d.reconnect => return DriveState::Disconnected,
            Letter::Free => {}
        }
        if let Some(t) = self.tries.get(&l).filter(|t| now < t.next) {
            return t.state;
        }
        match net.connect(l, &d.path) {
            Ok(()) => {
                self.tries.remove(&l);
                self.ours().insert(key, d.path.clone());
                self.name(net, d);
                DriveState::Connected
            }
            Err(e) => {
                let (state, start, cap) = meaning(e);
                let failures = match self.tries.get(&l) {
                    Some(t) if t.state == state => t.failures.saturating_add(1),
                    _ => 1,
                };
                self.tries.insert(
                    l,
                    Try {
                        path: d.path.clone(),
                        failures,
                        next: now + backoff::delay(start, cap, failures, unit),
                        state,
                    },
                );
                state
            }
        }
    }

    /// The policy's name in Explorer, set once; the person may rename the drive afterwards.
    fn name(&mut self, net: &dyn Net, d: &MappedDrive) {
        let Some(label) = &d.label else { return };
        let key = d.path.to_lowercase();
        let known = self.kept.labels.get(&key);
        if known.is_some_and(|k| k.set == *label) {
            return;
        }
        let before = match known {
            Some(k) => k.before.clone(),
            None => net.label(&d.path),
        };
        net.set_label(&d.path, Some(label));
        self.kept.labels.insert(
            key,
            Label {
                set: label.clone(),
                before,
            },
        );
    }
}

#[cfg(windows)]
pub use worker::{take_report, wanted};

#[cfg(windows)]
mod worker {
    use super::*;
    use mdm_core::local::Status;
    use std::path::PathBuf;
    use std::sync::{Condvar, Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    /// How often the drives are looked at; reading what a letter is costs nothing.
    const EVERY: Duration = Duration::from_secs(15);
    /// The service forgets a report after two and a half minutes.
    const REPORT_EVERY: Duration = Duration::from_secs(60);

    struct Shared {
        started: bool,
        want: Vec<MappedDrive>,
        report: Option<Vec<DriveReport>>,
    }

    static SHARED: Mutex<Shared> = Mutex::new(Shared {
        started: false,
        want: Vec::new(),
        report: None,
    });
    static CHANGED: Condvar = Condvar::new();

    fn shared() -> MutexGuard<'static, Shared> {
        SHARED.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn state_file() -> Option<PathBuf> {
        std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("MyDM").join("drives.json"))
    }

    /// The service's answer. One that can't be reached, or an older one that says nothing about
    /// drives, changes nothing; a device that isn't managed any more has none.
    pub fn wanted(status: Option<&Status>) {
        let Some(s) = status else { return };
        let list = match (&s.mapped_drives, s.enrolled) {
            (Some(l), true) => l.clone(),
            (None, true) => return,
            (_, false) => vec![],
        };
        let mut sh = shared();
        if !sh.started {
            if list.is_empty() && !state_file().is_some_and(|f| f.exists()) {
                return;
            }
            sh.started = true;
            // Connecting can take as long as Windows waits for a server.
            std::thread::spawn(work);
        }
        if sh.want != list {
            sh.want = list;
            CHANGED.notify_all();
        }
    }

    /// What to tell the service, when there is something new or it is time again.
    pub fn take_report() -> Option<Vec<DriveReport>> {
        shared().report.take()
    }

    fn work() {
        let Some(file) = state_file() else { return };
        let net = super::win::Windows;
        let kept: Kept = std::fs::read(&file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut saved = kept.clone();
        let mut engine = Engine::new(kept, super::win::session());
        let start = Instant::now();
        let mut told: Option<(Instant, Vec<DriveReport>)> = None;
        loop {
            let want = shared().want.clone();
            let unit = f64::from(uuid::Uuid::new_v4().as_u128() as u32) / 4_294_967_296.0;
            let report = engine.step(&net, &want, start.elapsed().as_secs(), unit);
            if engine.kept != saved {
                if let Some(d) = file.parent() {
                    let _ = std::fs::create_dir_all(d);
                }
                if let Ok(b) = serde_json::to_vec(&engine.kept) {
                    if std::fs::write(&file, b).is_ok() {
                        saved = engine.kept.clone();
                    }
                }
            }
            let due = match &told {
                Some((at, r)) => *r != report || at.elapsed() >= REPORT_EVERY,
                None => true,
            };
            if due {
                told = Some((Instant::now(), report.clone()));
                shared().report = Some(report);
            }
            let sh = shared();
            if sh.want == want {
                drop(CHANGED.wait_timeout(sh, EVERY));
            }
        }
    }
}

#[cfg(windows)]
mod win {
    use super::{Letter, Net};
    use std::ffi::c_void;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenStatistics, TOKEN_QUERY, TOKEN_STATISTICS,
    };
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteKeyValueW, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW, HKEY,
        HKEY_CURRENT_USER, KEY_READ, REG_SZ, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const MOUNT_POINTS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2";
    const LABEL: &str = "_LabelFromReg";
    const RESOURCETYPE_DISK: u32 = 1;
    /// Windows remembers nothing: neither the drive nor a sign-in.
    const CONNECT_TEMPORARY: u32 = 4;
    const PROC_NOT_FOUND: u32 = 127;

    #[repr(C)]
    struct NetResource {
        scope: u32,
        kind: u32,
        display: u32,
        usage: u32,
        local: *mut u16,
        remote: *mut u16,
        comment: *mut u16,
        provider: *mut u16,
    }

    type Add = unsafe extern "system" fn(*const NetResource, *const u16, *const u16, u32) -> u32;
    type Cancel = unsafe extern "system" fn(*const u16, u32, i32) -> u32;
    type Get = unsafe extern "system" fn(*const u16, *mut u16, *mut u32) -> u32;

    struct Mpr {
        add: Add,
        cancel: Cancel,
        get: Get,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// `mpr.dll` from the system folder, loaded when a policy first has drives.
    fn mpr() -> Option<&'static Mpr> {
        static MPR: OnceLock<Option<Mpr>> = OnceLock::new();
        MPR.get_or_init(|| {
            let mut dir = [0u16; 260];
            // SAFETY: the buffer's length is passed; the functions have the types documented for
            // these names since Windows 2000.
            unsafe {
                let n = GetSystemDirectoryW(dir.as_mut_ptr(), dir.len() as u32) as usize;
                if n == 0 || n >= dir.len() {
                    return None;
                }
                let path = format!(r"{}\mpr.dll", String::from_utf16_lossy(&dir[..n]));
                let lib = LoadLibraryW(wide(&path).as_ptr());
                if lib.is_null() {
                    return None;
                }
                let add = GetProcAddress(lib, c"WNetAddConnection2W".as_ptr().cast())?;
                let cancel = GetProcAddress(lib, c"WNetCancelConnection2W".as_ptr().cast())?;
                let get = GetProcAddress(lib, c"WNetGetConnectionW".as_ptr().cast())?;
                Some(Mpr {
                    add: std::mem::transmute::<unsafe extern "system" fn() -> isize, Add>(add),
                    cancel: std::mem::transmute::<unsafe extern "system" fn() -> isize, Cancel>(
                        cancel,
                    ),
                    get: std::mem::transmute::<unsafe extern "system" fn() -> isize, Get>(get),
                })
            }
        })
        .as_ref()
    }

    /// The sign-in session's number, another one at every sign-in.
    pub fn session() -> String {
        // SAFETY: the structure is plain data of the size passed.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return "unknown".into();
            }
            let mut st: TOKEN_STATISTICS = std::mem::zeroed();
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenStatistics,
                (&mut st as *mut TOKEN_STATISTICS).cast::<c_void>(),
                std::mem::size_of::<TOKEN_STATISTICS>() as u32,
                &mut len,
            );
            CloseHandle(token);
            if ok == 0 {
                return "unknown".into();
            }
            let id = st.AuthenticationId;
            format!("{:08x}{:08x}", id.HighPart, id.LowPart)
        }
    }

    fn mount_point(path: &str) -> Vec<u16> {
        wide(&format!(r"{MOUNT_POINTS}\{}", path.replace('\\', "#")))
    }

    pub struct Windows;

    impl Net for Windows {
        fn letter(&self, l: char) -> Letter {
            if let Some(m) = mpr() {
                let mut buf = vec![0u16; 1024];
                let mut len = buf.len() as u32;
                // SAFETY: the buffer's length is passed.
                let r =
                    unsafe { (m.get)(wide(&format!("{l}:")).as_ptr(), buf.as_mut_ptr(), &mut len) };
                if r == 0 {
                    let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
                    return Letter::Share(String::from_utf16_lossy(&buf[..n]));
                }
            }
            // SAFETY: no arguments.
            let drives = unsafe { GetLogicalDrives() };
            if drives & (1 << (l as u32 - 'A' as u32)) != 0 {
                Letter::Other
            } else {
                Letter::Free
            }
        }

        fn remembered(&self, l: char) -> bool {
            let mut k: HKEY = std::ptr::null_mut();
            // SAFETY: the key is closed when it was opened.
            unsafe {
                let path = wide(&format!(r"Network\{l}"));
                let there =
                    RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut k) == 0;
                if there {
                    RegCloseKey(k);
                }
                there
            }
        }

        fn connect(&self, l: char, path: &str) -> Result<(), u32> {
            let m = mpr().ok_or(PROC_NOT_FOUND)?;
            let (mut local, mut remote) = (wide(&format!("{l}:")), wide(path));
            let r = NetResource {
                scope: 0,
                kind: RESOURCETYPE_DISK,
                display: 0,
                usage: 0,
                local: local.as_mut_ptr(),
                remote: remote.as_mut_ptr(),
                comment: std::ptr::null_mut(),
                provider: std::ptr::null_mut(),
            };
            // SAFETY: the strings live until the call returns. No name and no password: Windows
            // uses the person's own sign-in, and without CONNECT_INTERACTIVE it never asks.
            match unsafe { (m.add)(&r, std::ptr::null(), std::ptr::null(), CONNECT_TEMPORARY) } {
                0 => Ok(()),
                e => Err(e),
            }
        }

        fn disconnect(&self, l: char) -> Result<(), u32> {
            let m = mpr().ok_or(PROC_NOT_FOUND)?;
            // SAFETY: the string lives until the call returns.
            match unsafe { (m.cancel)(wide(&format!("{l}:")).as_ptr(), 0, 0) } {
                // 2250: not connected any more.
                0 | 2250 => Ok(()),
                e => Err(e),
            }
        }

        fn label(&self, path: &str) -> Option<String> {
            let mut buf = [0u16; 260];
            let mut len = (buf.len() * 2) as u32;
            // SAFETY: the buffer's length in bytes is passed.
            let r = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    mount_point(path).as_ptr(),
                    wide(LABEL).as_ptr(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            if r != 0 {
                return None;
            }
            let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..n]))
        }

        fn set_label(&self, path: &str, label: Option<&str>) {
            let (key, name) = (mount_point(path), wide(LABEL));
            // SAFETY: the value's length in bytes is passed.
            unsafe {
                match label {
                    Some(l) => {
                        let v = wide(l);
                        RegSetKeyValueW(
                            HKEY_CURRENT_USER,
                            key.as_ptr(),
                            name.as_ptr(),
                            REG_SZ,
                            v.as_ptr().cast(),
                            (v.len() * 2) as u32,
                        );
                    }
                    None => {
                        RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A made-up PC: letters in use, what Windows remembers, and what each share answers.
    #[derive(Default)]
    struct Pc {
        letters: RefCell<BTreeMap<char, Letter>>,
        remembered: Vec<char>,
        answers: RefCell<BTreeMap<String, u32>>,
        open_files: RefCell<bool>,
        labels: RefCell<BTreeMap<String, String>>,
        connects: RefCell<u32>,
    }

    impl Net for Pc {
        fn letter(&self, l: char) -> Letter {
            self.letters
                .borrow()
                .get(&l)
                .cloned()
                .unwrap_or(Letter::Free)
        }
        fn remembered(&self, l: char) -> bool {
            self.remembered.contains(&l)
        }
        fn connect(&self, l: char, path: &str) -> Result<(), u32> {
            *self.connects.borrow_mut() += 1;
            match self.answers.borrow().get(path) {
                Some(e) => Err(*e),
                None => {
                    self.letters
                        .borrow_mut()
                        .insert(l, Letter::Share(path.to_string()));
                    Ok(())
                }
            }
        }
        fn disconnect(&self, l: char) -> Result<(), u32> {
            if *self.open_files.borrow() {
                return Err(2401);
            }
            self.letters.borrow_mut().remove(&l);
            Ok(())
        }
        fn label(&self, path: &str) -> Option<String> {
            self.labels.borrow().get(&path.to_lowercase()).cloned()
        }
        fn set_label(&self, path: &str, label: Option<&str>) {
            let k = path.to_lowercase();
            match label {
                Some(l) => self.labels.borrow_mut().insert(k, l.to_string()),
                None => self.labels.borrow_mut().remove(&k),
            };
        }
    }

    fn drive(l: &str, path: &str) -> MappedDrive {
        MappedDrive {
            letter: l.into(),
            path: path.into(),
            label: None,
            reconnect: true,
        }
    }

    fn engine() -> Engine {
        Engine::new(Kept::default(), "1".into())
    }

    fn states(e: &mut Engine, pc: &Pc, want: &[MappedDrive], now: u64) -> Vec<DriveState> {
        e.step(pc, want, now, 0.5).iter().map(|r| r.state).collect()
    }

    #[test]
    fn connects_puts_back_and_disconnects() {
        let (mut e, pc) = (engine(), Pc::default());
        let want = [drive("S", r"\\files\team")];
        assert_eq!(states(&mut e, &pc, &want, 0), [DriveState::Connected]);
        assert_eq!(pc.letter('S'), Letter::Share(r"\\files\team".into()));
        pc.letters.borrow_mut().clear();
        assert_eq!(states(&mut e, &pc, &want, 1), [DriveState::Connected]);
        assert_eq!(*pc.connects.borrow(), 2);

        // Dropped while a file is open: again later, never by force.
        *pc.open_files.borrow_mut() = true;
        assert!(states(&mut e, &pc, &[], 2).is_empty());
        assert_ne!(pc.letter('S'), Letter::Free);
        // Meanwhile the letter gets another address.
        let other = [drive("S", r"\\files\new")];
        assert_eq!(states(&mut e, &pc, &other, 3), [DriveState::InUse]);
        *pc.open_files.borrow_mut() = false;
        assert_eq!(states(&mut e, &pc, &other, 4), [DriveState::Connected]);
        states(&mut e, &pc, &[], 5);
        assert_eq!(pc.letter('S'), Letter::Free);
        assert!(e.ours().is_empty());
    }

    #[test]
    fn what_the_person_has_stays() {
        let mut e = engine();
        let pc = Pc {
            remembered: vec!['T', 'V'],
            ..Default::default()
        };
        {
            let mut l = pc.letters.borrow_mut();
            l.insert('D', Letter::Other);
            l.insert('S', Letter::Share(r"\\home\nas".into()));
            l.insert('U', Letter::Share(r"\\files\team".into()));
            l.insert('V', Letter::Share(r"\\Files\V".into()));
        }
        let want = [
            drive("D", r"\\files\d"),
            drive("S", r"\\files\s"),
            drive("T", r"\\files\t"),
            drive("U", r"\\files\TEAM"),
            drive("V", r"\\files\v"),
        ];
        let taken = DriveState::LetterTaken;
        let ok = DriveState::Connected;
        assert_eq!(states(&mut e, &pc, &want, 0), [taken, taken, taken, ok, ok]);
        assert_eq!(*pc.connects.borrow(), 0);
        // The same share under the same letter was already there: not ours to take away.
        states(&mut e, &pc, &[], 1);
        assert_eq!(pc.letters.borrow().len(), 4);
    }

    #[test]
    fn made_permanent_by_the_person() {
        let (mut e, mut pc) = (engine(), Pc::default());
        states(&mut e, &pc, &[drive("S", r"\\files\team")], 0);
        pc.remembered.push('S');
        states(&mut e, &pc, &[], 1);
        assert_ne!(pc.letter('S'), Letter::Free);
        assert!(e.ours().is_empty());
    }

    #[test]
    fn once_per_sign_in_without_reconnect() {
        let (mut e, pc) = (engine(), Pc::default());
        let want = [MappedDrive {
            reconnect: false,
            ..drive("S", r"\\files\team")
        }];
        states(&mut e, &pc, &want, 0);
        pc.letters.borrow_mut().clear();
        assert_eq!(states(&mut e, &pc, &want, 1), [DriveState::Disconnected]);
        // A tray that starts again in the same session remembers; the next sign-in connects.
        let kept: Kept = serde_json::from_slice(&serde_json::to_vec(&e.kept).unwrap()).unwrap();
        let mut again = Engine::new(kept.clone(), "1".into());
        assert_eq!(
            states(&mut again, &pc, &want, 0),
            [DriveState::Disconnected]
        );
        let mut next = Engine::new(kept, "2".into());
        assert_eq!(states(&mut next, &pc, &want, 0), [DriveState::Connected]);
    }

    #[test]
    fn waits_between_tries() {
        let (mut e, pc) = (engine(), Pc::default());
        let want = [drive("S", r"\\gone\a"), drive("T", r"\\locked\b")];
        pc.answers.borrow_mut().insert(r"\\gone\a".into(), 53);
        pc.answers.borrow_mut().insert(r"\\locked\b".into(), 1326);
        let both = [DriveState::Unreachable, DriveState::Refused];
        assert_eq!(states(&mut e, &pc, &want, 0), both);
        assert_eq!(states(&mut e, &pc, &want, 59), both);
        assert_eq!(*pc.connects.borrow(), 2);
        assert_eq!(states(&mut e, &pc, &want, 60), both);
        assert_eq!(*pc.connects.borrow(), 3);
        // The refused one is asked no sooner than an hour later.
        assert_eq!(states(&mut e, &pc, &want, 3599), both);
        assert_eq!(*pc.connects.borrow(), 4);
        pc.answers.borrow_mut().clear();
        let ok = [DriveState::Connected, DriveState::Connected];
        assert_eq!(states(&mut e, &pc, &want, 10_000), ok);
    }

    #[test]
    fn names_in_explorer() {
        let (mut e, pc) = (engine(), Pc::default());
        let p = r"\\Files\Team";
        pc.set_label(p, Some("mine"));
        let mut want = [MappedDrive {
            label: Some("Team files".into()),
            ..drive("S", p)
        }];
        states(&mut e, &pc, &want, 0);
        assert_eq!(pc.label(p).as_deref(), Some("Team files"));
        want[0].label = Some("Team".into());
        states(&mut e, &pc, &want, 1);
        assert_eq!(pc.label(p).as_deref(), Some("Team"));
        states(&mut e, &pc, &[], 2);
        assert_eq!(pc.label(p).as_deref(), Some("mine"));

        // Renamed by the person: neither set again nor taken back.
        states(&mut e, &pc, &want, 3);
        pc.set_label(p, Some("renamed"));
        states(&mut e, &pc, &want, 4);
        states(&mut e, &pc, &[], 5);
        assert_eq!(pc.label(p).as_deref(), Some("renamed"));
    }

    #[test]
    fn keeps_the_newest_sessions() {
        let mut kept = Kept::default();
        for i in 0..20 {
            kept = Engine::new(kept, i.to_string()).kept;
        }
        assert_eq!(kept.sessions.len(), SESSIONS_KEPT);
        assert_eq!(kept.sessions.last().unwrap().id, "19");
        // A list the service would never send is not used.
        let (mut e, pc) = (engine(), Pc::default());
        assert!(states(
            &mut e,
            &pc,
            &[drive("C", r"\\a\b"), drive("S", r"\\.\a")],
            0
        )
        .is_empty());
    }
}
