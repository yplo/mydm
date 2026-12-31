// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the agent checks before it runs a program's own uninstaller as SYSTEM
//! (docs/design/remove-installed-apps.md): only administrators may change the program, its folder,
//! the folders above it and its uninstall entry; then it starts the uninstaller directly, in a job
//! that ends with everything the uninstaller started.
//!
//! The access lists are read through the Windows API, not PowerShell, which can't when App Control
//! restricts it. Anything unclear counts as changeable.

use std::time::Duration;

/// What an access list belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Program,
    /// The program's own folder: a library put beside it would be loaded.
    Folder,
    /// A folder further up: people may add to it, but not swap what is there.
    Above,
    /// The uninstall entry in the registry.
    Entry,
}

/// Who owns something, and whom its access list allows what (entries only for things below it
/// left out). `None`: no list, which lets everybody do anything.
#[derive(Debug, Clone, Default)]
pub struct Access {
    pub owner: String,
    pub allow: Option<Vec<(String, u32)>>,
}

const DELETE: u32 = 0x1_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
/// Files: write or add a file, append or add a folder. Registry: set a value, add a key.
const WRITE: u32 = 0x2 | 0x4;
const DELETE_CHILD: u32 = 0x40;

/// SYSTEM, the Administrators group and Windows' installer service; "the owner" stands for the
/// owner, who is checked by itself.
fn trusted(sid: &str) -> bool {
    matches!(
        sid,
        "S-1-5-18"
            | "S-1-5-32-544"
            | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
            | "S-1-3-0"
            | "S-1-3-4"
    )
}

/// "TERMINAL SERVER USER". Windows itself lets this group change the uninstall key, but nobody is
/// in it unless the PC runs Remote Desktop with relaxed security (`TSUserEnabled`).
const TERMINAL_SERVER_USER: &str = "S-1-5-13";

/// The access list without a group nobody can be in on this PC.
pub fn without_empty_group(mut a: Access, relaxed: bool) -> Access {
    if let (Some(allow), false) = (&mut a.allow, relaxed) {
        allow.retain(|(sid, _)| sid != TERMINAL_SERVER_USER);
    }
    a
}

/// Whether only administrators can change it.
pub fn admins_only(a: &Access, kind: Kind) -> bool {
    let Some(allow) = &a.allow else {
        return false;
    };
    let swap = DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
    let bad = match kind {
        Kind::Program | Kind::Entry => swap | WRITE | GENERIC_WRITE,
        Kind::Folder => swap | WRITE | GENERIC_WRITE | DELETE_CHILD,
        Kind::Above => swap | DELETE_CHILD,
    };
    trusted(&a.owner)
        && !matches!(a.owner.as_str(), "S-1-3-0" | "S-1-3-4")
        && allow.iter().all(|(sid, m)| trusted(sid) || m & bad == 0)
}

/// The program, its folder and every folder above, up to the drive.
pub fn chain(program: &str) -> Vec<(String, Kind)> {
    let mut out = vec![(program.to_string(), Kind::Program)];
    let mut at = program;
    while let Some((up, _)) = at.rsplit_once('\\') {
        let kind = if out.len() == 1 {
            Kind::Folder
        } else {
            Kind::Above
        };
        out.push(if up.ends_with(':') {
            (format!("{up}\\"), kind)
        } else {
            (up.to_string(), kind)
        });
        at = up;
    }
    out
}

/// How an uninstaller ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    pub code: i32,
    pub timed_out: bool,
}

/// How long an uninstaller may run, and how long its entry may stay after it ended: some copy
/// themselves, start the copy and end at once.
pub const RUNS: Duration = Duration::from_secs(30 * 60);
pub const ENTRY_STAYS: Duration = Duration::from_secs(5 * 60);

#[cfg(windows)]
pub use win::{check, path_check, run};

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::fs::MetadataExt;
    use std::ptr::{null, null_mut};
    use std::time::Instant;
    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, HANDLE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT, SE_REGISTRY_KEY,
    };
    use windows_sys::Win32::Security::{
        GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows_sys::Win32::System::JobObjects::*;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD,
    };
    use windows_sys::Win32::System::Threading::*;

    const DRIVE_FIXED: u32 = 3;
    const REPARSE_POINT: u32 = 0x400;
    const INHERIT_ONLY: u8 = 0x8;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    unsafe fn sid(p: PSID) -> Option<String> {
        let mut s: *mut u16 = null_mut();
        if p.is_null() || ConvertSidToStringSidW(p, &mut s) == 0 {
            return None;
        }
        let n = (0..).take_while(|i| *s.add(*i) != 0).count();
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
        LocalFree(s as *mut c_void);
        Some(out)
    }

    fn access(name: &str, registry: bool) -> io::Result<Access> {
        let unclear = || io::Error::other(format!("the access list of {name} can't be read"));
        let what = if registry {
            SE_REGISTRY_KEY
        } else {
            SE_FILE_OBJECT
        };
        let (mut owner, mut acl): (PSID, *mut ACL) = (null_mut(), null_mut());
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: the pointers live as long as `sd`, which is freed after the last use; each entry
        // is read as its header first and as an allowed entry only when its type says so.
        unsafe {
            let e = GetNamedSecurityInfoW(
                wide(name).as_ptr(),
                what,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut sd,
            );
            if e != 0 {
                return Err(io::Error::from_raw_os_error(e as i32));
            }
            let read = || {
                let mut a = Access {
                    owner: sid(owner).ok_or_else(unclear)?,
                    allow: None,
                };
                if acl.is_null() {
                    return Ok(a);
                }
                let mut allow = vec![];
                for i in 0..(*acl).AceCount as u32 {
                    let mut p: *mut c_void = null_mut();
                    if GetAce(acl, i, &mut p) == 0 {
                        return Err(unclear());
                    }
                    let h = &*(p as *const ACE_HEADER);
                    if h.AceFlags & INHERIT_ONLY != 0 {
                        continue;
                    }
                    match h.AceType {
                        // Denying takes rights away: leaving it out only errs towards refusing.
                        1 | 6 | 10 | 12 => {}
                        // Allowed, and allowed with a condition: the same layout up to the SID.
                        0 | 9 => {
                            let ace = &*(p as *const ACCESS_ALLOWED_ACE);
                            let who = &ace.SidStart as *const u32 as PSID;
                            allow.push((sid(who).ok_or_else(unclear)?, ace.Mask));
                        }
                        _ => return Err(unclear()),
                    }
                }
                a.allow = Some(allow);
                Ok(a)
            };
            let r = read();
            LocalFree(sd);
            r.map(|a| without_empty_group(a, relaxed()))
        }
    }

    /// Whether everybody signed in over Remote Desktop is a "TERMINAL SERVER USER". A value that
    /// can't be read counts as yes; none at all is Windows' default, no.
    fn relaxed() -> bool {
        let (mut on, mut size) = (0u32, 4u32);
        // SAFETY: Windows writes at most `size` bytes into `on`.
        let e = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                wide(r"SYSTEM\CurrentControlSet\Control\Terminal Server").as_ptr(),
                wide("TSUserEnabled").as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                &mut on as *mut u32 as *mut c_void,
                &mut size,
            )
        };
        match e {
            0 => on != 0,
            ERROR_FILE_NOT_FOUND => false,
            _ => true,
        }
    }

    /// Whether only administrators can change the program, what leads to it and its entry
    /// (`HKLM\…`). The error is written for the admin.
    pub fn check(program: &str, entry: &str) -> Result<(), String> {
        let key = entry
            .strip_prefix("HKLM\\")
            .ok_or("its entry isn't one of the whole PC")?;
        // SAFETY: a NUL-ended string.
        if unsafe { GetDriveTypeW(wide(&program[..3]).as_ptr()) } != DRIVE_FIXED {
            return Err("its uninstaller isn't on a drive of this PC".into());
        }
        let a = access(&format!("MACHINE\\{key}"), true)
            .map_err(|e| format!("its uninstall entry can't be checked: {e}"))?;
        if !admins_only(&a, Kind::Entry) {
            return Err("ordinary users can change its uninstall entry".into());
        }
        path_check(program)
    }

    /// Whether only administrators can change the program and every folder above it, none of
    /// them a link elsewhere, on a fixed drive (also for `crate::app_elevation`).
    pub fn path_check(program: &str) -> Result<(), String> {
        if program.len() < 4 {
            return Err("not a full path".into());
        }
        // SAFETY: a NUL-ended string.
        if unsafe { GetDriveTypeW(wide(&program[..3]).as_ptr()) } != DRIVE_FIXED {
            return Err("it isn't on a drive of this PC".into());
        }
        for (path, kind) in chain(program) {
            let unreadable = |e: io::Error| format!("{path} can't be checked: {e}");
            let m = std::fs::symlink_metadata(&path).map_err(unreadable)?;
            if m.file_attributes() & REPARSE_POINT != 0 {
                return Err(format!("{path} is a link to another place"));
            }
            if !admins_only(&access(&path, false).map_err(unreadable)?, kind) {
                return Err(format!("ordinary users can change {path}"));
            }
        }
        Ok(())
    }

    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: a handle this struct alone owns.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// How many processes the job still has.
    fn active(job: &Owned) -> u32 {
        // SAFETY: a plain structure Windows fills, of the size given.
        unsafe {
            let mut i: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = std::mem::zeroed();
            let ok = QueryInformationJobObject(
                job.0,
                JobObjectBasicAccountingInformation,
                &mut i as *mut _ as *mut c_void,
                std::mem::size_of_val(&i) as u32,
                null_mut(),
            );
            if ok == 0 {
                0
            } else {
                i.ActiveProcesses
            }
        }
    }

    /// Start the uninstaller as the agent's own account, without a shell or a window, and wait
    /// until it ended and `gone` says its entry is away. Whatever it left running ends with it.
    pub fn run(program: &str, args: &[String], gone: &dyn Fn() -> bool) -> io::Result<Ended> {
        let line = std::iter::once(program)
            .chain(args.iter().map(String::as_str))
            .map(crate::elevate::quote_arg)
            .collect::<Vec<_>>()
            .join(" ");
        let (app, mut line) = (wide(program), wide(&line));
        let folder = wide(program.rsplit_once('\\').map_or("C:\\", |(d, _)| d));
        // SAFETY: every pointer is to a local that outlives its call; the handles are owned.
        unsafe {
            let job = Owned(CreateJobObjectW(null(), null()));
            let mut lim: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if job.0.is_null()
                || SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    &lim as *const _ as *const c_void,
                    std::mem::size_of_val(&lim) as u32,
                ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            // Born in the job: nothing it starts can be missed, and no right to change the process is
            // needed afterwards.
            let mut size = 0usize;
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
            let mut room = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
            let list = room.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
            if InitializeProcThreadAttributeList(list, 1, 0, &mut size) == 0 {
                return Err(io::Error::last_os_error());
            }
            let jobs = [job.0];
            let mut si: STARTUPINFOEXW = std::mem::zeroed();
            si.StartupInfo.cb = std::mem::size_of_val(&si) as u32;
            si.lpAttributeList = list;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let started = UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                jobs.as_ptr() as *const c_void,
                std::mem::size_of_val(&jobs),
                null_mut(),
                null(),
            ) != 0
                && CreateProcessW(
                    app.as_ptr(),
                    line.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                    null(),
                    folder.as_ptr(),
                    &si.StartupInfo,
                    &mut pi,
                ) != 0;
            let e = io::Error::last_os_error();
            DeleteProcThreadAttributeList(list);
            if !started {
                return Err(e);
            }
            let (process, thread) = (Owned(pi.hProcess), Owned(pi.hThread));
            drop(thread);
            if WaitForSingleObject(process.0, RUNS.as_millis() as u32) != WAIT_OBJECT_0 {
                TerminateJobObject(job.0, 1);
                return Ok(Ended {
                    code: -1,
                    timed_out: true,
                });
            }
            let mut code = 0u32;
            GetExitCodeProcess(process.0, &mut code);
            let end = Instant::now() + ENTRY_STAYS;
            while active(&job) > 0 && !gone() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(500));
            }
            // The entry often goes before the last files: a copy still at work gets a minute.
            let end = Instant::now() + Duration::from_secs(60);
            while active(&job) > 0 && gone() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(500));
            }
            Ok(Ended {
                code: code as i32,
                timed_out: false,
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn this_pc() {
            let entry = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
            check(r"C:\Windows\System32\whoami.exe", entry).unwrap();
            // A program in somebody's temporary folder is theirs to change.
            let dir = std::env::temp_dir().join(format!("mydm-guard-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&dir).unwrap();
            let exe = dir.join("uninstall.exe");
            std::fs::copy(r"C:\Windows\System32\whoami.exe", &exe).unwrap();
            let r = check(&exe.display().to_string(), entry);
            assert!(r.unwrap_err().contains("ordinary users can change"));
            let r = run(&exe.display().to_string(), &["/user".into()], &|| true).unwrap();
            assert_eq!((r.code, r.timed_out), (0, false));
            std::fs::remove_dir_all(&dir).unwrap();
            assert!(check(
                r"C:\Windows\System32\whoami.exe",
                r"HKLM\SOFTWARE\no such key"
            )
            .is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS: &str = "S-1-5-32-545";
    const SYSTEM: &str = "S-1-5-18";

    fn a(owner: &str, allow: &[(&str, u32)]) -> Access {
        Access {
            owner: owner.into(),
            allow: Some(allow.iter().map(|(s, m)| (s.to_string(), *m)).collect()),
        }
    }

    #[test]
    fn who_may_change_it() {
        let read = 0x12_00A9;
        let modify = 0x13_01BF;
        let full = 0x1F_01FF;
        let good = a(SYSTEM, &[(SYSTEM, full), (USERS, read)]);
        for k in [Kind::Program, Kind::Folder, Kind::Above, Kind::Entry] {
            assert!(admins_only(&good, k));
            assert!(!admins_only(&a(SYSTEM, &[(USERS, modify)]), k));
            assert!(
                !admins_only(&a(USERS, &[]), k),
                "the owner can give itself rights"
            );
            assert!(!admins_only(
                &Access {
                    owner: SYSTEM.into(),
                    allow: None
                },
                k
            ));
        }
        // As on C:\ itself: people may add folders there, which changes nothing that is there.
        let add = a(SYSTEM, &[(USERS, 0x4)]);
        assert!(admins_only(&add, Kind::Above));
        assert!(!admins_only(&add, Kind::Folder));
    }

    #[test]
    fn terminal_server_users() {
        // As Windows sets it on its uninstall key.
        let key = a(
            SYSTEM,
            &[
                (SYSTEM, 0xF_003F),
                (USERS, 0x2_0019),
                ("S-1-5-13", 0x3_001F),
            ],
        );
        assert!(admins_only(
            &without_empty_group(key.clone(), false),
            Kind::Entry
        ));
        assert!(!admins_only(&without_empty_group(key, true), Kind::Entry));
        // Only that group is left out.
        let users = a(SYSTEM, &[(USERS, 0x3_001F)]);
        assert!(!admins_only(
            &without_empty_group(users, false),
            Kind::Entry
        ));
    }

    #[test]
    fn every_folder_up_to_the_drive() {
        let c = chain(r"C:\Program Files\App\u.exe");
        let names: Vec<_> = c.iter().map(|(p, k)| (p.as_str(), *k)).collect();
        assert_eq!(
            names,
            [
                (r"C:\Program Files\App\u.exe", Kind::Program),
                (r"C:\Program Files\App", Kind::Folder),
                (r"C:\Program Files", Kind::Above),
                (r"C:\", Kind::Above),
            ]
        );
    }
}
