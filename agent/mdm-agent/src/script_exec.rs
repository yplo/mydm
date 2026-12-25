// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Starting one script run and collecting its result (docs/design/remote-commands-and-scripts.md,
//! "Running a script on the device"): the interpreter from a fixed list, no shell in between,
//! a clean environment, SYSTEM/root or a signed-in user, output cut to the limit as it arrives,
//! and the whole process tree stopped at the timeout (POSIX process group; Windows job object
//! with the process started suspended). Also lists the people signed in, for user runs and the
//! sign-in trigger.

use mdm_core::scripts::{Interpreter, OutputCutter};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A person signed in to the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// Unique for this sign-in (sign-ins don't repeat a key).
    pub key: String,
    /// SID on Windows, `uid:<n>` on Unix.
    pub user_id: String,
    pub user_name: String,
    #[cfg(unix)]
    pub uid: u32,
    #[cfg(windows)]
    pub session: u32,
}

pub struct Spec<'a> {
    pub interpreter: Interpreter,
    pub file: &'a Path,
    pub args: &'a [String],
    pub env: Vec<(String, String)>,
    pub user: Option<&'a Session>,
    pub workdir: &'a Path,
    pub timeout: Duration,
    pub output_limit: u32,
}

pub struct Outcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: OutputCutter,
    pub stderr: OutputCutter,
    /// The run could not start, or something went wrong around it.
    pub error: Option<String>,
}

/// How long the agent waits for output pipes after the script itself ended, before it stops
/// whatever the script left running in its process group or job.
const DRAIN: Duration = Duration::from_secs(5);

fn read_into(
    mut r: impl Read + Send + 'static,
    limit: u32,
) -> std::thread::JoinHandle<OutputCutter> {
    std::thread::spawn(move || {
        let mut c = OutputCutter::new(limit);
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => c.push(&buf[..n]),
            }
        }
        c
    })
}

type Reader = std::thread::JoinHandle<OutputCutter>;

/// Wait for both output readers (they end when every holder of the pipes has exited); after
/// [`DRAIN`], `stop` ends whatever the script left running, and they get another [`DRAIN`].
fn collect(
    out: Reader,
    err: Reader,
    stop: impl FnOnce(),
) -> (Option<OutputCutter>, Option<OutputCutter>) {
    let wait = |until: Instant| {
        while !(out.is_finished() && err.is_finished()) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    wait(Instant::now() + DRAIN);
    stop();
    wait(Instant::now() + DRAIN);
    let j = |h: Reader| h.is_finished().then(|| h.join().ok()).flatten();
    (j(out), j(err))
}

/// cmd.exe parses its command line itself: arguments with its special characters are refused
/// rather than quoted, so a value can never become a second command.
pub fn cmd_safe(args: &[String]) -> bool {
    args.iter()
        .all(|a| !a.chars().any(|c| "&|<>^%!\"\r\n()".contains(c)))
}

// ------------------------------------------------------------------ Unix

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};

    pub const SYSTEM_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

    /// The interpreter's file: root-owned and not writable by group or others.
    pub fn interpreter_path(i: Interpreter) -> io::Result<PathBuf> {
        let candidates: &[&str] = match i {
            Interpreter::Sh => &["/bin/sh"],
            Interpreter::Bash => &["/bin/bash", "/usr/bin/bash", "/usr/local/bin/bash"],
            Interpreter::Python3 => &["/usr/bin/python3", "/usr/local/bin/python3"],
            _ => &[],
        };
        for c in candidates {
            if let Ok(m) = std::fs::metadata(c) {
                if m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 {
                    return Ok(PathBuf::from(c));
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} is not installed (or not owned by root)", i.as_str()),
        ))
    }

    /// (gid, home) of a uid, from `getent passwd` (directory users too), else /etc/passwd.
    pub fn account(uid: u32) -> Option<(u32, String, String)> {
        let line = Command::new("getent")
            .args(["passwd", &uid.to_string()])
            .env_clear()
            .env("PATH", SYSTEM_PATH)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .or_else(|| {
                std::fs::read_to_string("/etc/passwd").ok().and_then(|t| {
                    t.lines()
                        .find(|l| l.split(':').nth(2) == Some(&uid.to_string()))
                        .map(String::from)
                })
            })?;
        let f: Vec<&str> = line.trim().split(':').collect();
        if f.len() < 6 || f[2].parse::<u32>().ok()? != uid {
            return None;
        }
        Some((f[3].parse().ok()?, f[0].to_string(), f[5].to_string()))
    }

    fn kill_group(pgid: u32, signal: &str) {
        let _ = Command::new("/bin/kill")
            .args([signal, "--", &format!("-{pgid}")])
            .env_clear()
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    pub fn execute(s: &Spec) -> Outcome {
        let fail = |e: String| Outcome {
            exit_code: None,
            timed_out: false,
            stdout: OutputCutter::new(s.output_limit),
            stderr: OutputCutter::new(s.output_limit),
            error: Some(e),
        };
        let interp = match interpreter_path(s.interpreter) {
            Ok(p) => p,
            Err(e) => return fail(e.to_string()),
        };
        let mut cmd = Command::new(&interp);
        cmd.arg(s.file)
            .args(s.args)
            .env_clear()
            .current_dir(s.workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        // Files a script makes get the rights they would get from an administrator's shell.
        crate::public_files::ordinary_umask(&mut cmd);
        cmd.env("PATH", SYSTEM_PATH).env("LANG", "C.UTF-8");
        match s.user {
            None => {
                cmd.env("HOME", "/root")
                    .env("USER", "root")
                    .env("LOGNAME", "root");
            }
            Some(u) => {
                let Some((gid, name, home)) = account(u.uid) else {
                    return fail(format!("account uid {} not found", u.uid));
                };
                // Primary group only: the standard library drops root's supplementary groups.
                cmd.uid(u.uid).gid(gid);
                cmd.env("HOME", &home)
                    .env("USER", &name)
                    .env("LOGNAME", &name);
                let run = format!("/run/user/{}", u.uid);
                if Path::new(&run).is_dir() {
                    cmd.env("XDG_RUNTIME_DIR", &run);
                    if Path::new(&format!("{run}/bus")).exists() {
                        cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={run}/bus"));
                    }
                }
            }
        }
        for (k, v) in &s.env {
            cmd.env(k, v);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return fail(format!("starting {}: {e}", interp.display())),
        };
        let pgid = child.id();
        let out = read_into(child.stdout.take().expect("piped"), s.output_limit);
        let err = read_into(child.stderr.take().expect("piped"), s.output_limit);
        let deadline = Instant::now() + s.timeout;
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() >= deadline => {
                    timed_out = true;
                    kill_group(pgid, "-TERM");
                    let grace = Instant::now() + Duration::from_secs(10);
                    loop {
                        if let Ok(Some(_)) = child.try_wait() {
                            break;
                        }
                        if Instant::now() >= grace {
                            kill_group(pgid, "-KILL");
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    break child.wait().ok();
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(200)),
                Err(e) => return fail(format!("waiting for the script: {e}")),
            }
        };
        // Whatever the script left running in its group is stopped once its output is read.
        let (so, se) = collect(out, err, || kill_group(pgid, "-KILL"));
        let stdout = so.unwrap_or_else(|| OutputCutter::new(s.output_limit));
        let stderr = se.unwrap_or_else(|| OutputCutter::new(s.output_limit));
        Outcome {
            exit_code: status.and_then(|st| st.code().or(st.signal().map(|n| 128 + n))),
            timed_out,
            stdout,
            stderr,
            error: None,
        }
    }

    /// People signed in: logind sessions where there is logind, else `who`.
    pub fn sessions() -> Vec<Session> {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|b| b.trim().to_string())
            .unwrap_or_default();
        let run = |p: &str, a: &[&str]| {
            Command::new(p)
                .args(a)
                .env_clear()
                .env("PATH", SYSTEM_PATH)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        };
        let mut out = vec![];
        if let Some(t) = run("loginctl", &["list-sessions", "--no-legend", "--no-pager"]) {
            for l in t.lines() {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() < 3 {
                    continue;
                }
                let Ok(uid) = f[1].parse::<u32>() else {
                    continue;
                };
                if uid < 1000 || uid == 65534 {
                    continue;
                }
                out.push(Session {
                    key: format!("logind:{boot}:{}", f[0]),
                    user_id: format!("uid:{uid}"),
                    user_name: f[2].to_string(),
                    uid,
                });
            }
            return out;
        }
        // FreeBSD and systems without logind: utmpx through `who`.
        if let Some(t) = run("who", &[]) {
            for l in t.lines() {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() < 3 {
                    continue;
                }
                let Some(uid) = run("id", &["-u", f[0]]).and_then(|u| u.trim().parse::<u32>().ok())
                else {
                    continue;
                };
                if uid < 1000 || uid == 65534 {
                    continue;
                }
                out.push(Session {
                    key: format!("utmp:{}:{}:{}", f[0], f[1], f[2..].join(" ")),
                    user_id: format!("uid:{uid}"),
                    user_name: f[0].to_string(),
                    uid,
                });
            }
        }
        out
    }

    /// Where user runs are staged. The user must be able to enter every parent of the run folder,
    /// which the agent's root-only state folder doesn't allow: `/var/tmp/mydm-runs`, root-owned,
    /// mode 0711 (enter, not list). A folder of that name someone else made, or a link, is refused.
    pub fn user_runs_root(_state_runs: &Path) -> io::Result<PathBuf> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = PathBuf::from("/var/tmp/mydm-runs");
        match std::fs::create_dir(&root) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let m = std::fs::symlink_metadata(&root)?;
        if !m.file_type().is_dir() || m.uid() != 0 {
            return Err(io::Error::other(
                "/var/tmp/mydm-runs is not a folder owned by root",
            ));
        }
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o711))?;
        Ok(root)
    }

    /// Give `user` the run folder and the staged file (they are created root-only).
    pub fn hand_to(user: &Session, dir: &Path, file: &Path) -> io::Result<()> {
        let gid = account(user.uid).map(|a| a.0);
        std::os::unix::fs::chown(dir, Some(user.uid), gid)?;
        std::os::unix::fs::chown(file, Some(user.uid), gid)?;
        Ok(())
    }
}

// ------------------------------------------------------------------ Windows

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::io::FromRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_USER,
    };
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSQuerySessionInformationW,
        WTSQueryUserToken, WTSSessionInfo, WTSINFOW, WTS_SESSION_INFOW,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, CreateProcessW, GetExitCodeProcess, ResumeThread,
        WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
        PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
    };

    /// Pipes are made inheritable only while one process is started, so no other run's child
    /// can inherit them.
    static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }
    unsafe impl Send for Owned {}

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }
    fn last(what: &str) -> String {
        format!("{what}: {}", io::Error::last_os_error())
    }

    fn system_root() -> String {
        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
    }

    pub fn interpreter_path(i: Interpreter) -> io::Result<PathBuf> {
        let p = match i {
            Interpreter::Powershell => {
                PathBuf::from(system_root()).join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
            }
            Interpreter::Pwsh => PathBuf::from(
                std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()),
            )
            .join(r"PowerShell\7\pwsh.exe"),
            Interpreter::Cmd => PathBuf::from(system_root()).join(r"System32\cmd.exe"),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{} is not available on Windows", i.as_str()),
                ))
            }
        };
        if p.is_file() {
            Ok(p)
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is not installed ({})", i.as_str(), p.display()),
            ))
        }
    }

    fn quote(a: &str) -> String {
        crate::elevate::quote_arg(a)
    }

    /// The environment block for the child: the user's (or the service's) plus `extra`.
    fn env_block(token: Option<HANDLE>, extra: &[(String, String)]) -> Result<Vec<u16>, String> {
        let mut vars: Vec<String> = match token {
            Some(t) => {
                let mut env: *mut c_void = null_mut();
                if unsafe { CreateEnvironmentBlock(&mut env, t, 0) } == 0 {
                    return Err(last("CreateEnvironmentBlock"));
                }
                let mut out = vec![];
                let mut p = env as *const u16;
                unsafe {
                    loop {
                        let mut n = 0;
                        while *p.add(n) != 0 {
                            n += 1;
                        }
                        if n == 0 {
                            break;
                        }
                        out.push(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)));
                        p = p.add(n + 1);
                    }
                    DestroyEnvironmentBlock(env);
                }
                out
            }
            None => std::env::vars().map(|(k, v)| format!("{k}={v}")).collect(),
        };
        vars.retain(|v| {
            !extra.iter().any(|(k, _)| {
                v.to_ascii_uppercase()
                    .starts_with(&format!("{}=", k.to_ascii_uppercase()))
            })
        });
        vars.extend(extra.iter().map(|(k, v)| format!("{k}={v}")));
        // CreateProcess wants the block sorted (case-insensitively), each entry NUL-ended, and a
        // final NUL.
        vars.sort_by_key(|v| v.to_ascii_uppercase());
        let mut block: Vec<u16> = vars
            .iter()
            .flat_map(|v| v.encode_utf16().chain(Some(0)))
            .collect();
        block.push(0);
        Ok(block)
    }

    fn pipe() -> Result<(Owned, Owned), String> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
        if unsafe { CreatePipe(&mut r, &mut w, &sa, 0) } == 0 {
            return Err(last("CreatePipe"));
        }
        // Only the child's end is inherited.
        unsafe { SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0) };
        Ok((Owned(r), Owned(w)))
    }

    pub fn execute(s: &Spec) -> Outcome {
        let fail = |e: String| Outcome {
            exit_code: None,
            timed_out: false,
            stdout: OutputCutter::new(s.output_limit),
            stderr: OutputCutter::new(s.output_limit),
            error: Some(e),
        };
        match run(s) {
            Ok(o) => o,
            Err(e) => fail(e),
        }
    }

    fn run(s: &Spec) -> Result<Outcome, String> {
        let interp = interpreter_path(s.interpreter).map_err(|e| e.to_string())?;
        let file = s.file.display().to_string();
        let mut argv: Vec<String> = vec![interp.display().to_string()];
        match s.interpreter {
            Interpreter::Powershell | Interpreter::Pwsh => argv.extend(
                [
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                ]
                .map(String::from),
            ),
            Interpreter::Cmd => {
                if !cmd_safe(s.args) {
                    return Err(
                        "cmd scripts take no arguments with & | < > ^ % ! \" ( ) or line breaks"
                            .into(),
                    );
                }
                argv.extend(["/d", "/c"].map(String::from));
            }
            _ => return Err("interpreter not available on Windows".into()),
        }
        argv.push(file);
        argv.extend(s.args.iter().cloned());
        let mut cmdline = wide(&argv.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" "));
        let app = wide(&argv[0]);
        let dir = wide(&s.workdir.display().to_string());

        let token = match s.user {
            Some(u) => {
                let mut t: HANDLE = null_mut();
                if unsafe { WTSQueryUserToken(u.session, &mut t) } == 0 {
                    return Err(last("WTSQueryUserToken (is the user still signed in?)"));
                }
                Some(Owned(t))
            }
            None => None,
        };
        let env = env_block(token.as_ref().map(|t| t.0), &s.env)?;

        let job = Owned(unsafe { CreateJobObjectW(null(), null()) });
        if job.0.is_null() {
            return Err(last("CreateJobObjectW"));
        }
        let mut lim: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                &lim as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(last("SetInformationJobObject"));
        }

        let guard = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        let (out_r, out_w) = pipe()?;
        let (err_r, err_w) = pipe()?;
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = null_mut();
        si.hStdOutput = out_w.0;
        si.hStdError = err_w.0;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
        let ok = unsafe {
            match &token {
                Some(t) => CreateProcessAsUserW(
                    t.0,
                    app.as_ptr(),
                    cmdline.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    flags,
                    env.as_ptr() as *const c_void,
                    dir.as_ptr(),
                    &si,
                    &mut pi,
                ),
                None => CreateProcessW(
                    app.as_ptr(),
                    cmdline.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    flags,
                    env.as_ptr() as *const c_void,
                    dir.as_ptr(),
                    &si,
                    &mut pi,
                ),
            }
        };
        // The child holds its own copies now.
        drop(out_w);
        drop(err_w);
        drop(guard);
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(format!(
                "starting {}: {}",
                argv[0],
                io::Error::from_raw_os_error(code as i32)
            ));
        }
        let process = Owned(pi.hProcess);
        let thread = Owned(pi.hThread);
        if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 {
            let e = last("AssignProcessToJobObject");
            unsafe { TerminateJobObject(job.0, 1) };
            unsafe { windows_sys::Win32::System::Threading::TerminateProcess(process.0, 1) };
            return Err(e);
        }
        unsafe { ResumeThread(thread.0) };
        drop(thread);

        let out = read_into(
            unsafe { std::fs::File::from_raw_handle(std::mem::ManuallyDrop::new(out_r).0 as _) },
            s.output_limit,
        );
        let err = read_into(
            unsafe { std::fs::File::from_raw_handle(std::mem::ManuallyDrop::new(err_r).0 as _) },
            s.output_limit,
        );
        let deadline = Instant::now() + s.timeout;
        let mut timed_out = false;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let wait = left.min(Duration::from_millis(500)).as_millis() as u32;
            if unsafe { WaitForSingleObject(process.0, wait) } == WAIT_OBJECT_0 {
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                unsafe { TerminateJobObject(job.0, 1) };
                unsafe { WaitForSingleObject(process.0, 10_000) };
                break;
            }
        }
        let mut code: u32 = 0;
        let have = unsafe { GetExitCodeProcess(process.0, &mut code) } != 0;
        // Whatever the script left running is stopped with it (KILL_ON_JOB_CLOSE too).
        let (so, se) = collect(out, err, || unsafe {
            TerminateJobObject(job.0, 1);
        });
        drop(job);
        Ok(Outcome {
            exit_code: (have && !timed_out).then_some(code as i32),
            timed_out,
            stdout: so.unwrap_or_else(|| OutputCutter::new(s.output_limit)),
            stderr: se.unwrap_or_else(|| OutputCutter::new(s.output_limit)),
            error: None,
        })
    }

    pub(crate) fn token_sid(token: HANDLE) -> Option<String> {
        let mut need = 0u32;
        unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut need) };
        if need == 0 {
            return None;
        }
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        if unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut c_void,
                need,
                &mut need,
            )
        } == 0
        {
            return None;
        }
        let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut s: *mut u16 = null_mut();
        if unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut s) } == 0 {
            return None;
        }
        let mut n = 0;
        let sid = unsafe {
            while *s.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(s, n))
        };
        unsafe { LocalFree(s as *mut c_void) };
        Some(sid)
    }

    fn u16z(p: &[u16]) -> String {
        let n = p.iter().position(|c| *c == 0).unwrap_or(p.len());
        String::from_utf16_lossy(&p[..n])
    }

    /// Every session somebody is signed in to, also a locked, switched away or disconnected one:
    /// a restart ends their programs too (`crate::install_prompts`).
    pub fn signed_in_sessions() -> Vec<u32> {
        let mut info: *mut WTS_SESSION_INFOW = null_mut();
        let mut count = 0u32;
        if unsafe { WTSEnumerateSessionsW(null_mut(), 0, 1, &mut info, &mut count) } == 0 {
            return vec![];
        }
        let list = unsafe { std::slice::from_raw_parts(info, count as usize) };
        let out = list
            .iter()
            .filter(|s| {
                let mut t: HANDLE = null_mut();
                // No token: the services' session, or nobody signed in there.
                let person = unsafe { WTSQueryUserToken(s.SessionId, &mut t) } != 0;
                person.then(|| Owned(t)).is_some()
            })
            .map(|s| s.SessionId)
            .collect();
        unsafe { WTSFreeMemory(info as *mut c_void) };
        out
    }

    /// Active console and remote sessions with a person signed in.
    pub fn sessions() -> Vec<Session> {
        let mut out = vec![];
        let mut info: *mut WTS_SESSION_INFOW = null_mut();
        let mut count = 0u32;
        if unsafe { WTSEnumerateSessionsW(null_mut(), 0, 1, &mut info, &mut count) } == 0 {
            return out;
        }
        let list = unsafe { std::slice::from_raw_parts(info, count as usize) };
        for s in list.iter().filter(|s| s.State == WTSActive) {
            let mut t: HANDLE = null_mut();
            if unsafe { WTSQueryUserToken(s.SessionId, &mut t) } == 0 {
                continue;
            }
            let t = Owned(t);
            let Some(sid) = token_sid(t.0) else { continue };
            let mut p: *mut u16 = null_mut();
            let mut bytes = 0u32;
            if unsafe {
                WTSQuerySessionInformationW(
                    null_mut(),
                    s.SessionId,
                    WTSSessionInfo,
                    &mut p,
                    &mut bytes,
                )
            } == 0
                || (bytes as usize) < std::mem::size_of::<WTSINFOW>()
            {
                continue;
            }
            let wi = unsafe { &*(p as *const WTSINFOW) };
            let user = u16z(&wi.UserName);
            let domain = u16z(&wi.Domain);
            let logon = wi.LogonTime;
            unsafe { WTSFreeMemory(p as *mut c_void) };
            out.push(Session {
                key: format!("wts:{}:{sid}:{logon}", s.SessionId),
                user_id: sid,
                user_name: if domain.is_empty() {
                    user
                } else {
                    format!("{domain}\\{user}")
                },
                session: s.SessionId,
            });
        }
        unsafe { WTSFreeMemory(info as *mut c_void) };
        out
    }

    /// The desktop session `session` while `sid` is signed in to it (`crate::device_sso`).
    pub fn os_session(sid: &str, session: u32) -> io::Result<Option<crate::sys::OsSession>> {
        let mut t: HANDLE = null_mut();
        if unsafe { WTSQueryUserToken(session, &mut t) } == 0 {
            let e = io::Error::last_os_error();
            // No such file, no token (nobody signed in), no such session.
            return match e.raw_os_error() {
                Some(2 | 1008 | 7022) => Ok(None),
                _ => Err(e),
            };
        }
        let t = Owned(t);
        if token_sid(t.0).as_deref() != Some(sid) {
            return Ok(None);
        }
        let mut p: *mut u16 = null_mut();
        let mut bytes = 0u32;
        if unsafe {
            WTSQuerySessionInformationW(null_mut(), session, WTSSessionInfo, &mut p, &mut bytes)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if (bytes as usize) < std::mem::size_of::<WTSINFOW>() {
            unsafe { WTSFreeMemory(p as *mut c_void) };
            return Err(io::Error::other("short session information"));
        }
        let wi = unsafe { &*(p as *const WTSINFOW) };
        // File times: 100 ns.
        let secs = wi.CurrentTime.saturating_sub(wi.LogonTime).max(0) as u64 / 10_000_000;
        let out = crate::sys::OsSession {
            key: format!("wts:{session}:{sid}:{}", wi.LogonTime),
            active: wi.State == WTSActive,
            signed_in_secs_ago: secs,
        };
        unsafe { WTSFreeMemory(p as *mut c_void) };
        Ok(Some(out))
    }

    /// Let the user read the run folder (it is created for SYSTEM and Administrators only).
    /// Windows needs no traversable parents (every account may pass through folders), so user
    /// runs stay in the agent's own run folder.
    pub fn user_runs_root(state_runs: &Path) -> io::Result<PathBuf> {
        Ok(state_runs.to_path_buf())
    }

    pub fn hand_to(user: &Session, dir: &Path, _file: &Path) -> io::Result<()> {
        let o =
            std::process::Command::new(PathBuf::from(system_root()).join(r"System32\icacls.exe"))
                .arg(dir)
                .args(["/grant", &format!("*{}:(OI)(CI)RX", user.user_id), "/q"])
                .output()?;
        if o.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "icacls: {}",
                String::from_utf8_lossy(&o.stdout)
            )))
        }
    }
}

#[cfg(windows)]
pub(crate) use imp::token_sid;
pub use imp::{execute, hand_to, interpreter_path, sessions, user_runs_root};
#[cfg(windows)]
pub use imp::{os_session, signed_in_sessions};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_arguments_are_refused_rather_than_quoted() {
        assert!(cmd_safe(&["C:\\Temp\\x.log".into(), "-v".into()]));
        assert!(!cmd_safe(&["a & calc".into()]));
        assert!(!cmd_safe(&["%PATH%".into()]));
        assert!(!cmd_safe(&["\"quoted\"".into()]));
    }

    #[cfg(unix)]
    #[test]
    fn runs_cuts_output_and_stops_at_the_timeout() {
        let d = std::env::temp_dir().join(format!("mydm-exec-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("s.sh");
        std::fs::write(&f, "echo \"hi $1 $MYDM_RUN_ID\"; echo err >&2; i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxx; i=$((i+1)); done; exit 3\n").unwrap();
        let o = execute(&Spec {
            interpreter: Interpreter::Sh,
            file: &f,
            args: &["there".into()],
            env: vec![("MYDM_RUN_ID".into(), "r1".into())],
            user: None,
            workdir: &d,
            timeout: Duration::from_secs(30),
            output_limit: 1024,
        });
        assert!(o.error.is_none(), "{:?}", o.error);
        assert_eq!(o.exit_code, Some(3));
        assert!(!o.timed_out);
        let (out, cut, total) = o.stdout.finish();
        assert!(out.starts_with("hi there r1\n"));
        assert!(cut);
        assert!(total > 30_000);
        assert_eq!(o.stderr.finish().0, "err\n");

        std::fs::write(&f, "sleep 60 & sleep 60\n").unwrap();
        let t = Instant::now();
        let o = execute(&Spec {
            interpreter: Interpreter::Sh,
            file: &f,
            args: &[],
            env: vec![],
            user: None,
            workdir: &d,
            timeout: Duration::from_secs(2),
            output_limit: 1024,
        });
        assert!(o.timed_out);
        assert!(t.elapsed() < Duration::from_secs(20));
        let _ = std::fs::remove_dir_all(&d);
    }
}
