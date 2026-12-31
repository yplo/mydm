// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The operating system as plugins see it: files, commands and (on Windows) the registry. Plugins
//! never touch the OS directly, so their logic runs in unit tests against [`FakeSys`] on any
//! platform, and the real [`OsSys`] stays small.

use mdm_core::archive_app::Written;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// A registry value (subset the agent manages).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum RegValue {
    Dword(u32),
    Qword(u64),
    String(String),
    ExpandString(String),
    MultiString(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// What a program wrote, as text. Windows Installer and some other Windows programs write UTF-16
/// to a pipe; read as UTF-8 that is a NUL after every letter, which the server's database refuses.
fn said(bytes: &[u8]) -> String {
    let (pairs, rest) = bytes.as_chunks::<2>();
    let wide = pairs.iter().filter(|c| c[0] != 0 && c[1] == 0).count();
    if rest.is_empty() && wide * 2 > pairs.len() {
        let units: Vec<u16> = pairs.iter().map(|c| u16::from_le_bytes(*c)).collect();
        return String::from_utf16_lossy(&units).replace(['\0', '\u{feff}'], "");
    }
    String::from_utf8_lossy(bytes).replace('\0', "")
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
    pub fn text(&self) -> String {
        let s = format!(
            "{}{}",
            self.stdout.trim(),
            if self.stderr.trim().is_empty() {
                String::new()
            } else {
                format!(" {}", self.stderr.trim())
            }
        );
        s.chars().take(500).collect()
    }
}

/// A Windows local account (contract §40; [`crate::winaccounts`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalUser {
    pub name: String,
    pub full_name: Option<String>,
    /// The last part of its SID (500: the built-in Administrator).
    pub rid: u32,
    pub admin: bool,
    pub disabled: bool,
    pub never_expires: bool,
    pub cannot_change: bool,
    pub must_change: bool,
    pub microsoft: bool,
}

/// What to change about a Windows local account and its password; `None` leaves it as it is.
#[derive(Default)]
pub struct PasswordChange<'a> {
    pub password: Option<&'a str>,
    pub never_expires: Option<bool>,
    pub must_change: Option<bool>,
    pub unlock: bool,
    pub enabled: Option<bool>,
}

/// A Windows service or driver as the Service Control Manager reports it (contract §26).
/// Values are the wire strings of `mdm_core::services`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SvcInfo {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    /// `own_process`, `share_process`, `driver`, `file_system`, `unknown`.
    pub kind: String,
    /// `boot`, `system`, `automatic`, `automatic_delayed`, `manual`, `disabled`.
    pub startup: String,
    /// `running`, `stopped`, `start_pending`, `stop_pending`, `paused`, `unknown`.
    pub state: String,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub binary_path: Option<String>,
    #[serde(default)]
    pub sid_type: Option<String>,
    #[serde(default)]
    pub recovery: Option<mdm_core::services::Recovery>,
    /// The service object's DACL as SDDL (`D:…`).
    #[serde(default)]
    pub dacl: Option<String>,
    /// Services that depend on this one and are running.
    #[serde(default)]
    pub running_dependents: Vec<String>,
}

/// One change to a service. Each is a single SCM call, so a refusal names exactly what failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SvcChange {
    /// `disabled`, `manual`, `automatic`, `automatic_delayed`.
    Startup(String),
    SidType(String),
    Recovery(mdm_core::services::Recovery),
    Dacl(String),
    Start,
    Stop {
        dependents: bool,
    },
}

/// A Windows shortcut (`.lnk`) the agent makes (web apps, contract §28.4): `arguments` is one
/// string already quoted by the caller; `app_user_model_id` groups the window under its own
/// taskbar icon.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Shortcut {
    pub path: PathBuf,
    pub target: String,
    pub arguments: String,
    /// Empty: the target's own.
    pub icon: PathBuf,
    /// Empty: none.
    pub app_user_model_id: String,
    pub description: String,
    /// These two are left out of the records of apps that don't use them.
    #[serde(default, skip_serializing_if = "first_icon")]
    pub icon_index: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub working_dir: String,
}

fn first_icon(n: &u16) -> bool {
    *n == 0
}

/// One person's desktop session (`crate::device_sso`, contract §41).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsSession {
    /// Different for every OS sign-in.
    pub key: String,
    /// It has the screen (or its remote connection); false while another user does.
    pub active: bool,
    pub signed_in_secs_ago: u64,
}

/// The platform this agent was built for.
pub const fn this_platform() -> mdm_core::Platform {
    if cfg!(windows) {
        mdm_core::Platform::Windows
    } else if cfg!(target_os = "freebsd") {
        mdm_core::Platform::Freebsd
    } else {
        mdm_core::Platform::Linux
    }
}

/// What [`Sys::run_installer`] gives back: its output, the trace and the helper libraries.
pub type InstallerRun = (
    Output,
    Option<Vec<crate::install_trace::Traced>>,
    Vec<crate::install_trace::Traced>,
);

pub trait Sys: Send + Sync {
    fn platform(&self) -> mdm_core::Platform;
    /// This device itself, not a stand-in for tests: watchers start only here.
    fn is_real(&self) -> bool {
        false
    }
    /// When the OS last started (Unix seconds), to tell a reboot happened.
    fn boot_time(&self) -> Option<u64> {
        Some(sysinfo::System::boot_time())
    }
    /// Names this start of the computer: the same until it really restarts. Never the boot time,
    /// which moves when the clock is set. Windows overrides this with a key that lives only as
    /// long as the running kernel (so a fast startup, which finishes nothing, keeps it).
    fn boot_id(&self) -> Option<String> {
        let kernel = self
            .read_string(Path::new("/proc/sys/kernel/random/boot_id"))
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        kernel.or_else(|| self.boot_time().map(|t| t.to_string()))
    }
    /// Set the system clock (contract §33.3). Windows overrides this with `SetSystemTime`; on
    /// Unix systems `date` sets it (GNU `-s @secs`, BSD `-f %s secs`) and `hwclock` writes it to
    /// the hardware clock where there is one (FreeBSD's kernel does that itself).
    fn set_clock(&self, t: chrono::DateTime<chrono::Utc>) -> io::Result<()> {
        if self.platform() == mdm_core::Platform::Windows {
            return Err(io::Error::other(
                "setting the clock needs the Windows service",
            ));
        }
        let secs = t.timestamp().to_string();
        let at = format!("@{secs}");
        // FreeBSD's date takes the new time in a given format (`-f %s`) and the kernel writes
        // the hardware clock itself; GNU and BusyBox take `-s @secs`.
        let bsd = ["-u", "-f", "%s", secs.as_str()];
        let mut o = if self.platform() == mdm_core::Platform::Freebsd {
            self.run("date", &bsd)?
        } else {
            self.run("date", &["-u", "-s", &at])?
        };
        if !o.ok() && self.platform() != mdm_core::Platform::Freebsd {
            o = self.run("date", &bsd)?;
        }
        if !o.ok() {
            return Err(io::Error::other(format!("date: {}", o.text())));
        }
        if self.exists(Path::new("/sbin/hwclock")) || self.exists(Path::new("/usr/sbin/hwclock")) {
            // No --utc: hwclock keeps the hardware clock in UTC or local time as /etc/adjtime
            // says (local on PCs that dual-boot Windows), and UTC when that file is missing.
            let _ = self.run("hwclock", &["--systohc"]);
        }
        Ok(())
    }
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>>;
    /// Atomic replace; creates parent directories, which everyone may enter when `mode` lets
    /// everyone read the file.
    fn write(&self, path: &Path, data: &[u8], mode: u32) -> io::Result<()>;
    /// Opens a folder or file that only root may read for everyone; true when it did. Anything
    /// but exactly 0700 (folder) or 0600 (file) stays as it is, and so does a link.
    fn open_to_everyone(&self, _path: &Path) -> io::Result<bool> {
        Ok(false)
    }
    fn remove(&self, path: &Path) -> io::Result<()>;
    /// Names of the files directly in `dir`; empty when it doesn't exist.
    fn list_dir(&self, dir: &Path) -> io::Result<Vec<String>>;
    fn exists(&self, path: &Path) -> bool {
        matches!(self.read(path), Ok(Some(_)))
    }
    /// Waits for something another program is still doing. Tests don't wait.
    fn pause(&self, time: std::time::Duration) {
        std::thread::sleep(time);
    }
    fn run(&self, program: &str, args: &[&str]) -> io::Result<Output>;
    /// Run a command that may leave a daemon behind (an rc.d `start`): its output goes through a
    /// temporary file instead of pipes, so a daemon that keeps the descriptors it inherited
    /// (FreeBSD's `ftpd -D` does) can't hold the call open. Tests see a plain `run`.
    fn run_spawning(&self, program: &str, args: &[&str]) -> io::Result<Output> {
        self.run(program, args)
    }
    /// Run with `input` on standard input: how secrets (passwords) reach a tool, never as an
    /// argument, which other users could read from the process list.
    fn run_input(&self, program: &str, args: &[&str], input: &[u8]) -> io::Result<Output>;
    /// Runs an app's installer and says which programs it wrote (crate::install_trace); `None`
    /// where that can't be told. The install itself never depends on the trace. The last value
    /// holds the helper libraries it unpacked (crate::install_trace::Helpers).
    fn run_installer(&self, program: &str, args: &[&str]) -> io::Result<InstallerRun> {
        self.run(program, args).map(|o| (o, None, vec![]))
    }
    /// Run with extra environment variables: for tools that take secrets only from the
    /// environment (systemd-cryptenroll's `PASSWORD`, `NEWPASSWORD`, `NEWPIN`). The variables are
    /// readable only by the same user (root) and are never on the command line.
    fn run_env(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> io::Result<Output> {
        let _ = (program, args, env);
        Err(io::Error::new(io::ErrorKind::Unsupported, "run_env"))
    }
    /// How this computer starts (crate::network_boot).
    fn firmware(&self) -> mdm_core::network_boot::Firmware {
        mdm_core::network_boot::Firmware::Unknown
    }
    /// The value of one of UEFI's own variables (`BootOrder`), without its attributes.
    fn efi_var(&self, _name: &str) -> io::Result<Option<Vec<u8>>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Sets a UEFI variable, or removes it with `None`.
    fn set_efi_var(&self, _name: &str, _value: Option<&[u8]>) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Whether only administrators can change a program, the folders above it and its uninstall
    /// entry (crate::uninstall_guard); the error is written for the admin.
    fn admins_only(&self, _program: &str, _entry: &str) -> Result<(), String> {
        Err("this can only be checked on Windows".into())
    }
    /// Whether only administrators can change a program and every folder above it
    /// (crate::uninstall_guard::path_check); for programs that start as administrator.
    fn path_admins_only(&self, _program: &str) -> Result<(), String> {
        Err("this can only be checked on Windows".into())
    }
    /// Start `program` as the account `user_sid` on the desktop of `session` with an
    /// administrator token, fewer privileges, no child programs, no arguments and a short
    /// environment (crate::elevate::start_as_admin; docs/design/app-elevation.md). Only
    /// crate::app_elevation calls it, after every check held.
    fn start_elevated_app(
        &self,
        _user_sid: &str,
        _session: u32,
        _program: &str,
    ) -> io::Result<u32> {
        Err(io::Error::other("only on Windows"))
    }
    /// Start a program's uninstaller directly and wait until it ended and `gone` says its entry is
    /// away, or its time is up; everything it started ends with it (crate::uninstall_guard).
    fn run_uninstaller(
        &self,
        _program: &str,
        _args: &[String],
        _gone: &dyn Fn() -> bool,
    ) -> io::Result<crate::uninstall_guard::Ended> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "Windows only"))
    }
    /// `key` like `HKLM\SOFTWARE\Policies\…`.
    fn reg_get(&self, key: &str, name: &str) -> io::Result<Option<RegValue>>;
    /// The names of a key's values; none when the key doesn't exist (or off Windows).
    fn reg_values(&self, _key: &str) -> io::Result<Vec<String>> {
        Ok(vec![])
    }
    fn reg_set(&self, key: &str, name: &str, value: &RegValue) -> io::Result<()>;
    fn reg_delete(&self, key: &str, name: &str) -> io::Result<()>;
    /// Whether a registry key exists (compliance checks on a key without a value).
    fn reg_key_exists(&self, _key: &str) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no registry on this platform",
        ))
    }

    /// Names of a registry key's subkeys.
    fn reg_subkeys(&self, _key: &str) -> io::Result<Vec<String>> {
        Ok(vec![])
    }

    /// Delete a registry key with its values (only keys the agent made).
    fn reg_delete_key(&self, _key: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no registry on this platform",
        ))
    }
    /// Write a Windows shortcut, replacing one at the same path.
    fn write_shortcut(&self, _s: &Shortcut) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "shortcuts are Windows only",
        ))
    }

    /// Check the package's hash and unpack it into `dest`, which it makes
    /// ([`crate::archive::unpack`]); nothing else reads or writes the package in between.
    fn unpack(
        &self,
        _from: &crate::archive::Package,
        _dest: &Path,
    ) -> Result<Vec<Written>, String> {
        Err("this device can't unpack archives".into())
    }
    /// Rename a file or folder. Windows does this even while a program runs from it, so success
    /// says nothing about that: ask [`Sys::runs_from`].
    fn move_path(&self, _from: &Path, _to: &Path) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Whether a program or library in the folder is running or loaded, or a file in it is held
    /// open so that nobody may write it.
    fn runs_from(&self, _dir: &Path) -> bool {
        false
    }
    /// Delete a folder with everything in it; a link in it goes, never what it points to.
    fn remove_tree(&self, _dir: &Path) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn hard_link(&self, _file: &Path, _link: &Path) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Make (or point elsewhere) a folder link, a junction on Windows.
    fn set_dir_link(&self, _link: &Path, _target: &Path) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Where a folder link points; `None` when there is none.
    fn dir_link(&self, _link: &Path) -> Option<PathBuf> {
        None
    }
    /// Remove a folder link, never what it points to.
    fn remove_dir_link(&self, _link: &Path) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// A file's size and time of its last change, to tell whether it needs a closer look.
    fn stamp(&self, _file: &Path) -> Option<(u64, i64)> {
        None
    }
    fn sha256_file(&self, _file: &Path) -> io::Result<String> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// A file people can write, for a service that may read everything: only a regular file of at
    /// most `max` bytes that is really below `root`, whatever links lie on the way.
    fn read_bounded(&self, _root: &Path, file: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
        match self.read(file)? {
            Some(b) if b.len() as u64 > max => Err(io::ErrorKind::InvalidData.into()),
            b => Ok(b),
        }
    }

    fn read_string(&self, path: &Path) -> io::Result<Option<String>> {
        Ok(self
            .read(path)?
            .map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    /// Names of the directories directly in `dir`; empty when it doesn't exist.
    fn list_subdirs(&self, _dir: &Path) -> io::Result<Vec<String>> {
        Ok(vec![])
    }
    /// Whether anything (file, directory, socket) is at `path`, without reading it.
    /// Whether the device runs on battery now (`None`: no battery, or not known); Linux reads
    /// `/sys/class/power_supply` through the file calls instead (crate::schedule).
    fn on_battery(&self) -> Option<bool> {
        None
    }
    /// Windows: charge of the battery in percent (`None`: no battery, or not known). Linux reads
    /// `/sys/class/power_supply` instead (crate::install_prompts).
    fn battery_percent(&self) -> Option<u32> {
        None
    }
    /// Windows: the sessions somebody is signed in to, also locked, switched away or remote ones.
    fn desktop_sessions(&self) -> Vec<u32> {
        vec![]
    }
    fn path_exists(&self, path: &Path) -> bool {
        self.exists(path)
    }
    /// The hypervisors' signatures in the processor's leaves from 0x40000000 (x86 only).
    fn hypervisor_signatures(&self) -> Vec<String> {
        vec![]
    }
    /// Named pipes that exist now (Windows `\\.\pipe\`); empty elsewhere.
    fn named_pipes(&self) -> Vec<String> {
        vec![]
    }
    /// One read-only `GET` from a local HTTP API (the Docker Engine API) on a Unix socket path or
    /// a Windows named pipe (`\\.\pipe\name`). `Ok(None)` when nothing listens there. Callers
    /// use it only on an endpoint whose server already runs: connecting to a systemd-activated
    /// socket would start its service.
    fn local_get(&self, _endpoint: &str, _path: &str) -> io::Result<Option<String>> {
        Ok(None)
    }
    /// A request that changes something through a local HTTP API (a container engine's), with a
    /// JSON body: the status and the body whatever the status, `Ok(None)` when nothing listens.
    /// Only for an action a signed setting asks for.
    fn local_request(
        &self,
        _endpoint: &str,
        _method: &'static str,
        _path: &str,
        _body: Option<&[u8]>,
        _timeout: std::time::Duration,
    ) -> io::Result<Option<(u16, String)>> {
        Ok(None)
    }
    /// Windows: the program a pending administrator prompt is for (its `consent.exe` is process
    /// `consent_pid`), read from Windows: program path, then arguments
    /// ([`crate::elevate::prompt_program`]).
    fn prompt_program(&self, _consent_pid: u32) -> io::Result<Vec<String>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
    /// Windows: whether `password` is the local or domain account's password (`LogonUserW`, a
    /// network logon, so no session or profile is made). `account` is `DOMAIN\user` or `user`.
    /// Ok(false) for a wrong password and for one Windows won't accept now (expired, locked).
    fn logon_check(&self, _account: &str, _password: &str) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
    /// Windows: start `argv` as the account `user_sid`, elevated, on the desktop of `session`,
    /// without a password ([`crate::elevate::start_elevated`]). Returns the process id.
    fn start_elevated(
        &self,
        _user_sid: &str,
        _session: u32,
        _argv: &[String],
        _cwd: Option<&str>,
    ) -> io::Result<u32> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
    /// Windows: the accounts kept on this PC.
    fn local_users(&self) -> io::Result<Vec<LocalUser>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
    /// Windows: change a local account's password and its marks.
    fn change_local_password(&self, _name: &str, _c: &PasswordChange<'_>) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
    /// Windows: whether an account of that name has a session, connected or not.
    fn local_signed_in(&self, _name: &str) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
    /// The desktop session of `user_id` (SID in the Windows session `session`, or `uid:<n>`).
    /// `None`: that person isn't signed in there. An error says nothing either way.
    fn os_session(&self, _user_id: &str, _session: Option<u32>) -> io::Result<Option<OsSession>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "not on this platform",
        ))
    }
    /// Windows: the domain this PC is a member of ([`crate::host_name`]).
    fn joined_domain(&self) -> io::Result<Option<String>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
    /// Windows: the computer name used from the next start on ([`crate::host_name`]).
    fn set_computer_name(&self, _name: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
    /// Windows 10 and later: every device, connected or not ([`crate::pnp_nodes`]).
    fn pnp_nodes(&self) -> io::Result<Vec<crate::pnp_nodes::PnpNode>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Windows: one service or driver (`None`: not installed) ([`crate::winsvc`]).
    fn svc_query(&self, _name: &str) -> io::Result<Option<SvcInfo>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
    /// Windows: every service and driver, without DACLs and recovery (inventory).
    fn svc_list(&self) -> io::Result<Vec<SvcInfo>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
    /// Windows: change one thing about a service. `PermissionDenied` when Windows refuses
    /// (protected services refuse even SYSTEM).
    fn svc_change(&self, _name: &str, _change: &SvcChange) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only on Windows",
        ))
    }
}

/// A `run_env` call FakeSys recorded: the command line and its environment.
pub type EnvRun = (String, Vec<(String, String)>);

/// The real OS. `root` prefixes every file path (normally `/`), so a lab run can be pointed at a
/// scratch directory.
pub struct OsSys {
    pub root: PathBuf,
}

impl OsSys {
    pub fn new() -> Self {
        let root = std::env::var_os("MDM_AGENT_ROOT")
            .filter(|r| !r.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        OsSys { root }
    }
    fn at(&self, p: &Path) -> PathBuf {
        if self.root == Path::new("/") || !p.has_root() {
            return p.to_path_buf();
        }
        self.root.join(p.strip_prefix("/").unwrap_or(p))
    }
}

/// A program the agent runs, with an ordinary umask instead of the service's.
fn command(program: &str) -> std::process::Command {
    #[allow(unused_mut)]
    let mut c = std::process::Command::new(program);
    #[cfg(unix)]
    crate::public_files::ordinary_umask(&mut c);
    c
}

impl Default for OsSys {
    fn default() -> Self {
        Self::new()
    }
}

impl Sys for OsSys {
    fn is_real(&self) -> bool {
        true
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    fn hypervisor_signatures(&self) -> Vec<String> {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::__cpuid;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::__cpuid;
        // A safe function in newer compilers, an unsafe one in older.
        #[allow(unused_unsafe)]
        // SAFETY: every processor that runs a supported Windows or Linux has CPUID.
        let leaf = |n: u32| unsafe { __cpuid(n) };
        // Leaf 1, ECX bit 31: there is a hypervisor, so the leaves below mean something.
        if leaf(1).ecx & (1 << 31) == 0 {
            return vec![];
        }
        // One that also offers Hyper-V's interface has its own leaves 0x100 further on.
        [0x4000_0000u32, 0x4000_0100]
            .iter()
            .map(|&n| {
                let l = leaf(n);
                let b: Vec<u8> = [l.ebx, l.ecx, l.edx]
                    .iter()
                    .flat_map(|r| r.to_le_bytes())
                    .collect();
                String::from_utf8_lossy(&b)
                    .trim_end_matches('\0')
                    .to_string()
            })
            .collect()
    }
    #[cfg(windows)]
    fn desktop_sessions(&self) -> Vec<u32> {
        crate::script_exec::signed_in_sessions()
    }
    #[cfg(windows)]
    fn boot_id(&self) -> Option<String> {
        crate::store_restart::windows_boot_id()
    }
    #[cfg(windows)]
    fn battery_percent(&self) -> Option<u32> {
        use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
        let mut s: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: a plain out-parameter of the right size.
        let ok = unsafe { GetSystemPowerStatus(&mut s) } != 0;
        // 255: unknown, which also covers a PC without a battery.
        (ok && s.BatteryLifePercent <= 100).then_some(u32::from(s.BatteryLifePercent))
    }
    #[cfg(windows)]
    fn on_battery(&self) -> Option<bool> {
        use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
        let mut s: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: a plain out-parameter of the right size.
        if unsafe { GetSystemPowerStatus(&mut s) } == 0
            || s.BatteryFlag == 128
            || s.BatteryFlag == 255
        {
            return None;
        }
        match s.ACLineStatus {
            0 => Some(true),
            1 => Some(false),
            _ => None,
        }
    }
    #[cfg(windows)]
    fn set_clock(&self, t: chrono::DateTime<chrono::Utc>) -> io::Result<()> {
        use chrono::{Datelike, Timelike};
        use windows_sys::Win32::Foundation::SYSTEMTIME;
        let st = SYSTEMTIME {
            wYear: t.year() as u16,
            wMonth: t.month() as u16,
            wDayOfWeek: t.weekday().num_days_from_sunday() as u16,
            wDay: t.day() as u16,
            wHour: t.hour() as u16,
            wMinute: t.minute() as u16,
            wSecond: t.second() as u16,
            wMilliseconds: (t.timestamp_subsec_millis().min(999)) as u16,
        };
        // SetSystemTime enables SE_SYSTEMTIME_NAME itself; the service (LocalSystem) holds it.
        let ok = unsafe { windows_sys::Win32::System::SystemInformation::SetSystemTime(&st) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(windows)]
    fn os_session(&self, user_id: &str, session: Option<u32>) -> io::Result<Option<OsSession>> {
        match session {
            Some(s) => crate::script_exec::os_session(user_id, s),
            None => Ok(None),
        }
    }
    #[cfg(target_os = "linux")]
    fn os_session(&self, user_id: &str, _session: Option<u32>) -> io::Result<Option<OsSession>> {
        crate::device_sso::linux_os_session(self, user_id)
    }
    #[cfg(windows)]
    fn prompt_program(&self, consent_pid: u32) -> io::Result<Vec<String>> {
        crate::elevate::prompt_program(consent_pid)
    }
    #[cfg(windows)]
    fn logon_check(&self, account: &str, password: &str) -> io::Result<bool> {
        logon_check(account, password)
    }
    #[cfg(windows)]
    fn start_elevated(
        &self,
        user_sid: &str,
        session: u32,
        argv: &[String],
        cwd: Option<&str>,
    ) -> io::Result<u32> {
        crate::elevate::start_elevated(user_sid, session, argv, cwd)
    }
    #[cfg(windows)]
    fn local_users(&self) -> io::Result<Vec<LocalUser>> {
        crate::winaccounts::list()
    }
    #[cfg(windows)]
    fn change_local_password(&self, name: &str, c: &PasswordChange<'_>) -> io::Result<()> {
        crate::winaccounts::change(name, c)
    }
    #[cfg(windows)]
    fn local_signed_in(&self, name: &str) -> io::Result<bool> {
        crate::winaccounts::signed_in(name)
    }
    #[cfg(windows)]
    fn joined_domain(&self) -> io::Result<Option<String>> {
        crate::host_name::joined_domain()
    }
    #[cfg(windows)]
    fn set_computer_name(&self, name: &str) -> io::Result<()> {
        crate::host_name::set_computer_name(name)
    }
    fn pnp_nodes(&self) -> io::Result<Vec<crate::pnp_nodes::PnpNode>> {
        crate::pnp_nodes::read()
    }
    #[cfg(windows)]
    fn svc_query(&self, name: &str) -> io::Result<Option<SvcInfo>> {
        crate::winsvc::query(name)
    }
    #[cfg(windows)]
    fn svc_list(&self) -> io::Result<Vec<SvcInfo>> {
        crate::winsvc::list()
    }
    #[cfg(windows)]
    fn svc_change(&self, name: &str, change: &SvcChange) -> io::Result<()> {
        crate::winsvc::change(name, change)
    }
    #[cfg(windows)]
    fn firmware(&self) -> mdm_core::network_boot::Firmware {
        crate::network_boot::os::firmware()
    }
    #[cfg(windows)]
    fn efi_var(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        crate::network_boot::os::get(name)
    }
    #[cfg(windows)]
    fn set_efi_var(&self, name: &str, value: Option<&[u8]>) -> io::Result<()> {
        crate::network_boot::os::set(name, value)
    }
    #[cfg(target_os = "linux")]
    fn firmware(&self) -> mdm_core::network_boot::Firmware {
        crate::network_boot::os::firmware(&self.at(Path::new("/sys/firmware/efi")))
    }
    #[cfg(target_os = "linux")]
    fn efi_var(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        crate::network_boot::os::get(&self.at(Path::new("/sys/firmware/efi")), name)
    }
    #[cfg(target_os = "linux")]
    fn set_efi_var(&self, name: &str, value: Option<&[u8]>) -> io::Result<()> {
        crate::network_boot::os::set(&self.at(Path::new("/sys/firmware/efi")), name, value)
    }
    fn platform(&self) -> mdm_core::Platform {
        this_platform()
    }
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(self.at(path)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn read_bounded(&self, root: &Path, file: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
        use std::io::Read;
        let real = match std::fs::canonicalize(self.at(file)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            r => r?,
        };
        if !real.starts_with(std::fs::canonicalize(self.at(root))?) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut o = std::fs::OpenOptions::new();
        o.read(true);
        // A named pipe would keep the service waiting for a writer.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            const O_NONBLOCK: i32 = if cfg!(target_os = "freebsd") {
                0x4
            } else {
                0o4000
            };
            o.custom_flags(O_NONBLOCK);
        }
        let f = o.open(&real)?;
        // A folder on the way can have been swapped for a link since: ask what was opened.
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            if std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))? != real {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        if !f.metadata()?.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut b = vec![];
        f.take(max + 1).read_to_end(&mut b)?;
        if b.len() as u64 > max {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(b))
    }
    fn unpack(&self, from: &crate::archive::Package, dest: &Path) -> Result<Vec<Written>, String> {
        crate::archive::unpack(from, &self.at(dest))
    }
    fn move_path(&self, from: &Path, to: &Path) -> io::Result<()> {
        let to = self.at(to);
        if let Some(d) = to.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::rename(self.at(from), to)
    }
    #[cfg(windows)]
    fn runs_from(&self, dir: &Path) -> bool {
        crate::archive::runs_from(&self.at(dir))
    }
    fn remove_tree(&self, dir: &Path) -> io::Result<()> {
        match std::fs::remove_dir_all(self.at(dir)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }
    fn hard_link(&self, file: &Path, link: &Path) -> io::Result<()> {
        std::fs::hard_link(self.at(file), self.at(link))
    }
    fn set_dir_link(&self, link: &Path, target: &Path) -> io::Result<()> {
        crate::archive::set_dir_link(&self.at(link), &self.at(target))
    }
    fn dir_link(&self, link: &Path) -> Option<PathBuf> {
        std::fs::read_link(self.at(link)).ok()
    }
    fn remove_dir_link(&self, link: &Path) -> io::Result<()> {
        crate::archive::remove_dir_link(&self.at(link))
    }
    fn stamp(&self, file: &Path) -> Option<(u64, i64)> {
        let m = std::fs::metadata(self.at(file)).ok()?;
        let t = m.modified().ok()?;
        let t = t.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some((m.len(), i64::try_from(t.as_micros()).ok()?))
    }
    fn sha256_file(&self, file: &Path) -> io::Result<String> {
        crate::archive::sha256(&mut std::fs::File::open(self.at(file))?)
    }
    fn write(&self, path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
        let p = self.at(path);
        if let Some(d) = p.parent() {
            crate::public_files::make_dirs(d, mode & 0o004 != 0)?;
        }
        let tmp = p.with_extension("mdm-tmp");
        std::fs::write(&tmp, data)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        }
        let _ = mode;
        std::fs::rename(&tmp, &p)
    }
    #[cfg(unix)]
    fn open_to_everyone(&self, path: &Path) -> io::Result<bool> {
        use std::os::unix::fs::PermissionsExt;
        let p = self.at(path);
        let m = match std::fs::symlink_metadata(&p) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            r => r?,
        };
        let mode = match (m.permissions().mode() & 0o7777, m.is_dir(), m.is_file()) {
            (0o700, true, _) => 0o755,
            (0o600, _, true) => 0o644,
            _ => return Ok(false),
        };
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode))?;
        Ok(true)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        match std::fs::remove_file(self.at(path)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }
    fn list_dir(&self, dir: &Path) -> io::Result<Vec<String>> {
        let entries = match std::fs::read_dir(self.at(dir)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            r => r?,
        };
        let mut out = vec![];
        for e in entries {
            let e = e?;
            if e.file_type()?.is_file() {
                out.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        out.sort();
        Ok(out)
    }
    fn run(&self, program: &str, args: &[&str]) -> io::Result<Output> {
        let o = command(program).args(args).output()?;
        Ok(Output {
            code: o.status.code().unwrap_or(-1),
            stdout: said(&o.stdout),
            stderr: said(&o.stderr),
        })
    }
    #[cfg(windows)]
    fn run_installer(&self, program: &str, args: &[&str]) -> io::Result<InstallerRun> {
        let (out, trace, helpers) = crate::install_trace::run(program, args);
        let o = out?;
        let trace = match trace {
            Ok(t) => Some(t),
            Err(e) => {
                tracing::warn!(error = %e, "install not traced");
                None
            }
        };
        Ok((
            Output {
                code: o.status.code().unwrap_or(-1),
                stdout: said(&o.stdout),
                stderr: said(&o.stderr),
            },
            trace,
            helpers,
        ))
    }
    #[cfg(windows)]
    fn admins_only(&self, program: &str, entry: &str) -> Result<(), String> {
        crate::uninstall_guard::check(program, entry)
    }
    #[cfg(windows)]
    fn path_admins_only(&self, program: &str) -> Result<(), String> {
        crate::uninstall_guard::path_check(program)
    }
    #[cfg(windows)]
    fn start_elevated_app(&self, user_sid: &str, session: u32, program: &str) -> io::Result<u32> {
        crate::elevate::start_as_admin(user_sid, session, program)
    }
    #[cfg(windows)]
    fn run_uninstaller(
        &self,
        program: &str,
        args: &[String],
        gone: &dyn Fn() -> bool,
    ) -> io::Result<crate::uninstall_guard::Ended> {
        crate::uninstall_guard::run(program, args, gone)
    }
    fn run_spawning(&self, program: &str, args: &[&str]) -> io::Result<Output> {
        use std::io::{Read, Seek};
        // An unnamed file: created, opened and removed at once, so nothing is left behind.
        let path = std::env::temp_dir().join(format!("mydm-run-{}", uuid::Uuid::new_v4()));
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        let _ = std::fs::remove_file(&path);
        let status = command(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(f.try_clone()?)
            .stderr(f.try_clone()?)
            .status()?;
        let mut out = String::new();
        f.seek(std::io::SeekFrom::Start(0))?;
        f.take(64 * 1024).read_to_string(&mut out).ok();
        Ok(Output {
            code: status.code().unwrap_or(-1),
            stdout: out,
            stderr: String::new(),
        })
    }
    fn run_env(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> io::Result<Output> {
        let o = command(program)
            .args(args)
            .envs(env.iter().copied())
            .stdin(std::process::Stdio::null())
            .output()?;
        Ok(Output {
            code: o.status.code().unwrap_or(-1),
            stdout: said(&o.stdout),
            stderr: said(&o.stderr),
        })
    }
    fn run_input(&self, program: &str, args: &[&str], input: &[u8]) -> io::Result<Output> {
        use std::io::Write;
        use std::process::Stdio;
        let mut child = command(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input)?;
        }
        let o = child.wait_with_output()?;
        Ok(Output {
            code: o.status.code().unwrap_or(-1),
            stdout: said(&o.stdout),
            stderr: said(&o.stderr),
        })
    }
    fn list_subdirs(&self, dir: &Path) -> io::Result<Vec<String>> {
        let entries = match std::fs::read_dir(self.at(dir)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            r => r?,
        };
        let mut out = vec![];
        for e in entries.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                out.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        out.sort();
        Ok(out)
    }
    fn path_exists(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(self.at(path)).is_ok()
    }
    #[cfg(windows)]
    fn named_pipes(&self) -> Vec<String> {
        let mut out: Vec<String> = std::fs::read_dir(r"\\.\pipe\")
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    }
    fn local_get(&self, endpoint: &str, path: &str) -> io::Result<Option<String>> {
        let endpoint = if cfg!(windows) {
            PathBuf::from(endpoint)
        } else {
            self.at(Path::new(endpoint))
        };
        local_http::get(endpoint, path.to_string())
    }
    fn local_request(
        &self,
        endpoint: &str,
        method: &'static str,
        path: &str,
        body: Option<&[u8]>,
        timeout: std::time::Duration,
    ) -> io::Result<Option<(u16, String)>> {
        let endpoint = if cfg!(windows) {
            PathBuf::from(endpoint)
        } else {
            self.at(Path::new(endpoint))
        };
        Ok(local_http::request(
            endpoint,
            method,
            path.to_string(),
            body.map(<[u8]>::to_vec),
            timeout,
        )?
        .map(|(s, b)| (s, String::from_utf8_lossy(&b).into_owned())))
    }
    #[cfg(windows)]
    fn reg_get(&self, key: &str, name: &str) -> io::Result<Option<RegValue>> {
        winreg_impl::get(key, name)
    }
    #[cfg(windows)]
    fn reg_set(&self, key: &str, name: &str, value: &RegValue) -> io::Result<()> {
        winreg_impl::set(key, name, value)
    }
    #[cfg(windows)]
    fn reg_delete(&self, key: &str, name: &str) -> io::Result<()> {
        winreg_impl::delete(key, name)
    }
    #[cfg(windows)]
    fn reg_values(&self, key: &str) -> io::Result<Vec<String>> {
        winreg_impl::values(key)
    }
    #[cfg(windows)]
    fn reg_key_exists(&self, key: &str) -> io::Result<bool> {
        winreg_impl::key_exists(key)
    }
    #[cfg(windows)]
    fn reg_subkeys(&self, key: &str) -> io::Result<Vec<String>> {
        winreg_impl::subkeys(key)
    }
    #[cfg(windows)]
    fn reg_delete_key(&self, key: &str) -> io::Result<()> {
        winreg_impl::delete_key(key)
    }
    #[cfg(windows)]
    fn write_shortcut(&self, s: &Shortcut) -> io::Result<()> {
        crate::shortcut::write(s)
    }
    #[cfg(not(windows))]
    fn reg_get(&self, _: &str, _: &str) -> io::Result<Option<RegValue>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no registry on this platform",
        ))
    }
    #[cfg(not(windows))]
    fn reg_set(&self, _: &str, _: &str, _: &RegValue) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no registry on this platform",
        ))
    }
    #[cfg(not(windows))]
    fn reg_delete(&self, _: &str, _: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no registry on this platform",
        ))
    }
}

#[cfg(windows)]
mod winreg_impl {
    use super::RegValue;
    use std::io;
    use winreg::enums::*;
    use winreg::{RegKey, RegValue as Raw};

    fn split(key: &str) -> io::Result<(RegKey, &str)> {
        let (hive, path) = key.split_once('\\').unwrap_or((key, ""));
        let h = match hive.to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
            "HKU" | "HKEY_USERS" => HKEY_USERS,
            "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown hive {hive}"),
                ))
            }
        };
        Ok((RegKey::predef(h), path))
    }

    pub fn get(key: &str, name: &str) -> io::Result<Option<RegValue>> {
        let (hive, path) = split(key)?;
        let k = match hive.open_subkey_with_flags(path, KEY_READ) {
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let raw: Raw = match k.get_raw_value(name) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(Some(match raw.vtype {
            REG_DWORD => RegValue::Dword(k.get_value(name)?),
            REG_QWORD => RegValue::Qword(k.get_value(name)?),
            REG_EXPAND_SZ => RegValue::ExpandString(k.get_value(name)?),
            REG_MULTI_SZ => RegValue::MultiString(k.get_value(name)?),
            _ => RegValue::String(k.get_value(name).unwrap_or_default()),
        }))
    }

    pub fn set(key: &str, name: &str, value: &RegValue) -> io::Result<()> {
        let (hive, path) = split(key)?;
        let (k, _) = hive.create_subkey(path)?;
        match value {
            RegValue::Dword(v) => k.set_value(name, v),
            RegValue::Qword(v) => k.set_value(name, v),
            RegValue::String(v) => k.set_value(name, v),
            RegValue::ExpandString(v) => {
                use winreg::types::ToRegValue;
                let mut raw = v.to_reg_value();
                raw.vtype = REG_EXPAND_SZ;
                k.set_raw_value(name, &raw)
            }
            RegValue::MultiString(v) => k.set_value(name, v),
        }
    }

    pub fn values(key: &str) -> io::Result<Vec<String>> {
        let (hive, path) = split(key)?;
        match hive.open_subkey_with_flags(path, KEY_READ) {
            Ok(k) => k.enum_values().map(|v| v.map(|(name, _)| name)).collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e),
        }
    }

    pub fn subkeys(key: &str) -> io::Result<Vec<String>> {
        let (hive, path) = split(key)?;
        match hive.open_subkey_with_flags(path, KEY_READ) {
            Ok(k) => k.enum_keys().collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e),
        }
    }

    pub fn key_exists(key: &str) -> io::Result<bool> {
        let (hive, path) = split(key)?;
        match hive.open_subkey_with_flags(path, KEY_READ) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub fn delete_key(key: &str) -> io::Result<()> {
        let (hive, path) = split(key)?;
        match hive.delete_subkey_all(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }

    pub fn delete(key: &str, name: &str) -> io::Result<()> {
        let (hive, path) = split(key)?;
        match hive.open_subkey_with_flags(path, KEY_SET_VALUE) {
            Ok(k) => match k.delete_value(name) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                r => r,
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// A change a fake command makes.
pub type FakeHook = Box<dyn Fn(&FakeSys) + Send + Sync>;

/// In-memory OS for tests: files and registry in maps, commands recorded and answered from a
/// script.
pub struct FakeSys {
    pub platform: mdm_core::Platform,
    pub boot: Mutex<Option<u64>>,
    pub files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
    pub registry: Mutex<BTreeMap<(String, String), RegValue>>,
    pub commands: Mutex<Vec<String>>,
    /// Command prefix → (exit code, stdout).
    pub answers: Mutex<Vec<(String, i32, String)>>,
    /// Standard input given to `run_input`, by command line.
    pub inputs: Mutex<Vec<(String, Vec<u8>)>>,
    /// Environment given to `run_env`, by command line.
    pub envs: Mutex<Vec<EnvRun>>,
    /// Command prefix -> file the command creates (an installer adding a shortcut).
    pub effects: Mutex<Vec<(String, PathBuf)>>,
    /// Command prefix -> what running it changes ([`FakeSys::on`]).
    pub hooks: Mutex<Vec<(String, FakeHook)>>,
    /// Named pipes that exist.
    pub pipes: Mutex<Vec<String>>,
    /// (endpoint, path) -> body of a local HTTP API answer.
    pub apis: Mutex<BTreeMap<(String, String), String>>,
    /// `consent.exe` process id -> the program its prompt is for.
    pub prompts: Mutex<BTreeMap<u32, Vec<String>>>,
    /// Programs started elevated: (user SID, session, argv).
    pub elevated: Mutex<Vec<(String, u32, Vec<String>)>>,
    /// Windows services by lower-case name.
    pub services: Mutex<BTreeMap<String, SvcInfo>>,
    /// Services whose configuration Windows refuses to change (protected services).
    pub protected_services: Mutex<Vec<String>>,
    /// Windows local accounts; a password set on one is the file `/fake/logon/<account>`.
    pub users: Mutex<Vec<LocalUser>>,
    /// Windows local accounts with a session.
    pub signed_in: Mutex<Vec<String>>,
    /// Desktop sessions by user ID.
    pub os_sessions: Mutex<BTreeMap<String, OsSession>>,
    /// Windows: sessions somebody is signed in to.
    pub desktops: Mutex<Vec<u32>>,
    /// Windows: the battery's charge in percent.
    pub charge: Mutex<Option<u32>>,
    /// Folders and files only root may read ([`Sys::open_to_everyone`] opens them).
    pub closed: Mutex<std::collections::BTreeSet<PathBuf>>,
    /// Folder links and where they point.
    pub dir_links: Mutex<BTreeMap<PathBuf, PathBuf>>,
    /// Folders a program runs from: they can't be renamed or deleted.
    pub busy: Mutex<Vec<PathBuf>>,
    /// The Windows domain the PC is in, and the computer name set for the next start.
    pub domain: Mutex<Option<String>>,
    pub computer_name: Mutex<Option<String>>,
    /// Windows devices, connected or not; `None`: they can't be read.
    pub nodes: Mutex<Option<Vec<crate::pnp_nodes::PnpNode>>>,
    /// UEFI variables by name; `None`: a legacy BIOS.
    pub efi: Mutex<Option<BTreeMap<String, Vec<u8>>>>,
    /// The firmware refuses to change its variables.
    pub efi_locked: Mutex<bool>,
    /// Programs ordinary users can change ([`Sys::admins_only`]).
    pub changeable: Mutex<Vec<String>>,
}

impl FakeSys {
    /// Files below `dir`, with the rest of their paths.
    fn below(&self, dir: &Path) -> Vec<(PathBuf, String)> {
        let dir = dir.to_string_lossy().into_owned();
        self.files
            .lock()
            .unwrap()
            .keys()
            .filter_map(|p| {
                let s = p.to_string_lossy();
                let rest = s.strip_prefix(dir.as_str())?;
                (rest.is_empty() || rest.starts_with(['\\', '/']))
                    .then(|| (p.clone(), rest.to_string()))
            })
            .collect()
    }
    fn is_busy(&self, p: &Path) -> bool {
        let p = p.to_string_lossy().into_owned();
        self.busy
            .lock()
            .unwrap()
            .iter()
            .any(|b| b.to_string_lossy().starts_with(p.as_str()))
    }
}

impl FakeSys {
    pub fn new(platform: mdm_core::Platform) -> Self {
        FakeSys {
            platform,
            boot: Mutex::new(Some(1_000)),
            files: Default::default(),
            registry: Default::default(),
            commands: Default::default(),
            answers: Default::default(),
            inputs: Default::default(),
            envs: Default::default(),
            effects: Default::default(),
            hooks: Default::default(),
            pipes: Default::default(),
            apis: Default::default(),
            prompts: Default::default(),
            elevated: Default::default(),
            services: Default::default(),
            protected_services: Default::default(),
            users: Default::default(),
            signed_in: Default::default(),
            os_sessions: Default::default(),
            desktops: Default::default(),
            efi: Default::default(),
            efi_locked: Default::default(),
            charge: Default::default(),
            closed: Default::default(),
            dir_links: Default::default(),
            busy: Default::default(),
            domain: Default::default(),
            computer_name: Default::default(),
            nodes: Default::default(),
            changeable: Default::default(),
        }
    }
    /// A local HTTP API at `endpoint` answers `path` with `body`.
    pub fn api(&self, endpoint: &str, path: &str, body: &str) {
        self.apis
            .lock()
            .unwrap()
            .insert((endpoint.into(), path.into()), body.into());
    }
    pub fn answer(&self, prefix: &str, code: i32, stdout: &str) {
        self.answers
            .lock()
            .unwrap()
            .push((prefix.into(), code, stdout.into()));
    }
    pub fn put(&self, path: &str, data: &str) {
        self.files
            .lock()
            .unwrap()
            .insert(PathBuf::from(path), data.as_bytes().to_vec());
    }
    pub fn file(&self, path: &str) -> Option<String> {
        self.files
            .lock()
            .unwrap()
            .get(Path::new(path))
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }
    /// Running a command that starts with `prefix` creates the file `path`.
    pub fn creates(&self, prefix: &str, path: &str) {
        self.effects
            .lock()
            .unwrap()
            .push((prefix.into(), PathBuf::from(path)));
    }
    /// Running a command that starts with `prefix` changes the fake system (a package manager).
    /// The change must not run commands itself.
    pub fn on(&self, prefix: &str, change: impl Fn(&FakeSys) + Send + Sync + 'static) {
        self.hooks
            .lock()
            .unwrap()
            .push((prefix.into(), Box::new(change)));
    }
    pub fn ran(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }
}

impl Sys for FakeSys {
    fn pause(&self, time: std::time::Duration) {
        self.commands
            .lock()
            .unwrap()
            .push(format!("pause {}", time.as_secs()));
    }
    fn firmware(&self) -> mdm_core::network_boot::Firmware {
        match *self.efi.lock().unwrap() {
            Some(_) => mdm_core::network_boot::Firmware::Uefi,
            None => mdm_core::network_boot::Firmware::Bios,
        }
    }
    fn efi_var(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        let vars = self.efi.lock().unwrap();
        Ok(vars.as_ref().and_then(|v| v.get(name).cloned()))
    }
    fn set_efi_var(&self, name: &str, value: Option<&[u8]>) -> io::Result<()> {
        if *self.efi_locked.lock().unwrap() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut vars = self.efi.lock().unwrap();
        let vars = vars.as_mut().ok_or(io::ErrorKind::Unsupported)?;
        match value {
            Some(v) => vars.insert(name.into(), v.to_vec()),
            None => vars.remove(name),
        };
        Ok(())
    }
    fn admins_only(&self, program: &str, _entry: &str) -> Result<(), String> {
        if self.changeable.lock().unwrap().iter().any(|p| p == program) {
            return Err(format!("ordinary users can change {program}"));
        }
        Ok(())
    }
    fn run_uninstaller(
        &self,
        program: &str,
        args: &[String],
        _gone: &dyn Fn() -> bool,
    ) -> io::Result<crate::uninstall_guard::Ended> {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        Ok(crate::uninstall_guard::Ended {
            code: self.run(program, &args)?.code,
            timed_out: false,
        })
    }
    fn desktop_sessions(&self) -> Vec<u32> {
        self.desktops.lock().unwrap().clone()
    }
    fn battery_percent(&self) -> Option<u32> {
        *self.charge.lock().unwrap()
    }
    fn platform(&self) -> mdm_core::Platform {
        self.platform
    }
    fn pnp_nodes(&self) -> io::Result<Vec<crate::pnp_nodes::PnpNode>> {
        let l = self.nodes.lock().unwrap().clone();
        l.ok_or_else(|| io::ErrorKind::Unsupported.into())
    }
    fn joined_domain(&self) -> io::Result<Option<String>> {
        Ok(self.domain.lock().unwrap().clone())
    }
    fn set_computer_name(&self, name: &str) -> io::Result<()> {
        *self.computer_name.lock().unwrap() = Some(name.into());
        Ok(())
    }
    fn boot_time(&self) -> Option<u64> {
        *self.boot.lock().unwrap()
    }
    fn os_session(&self, user_id: &str, _session: Option<u32>) -> io::Result<Option<OsSession>> {
        Ok(self.os_sessions.lock().unwrap().get(user_id).cloned())
    }
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        Ok(self.files.lock().unwrap().get(path).cloned())
    }
    fn open_to_everyone(&self, path: &Path) -> io::Result<bool> {
        Ok(self.closed.lock().unwrap().remove(path))
    }
    fn unpack(&self, from: &crate::archive::Package, dest: &Path) -> Result<Vec<Written>, String> {
        let data = self
            .files
            .lock()
            .unwrap()
            .get(from.file)
            .cloned()
            .ok_or("no such file")?;
        let made: crate::archive::Made = Default::default();
        let out = crate::archive::unpack_from(from, std::io::Cursor::new(data), &mut |p| {
            Ok(Box::new(crate::archive::Memory::new(p, &made)))
        })?;
        for (p, d) in made.lock().unwrap().iter() {
            let at = format!("{}\\{}", dest.to_string_lossy(), p.replace('/', "\\"));
            self.files.lock().unwrap().insert(at.into(), d.clone());
        }
        Ok(out)
    }
    fn move_path(&self, from: &Path, to: &Path) -> io::Result<()> {
        // As on Windows: a running program doesn't stop its folder from being renamed.
        if self.is_busy(to) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let all = self.below(from);
        if all.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        let mut files = self.files.lock().unwrap();
        for (p, rest) in all {
            if let Some(d) = files.remove(&p) {
                files.insert(format!("{}{rest}", to.to_string_lossy()).into(), d);
            }
        }
        Ok(())
    }
    fn runs_from(&self, dir: &Path) -> bool {
        self.is_busy(dir)
    }
    fn remove_tree(&self, dir: &Path) -> io::Result<()> {
        // As on Windows: a running program stays, the files beside it go.
        let busy = self.is_busy(dir);
        let all = self.below(dir);
        let mut files = self.files.lock().unwrap();
        for (p, _) in all {
            if !(busy && p.extension().is_some_and(|e| e == "exe")) {
                files.remove(&p);
            }
        }
        if busy {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    fn hard_link(&self, file: &Path, link: &Path) -> io::Result<()> {
        let mut files = self.files.lock().unwrap();
        let d = files.get(file).cloned().ok_or(io::ErrorKind::NotFound)?;
        files.insert(link.to_path_buf(), d);
        Ok(())
    }
    fn set_dir_link(&self, link: &Path, target: &Path) -> io::Result<()> {
        self.dir_links
            .lock()
            .unwrap()
            .insert(link.to_path_buf(), target.to_path_buf());
        Ok(())
    }
    fn dir_link(&self, link: &Path) -> Option<PathBuf> {
        self.dir_links.lock().unwrap().get(link).cloned()
    }
    fn remove_dir_link(&self, link: &Path) -> io::Result<()> {
        self.dir_links.lock().unwrap().remove(link);
        Ok(())
    }
    /// The time stands for the content, so a changed file always looks changed.
    fn stamp(&self, file: &Path) -> Option<(u64, i64)> {
        let files = self.files.lock().unwrap();
        let d = files.get(file)?;
        let sum = d
            .iter()
            .fold(7i64, |a, b| a.wrapping_mul(31) + i64::from(*b));
        Some((d.len() as u64, sum))
    }
    fn sha256_file(&self, file: &Path) -> io::Result<String> {
        let files = self.files.lock().unwrap();
        let d = files.get(file).ok_or(io::ErrorKind::NotFound)?;
        crate::archive::sha256(&mut d.as_slice())
    }
    fn write(&self, path: &Path, data: &[u8], _mode: u32) -> io::Result<()> {
        self.files
            .lock()
            .unwrap()
            .insert(path.to_path_buf(), data.to_vec());
        Ok(())
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        self.files.lock().unwrap().remove(path);
        Ok(())
    }
    /// By string prefix, so Windows paths work in tests on Linux too.
    fn list_dir(&self, dir: &Path) -> io::Result<Vec<String>> {
        let dir = dir.to_string_lossy();
        let dir = dir.trim_end_matches(['\\', '/']);
        Ok(self
            .files
            .lock()
            .unwrap()
            .keys()
            .filter_map(|p| {
                let p = p.to_string_lossy();
                let rest = p.strip_prefix(dir)?;
                let rest = rest.strip_prefix(['\\', '/'])?;
                (!rest.is_empty() && !rest.contains(['\\', '/'])).then(|| rest.to_string())
            })
            .collect())
    }
    fn run(&self, program: &str, args: &[&str]) -> io::Result<Output> {
        let line = std::iter::once(program)
            .chain(args.iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        self.commands.lock().unwrap().push(line.clone());
        for (prefix, path) in self.effects.lock().unwrap().iter() {
            if line.starts_with(prefix.as_str()) {
                self.files.lock().unwrap().insert(path.clone(), vec![]);
            }
        }
        for (prefix, change) in self.hooks.lock().unwrap().iter() {
            if line.starts_with(prefix.as_str()) {
                change(self);
            }
        }
        let answers = self.answers.lock().unwrap();
        let hit = answers
            .iter()
            .rev()
            .find(|(p, _, _)| line.starts_with(p.as_str()));
        Ok(match hit {
            Some((_, code, out)) => Output {
                code: *code,
                stdout: out.clone(),
                stderr: String::new(),
            },
            None => Output {
                code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
        })
    }
    fn run_input(&self, program: &str, args: &[&str], input: &[u8]) -> io::Result<Output> {
        let line = std::iter::once(program)
            .chain(args.iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        self.inputs
            .lock()
            .unwrap()
            .push((line.clone(), input.to_vec()));
        self.run(program, args)
    }
    fn run_env(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> io::Result<Output> {
        let line = std::iter::once(program)
            .chain(args.iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        self.envs.lock().unwrap().push((
            line,
            env.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        ));
        self.run(program, args)
    }
    fn reg_get(&self, key: &str, name: &str) -> io::Result<Option<RegValue>> {
        Ok(self
            .registry
            .lock()
            .unwrap()
            .get(&(key.to_ascii_uppercase(), name.to_ascii_lowercase()))
            .cloned())
    }
    fn reg_set(&self, key: &str, name: &str, value: &RegValue) -> io::Result<()> {
        self.registry.lock().unwrap().insert(
            (key.to_ascii_uppercase(), name.to_ascii_lowercase()),
            value.clone(),
        );
        Ok(())
    }
    fn reg_delete(&self, key: &str, name: &str) -> io::Result<()> {
        self.registry
            .lock()
            .unwrap()
            .remove(&(key.to_ascii_uppercase(), name.to_ascii_lowercase()));
        Ok(())
    }
    fn reg_delete_key(&self, key: &str) -> io::Result<()> {
        let key = key.to_ascii_uppercase();
        self.registry.lock().unwrap().retain(|(k, _), _| *k != key);
        Ok(())
    }
    /// The shortcut as JSON at its path, so tests can read what was asked for.
    fn write_shortcut(&self, s: &Shortcut) -> io::Result<()> {
        let json = serde_json::to_vec(s).map_err(io::Error::other)?;
        self.files.lock().unwrap().insert(s.path.clone(), json);
        Ok(())
    }
    /// Directories are implied by the files below them.
    fn list_subdirs(&self, dir: &Path) -> io::Result<Vec<String>> {
        let dir = dir.to_string_lossy();
        let dir = dir.trim_end_matches(['\\', '/']);
        let mut out: Vec<String> = self
            .files
            .lock()
            .unwrap()
            .keys()
            .filter_map(|p| {
                let p = p.to_string_lossy();
                let rest = p.strip_prefix(dir)?.strip_prefix(['\\', '/'])?;
                let (first, _) = rest.split_once(['\\', '/'])?;
                Some(first.to_string())
            })
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }
    /// A file, a directory holding files, or an endpoint with API answers.
    fn path_exists(&self, path: &Path) -> bool {
        // Compare with `/` only, so joined paths match in tests on any host.
        let norm = |p: &str| p.replace('\\', "/");
        let p = norm(&path.to_string_lossy());
        let p = p.trim_end_matches('/');
        self.files.lock().unwrap().keys().any(|f| {
            let f = norm(&f.to_string_lossy());
            f == p || f.strip_prefix(p).is_some_and(|r| r.starts_with('/'))
        }) || self.apis.lock().unwrap().keys().any(|(e, _)| norm(e) == p)
    }
    fn named_pipes(&self) -> Vec<String> {
        self.pipes.lock().unwrap().clone()
    }
    fn local_get(&self, endpoint: &str, path: &str) -> io::Result<Option<String>> {
        Ok(self
            .apis
            .lock()
            .unwrap()
            .get(&(endpoint.to_string(), path.to_string()))
            .cloned())
    }
    /// Recorded in `commands` as `<METHOD> <endpoint><path>` and answered from `answers` by that
    /// prefix, its code taken as the status (nothing found: `204`); a `GET` the `apis` hold
    /// answers `200` with that body. A body goes into `inputs`.
    fn local_request(
        &self,
        endpoint: &str,
        method: &'static str,
        path: &str,
        body: Option<&[u8]>,
        _timeout: std::time::Duration,
    ) -> io::Result<Option<(u16, String)>> {
        let line = format!("{method} {endpoint}{path}");
        self.commands.lock().unwrap().push(line.clone());
        if let Some(b) = body {
            self.inputs.lock().unwrap().push((line.clone(), b.to_vec()));
        }
        for (prefix, change) in self.hooks.lock().unwrap().iter() {
            if line.starts_with(prefix.as_str()) {
                change(self);
            }
        }
        if method == "GET" {
            if let Some(b) = self.local_get(endpoint, path)? {
                return Ok(Some((200, b)));
            }
        }
        let answers = self.answers.lock().unwrap();
        let hit = answers
            .iter()
            .rev()
            .find(|(p, _, _)| line.starts_with(p.as_str()));
        Ok(Some(match hit {
            Some((_, code, out)) => (*code as u16, out.clone()),
            None => (204, String::new()),
        }))
    }
    fn prompt_program(&self, consent_pid: u32) -> io::Result<Vec<String>> {
        self.prompts
            .lock()
            .unwrap()
            .get(&consent_pid)
            .cloned()
            .ok_or_else(|| io::Error::other("no such prompt"))
    }
    fn local_users(&self) -> io::Result<Vec<LocalUser>> {
        Ok(self.users.lock().unwrap().clone())
    }
    fn change_local_password(&self, name: &str, c: &PasswordChange<'_>) -> io::Result<()> {
        let mut users = self.users.lock().unwrap();
        let u = users
            .iter_mut()
            .find(|u| u.name.eq_ignore_ascii_case(name))
            .ok_or(io::ErrorKind::NotFound)?;
        if let Some(p) = c.password {
            let f = PathBuf::from(format!("/fake/logon/{}", u.name));
            self.files.lock().unwrap().insert(f, p.into());
        }
        u.never_expires = c.never_expires.unwrap_or(u.never_expires);
        u.must_change = c.must_change.unwrap_or(u.must_change);
        u.disabled = c.enabled.map_or(u.disabled, |e| !e);
        Ok(())
    }
    fn local_signed_in(&self, name: &str) -> io::Result<bool> {
        let who = self.signed_in.lock().unwrap();
        Ok(who.iter().any(|n| n.eq_ignore_ascii_case(name)))
    }
    /// The password of a fake account is the file `/fake/logon/<account>`.
    fn logon_check(&self, account: &str, password: &str) -> io::Result<bool> {
        let f = PathBuf::from(format!("/fake/logon/{account}"));
        match self.files.lock().unwrap().get(&f) {
            Some(p) => Ok(p.as_slice() == password.as_bytes()),
            None => Ok(false),
        }
    }
    fn start_elevated(
        &self,
        user_sid: &str,
        session: u32,
        argv: &[String],
        _cwd: Option<&str>,
    ) -> io::Result<u32> {
        let mut e = self.elevated.lock().unwrap();
        e.push((user_sid.to_string(), session, argv.to_vec()));
        Ok(4000 + e.len() as u32)
    }
    /// A key exists when it or a subkey holds a value.
    fn reg_values(&self, key: &str) -> io::Result<Vec<String>> {
        let k = key.to_ascii_uppercase();
        let reg = self.registry.lock().unwrap();
        Ok(reg
            .keys()
            .filter(|(have, _)| *have == k)
            .map(|(_, name)| name.clone())
            .collect())
    }
    fn reg_key_exists(&self, key: &str) -> io::Result<bool> {
        let k = key.to_ascii_uppercase();
        let sub = format!("{k}\\");
        Ok(self
            .registry
            .lock()
            .unwrap()
            .keys()
            .any(|(have, _)| *have == k || have.starts_with(&sub)))
    }
    fn reg_subkeys(&self, key: &str) -> io::Result<Vec<String>> {
        let below = format!("{}\\", key.to_ascii_uppercase());
        let reg = self.registry.lock().unwrap();
        let mut out: Vec<String> = reg
            .keys()
            .filter_map(|(have, _)| have.strip_prefix(&below)?.split('\\').next())
            .map(str::to_string)
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }
    fn svc_query(&self, name: &str) -> io::Result<Option<SvcInfo>> {
        Ok(self
            .services
            .lock()
            .unwrap()
            .get(&name.to_ascii_lowercase())
            .cloned())
    }
    fn svc_list(&self) -> io::Result<Vec<SvcInfo>> {
        Ok(self.services.lock().unwrap().values().cloned().collect())
    }
    fn svc_change(&self, name: &str, change: &SvcChange) -> io::Result<()> {
        let protected = self
            .protected_services
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.eq_ignore_ascii_case(name));
        self.commands
            .lock()
            .unwrap()
            .push(format!("svc {name} {change:?}"));
        let mut all = self.services.lock().unwrap();
        let svc = all
            .get_mut(&name.to_ascii_lowercase())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such service"))?;
        let config = matches!(
            change,
            SvcChange::Startup(_)
                | SvcChange::SidType(_)
                | SvcChange::Recovery(_)
                | SvcChange::Dacl(_)
        );
        if config && protected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "access denied",
            ));
        }
        match change {
            SvcChange::Startup(v) => svc.startup = v.clone(),
            SvcChange::SidType(v) => svc.sid_type = Some(v.clone()),
            SvcChange::Recovery(r) => svc.recovery = Some(r.clone()),
            SvcChange::Dacl(d) => svc.dacl = Some(d.clone()),
            SvcChange::Start => {
                if svc.startup == "disabled" {
                    return Err(io::Error::other("the service is disabled"));
                }
                svc.state = "running".into()
            }
            SvcChange::Stop { dependents } => {
                if !svc.running_dependents.is_empty() && !dependents {
                    return Err(io::Error::other("dependent services are running"));
                }
                svc.running_dependents.clear();
                svc.state = "stopped".into()
            }
        }
        Ok(())
    }
}

impl FakeSys {
    /// Add a service with Windows' default DACL.
    pub fn service(&self, name: &str, startup: &str, state: &str) {
        self.services.lock().unwrap().insert(
            name.to_ascii_lowercase(),
            SvcInfo {
                name: name.into(),
                display_name: name.into(),
                kind: "own_process".into(),
                startup: startup.into(),
                state: state.into(),
                account: Some("LocalSystem".into()),
                binary_path: Some(r"C:\Windows\system32\svchost.exe -k netsvcs".into()),
                sid_type: Some("none".into()),
                recovery: None,
                dacl: Some(mdm_core::services::DEFAULT_DACL.into()),
                running_dependents: vec![],
            },
        );
    }
}

/// A minimal read-only HTTP/1.0 client for local engine APIs (the Docker Engine API on a Unix
/// socket or a Windows named pipe): one `GET`, `Connection: close`, at most 16 MB, 10 s.
mod local_http {
    use std::io::{self, Read, Write};
    use std::path::PathBuf;
    use std::time::Duration;

    const MAX: u64 = 16 * 1024 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);

    pub fn get(endpoint: PathBuf, path: String) -> io::Result<Option<String>> {
        match request(endpoint, "GET", path, None, TIMEOUT)? {
            None => Ok(None),
            Some((200, body)) => Ok(Some(String::from_utf8_lossy(&body).into_owned())),
            Some((status, _)) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP status {status}"),
            )),
        }
    }

    /// Any request with an optional JSON body: the status and the body, whatever the status.
    pub fn request(
        endpoint: PathBuf,
        method: &'static str,
        path: String,
        body: Option<Vec<u8>>,
        timeout: Duration,
    ) -> io::Result<Option<(u16, Vec<u8>)>> {
        // A named pipe read can't time out on its own: talk on a thread and give up on it after
        // the timeout (the thread ends when the engine closes the pipe).
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(exchange(&endpoint, method, &path, body.as_deref(), timeout));
        });
        match rx.recv_timeout(timeout + Duration::from_secs(1)) {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "local API timed out",
            )),
        }
    }

    fn not_listening(e: &io::Error) -> bool {
        matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
        )
    }

    type Answer = io::Result<Option<(u16, Vec<u8>)>>;

    #[cfg(unix)]
    fn exchange(
        endpoint: &std::path::Path,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> Answer {
        let mut s = match std::os::unix::net::UnixStream::connect(endpoint) {
            Err(e) if not_listening(&e) => return Ok(None),
            r => r?,
        };
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        talk(&mut s, method, path, body)
    }

    #[cfg(windows)]
    fn exchange(
        endpoint: &std::path::Path,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        _timeout: Duration,
    ) -> Answer {
        let mut tries = 0;
        let mut f = loop {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(endpoint)
            {
                Ok(f) => break f,
                // ERROR_PIPE_BUSY: every instance is in use; try again shortly.
                Err(e) if e.raw_os_error() == Some(231) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) if not_listening(&e) => return Ok(None),
                Err(e) => return Err(e),
            }
        };
        talk(&mut f, method, path, body)
    }

    fn talk<S: Read + Write>(s: &mut S, method: &str, path: &str, body: Option<&[u8]>) -> Answer {
        write!(
            s,
            "{method} {path} HTTP/1.0\r\nHost: localhost\r\nUser-Agent: mydm-agent\r\nConnection: close\r\n"
        )?;
        match body {
            Some(b) => {
                write!(
                    s,
                    "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    b.len()
                )?;
                s.write_all(b)?;
            }
            None => write!(s, "\r\n")?,
        }
        s.flush()?;
        let mut raw = Vec::new();
        match s.take(MAX).read_to_end(&mut raw) {
            Ok(_) => {}
            // A pipe whose server closed after answering reports a broken pipe, not EOF.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe && !raw.is_empty() => {}
            Err(e) => return Err(e),
        }
        answer(&raw).map(Some)
    }

    /// Status 200: the body (chunked encoding undone); anything else is an error.
    #[cfg(test)]
    pub(super) fn parse(raw: &[u8]) -> io::Result<String> {
        match answer(raw)? {
            (200, body) => Ok(String::from_utf8_lossy(&body).into_owned()),
            (status, _) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP status {status}"),
            )),
        }
    }

    /// The status and the body (chunked encoding undone).
    fn answer(raw: &[u8]) -> io::Result<(u16, Vec<u8>)> {
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| bad("no HTTP header"))?;
        let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
        let body = &raw[split + 4..];
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| bad("no HTTP status"))?;
        let body = if head
            .lines()
            .any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked"))
        {
            dechunk(body).ok_or_else(|| bad("bad chunked body"))?
        } else {
            body.to_vec()
        };
        Ok((status, body))
    }

    fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let nl = b.windows(2).position(|w| w == b"\r\n")?;
            let size = std::str::from_utf8(&b[..nl]).ok()?;
            let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
            b = &b[nl + 2..];
            if size == 0 {
                return Some(out);
            }
            out.extend_from_slice(b.get(..size)?);
            b = b.get(size + 2..)?;
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn parses_plain_and_chunked() {
            let r = super::parse(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[1]")
                .unwrap();
            assert_eq!(r, "[1]");
            let r = super::parse(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n[1,\r\n2\r\n2]\r\n0\r\n\r\n",
            )
            .unwrap();
            assert_eq!(r, "[1,2]");
            assert!(super::parse(b"HTTP/1.0 404 Not Found\r\n\r\n{}").is_err());
        }
    }
}

/// `LogonUserW` with a network logon: checks the password without making a session.
#[cfg(windows)]
fn logon_check(account: &str, password: &str) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::Security::{
        LogonUserW, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT,
    };
    let (domain, user) = match account.split_once('\\') {
        Some((d, u)) => (d, u),
        None => (".", account),
    };
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (u, d) = (wide(user), wide(domain));
    let mut p = wide(password);
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: zero-terminated UTF-16 strings that live across the call; the token is closed.
    let ok = unsafe {
        LogonUserW(
            u.as_ptr(),
            d.as_ptr(),
            p.as_ptr(),
            LOGON32_LOGON_NETWORK,
            LOGON32_PROVIDER_DEFAULT,
            &mut tok,
        )
    };
    let err = unsafe { GetLastError() };
    p.iter_mut().for_each(|c| *c = 0);
    if ok != 0 {
        unsafe { CloseHandle(tok) };
        return Ok(true);
    }
    match err {
        // Wrong password, blank password refused, expired, must change, locked out.
        1326 | 1327 | 1330 | 1331 | 1907 | 1909 => Ok(false),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

#[cfg(test)]
mod said_tests {
    use super::said;

    #[test]
    fn utf16_output_is_read_as_text() {
        let wide = |t: &str| -> Vec<u8> { t.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        // What msiexec writes for error 1619.
        let msi = "This installation package could not be opened.\r\n";
        assert_eq!(said(&wide(msi)), msi);
        assert_eq!(said(&wide("\u{feff}geöffnet")), "geöffnet");
        // UTF-8 stays as it is, and a stray NUL never gets through.
        assert_eq!(said("naïve ✓".as_bytes()), "naïve ✓");
        assert_eq!(said(b"a\0b"), "ab");
        assert_eq!(said(b""), "");
    }
}
