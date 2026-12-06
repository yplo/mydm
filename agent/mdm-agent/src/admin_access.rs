// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Temporary admin rights on the device (PLAN.md, "Temporary admin rights";
//! docs/contracts/v1.md §18; setting `desktop.temporary_admin@1`).
//!
//! A signed-in user asks over the local socket (tray app, `mdm-agent admin request`); the socket
//! names the caller from the connection, never from the request. The request is granted at once
//! when the signed policy's auto-approve list matches, otherwise it goes to the console and an
//! admin's approval comes back as a signed `grant_admin` command. The agent then
//!
//! - Windows: adds the account's SID to the local Administrators group (`S-1-5-32-544`);
//! - Linux: writes a sudoers rule for the account's uid (`/etc/sudoers.d/mydm-temp-<uid>`,
//!   checked with `visudo -c`), which sudo reads on every call, so it starts and ends at once;
//!
//! and takes it away again when the time runs out. The time is counted down by the agent's own
//! uptime as well as the clock, whichever ends first, so a grant ends on time offline and turning
//! the clock back doesn't extend it. What the agent changed is written down before it changes it,
//! so a crash or reboot mid-grant still ends the grant. Accounts that were administrators already
//! are never granted (and so never removed). Every step is reported to the server
//! (`/device/v1/admin-access/report`), which audits it.
//!
//! Limits (documented for admins): a process started as administrator during the grant keeps its
//! rights until it exits, and on Windows a session signed in during the grant keeps its full token
//! until sign-out. An administrator can in principle undo anything the agent does; the grant is a
//! convenience with an audit trail, not a sandbox.

use crate::net::Client;
use crate::state::write_private;
use crate::sys::Sys;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use mdm_core::admin_access::{
    clean_reason, eligible_account_id, linux_uid, valid_account_name, valid_sid, Account, Approval,
    DecisionStatus, GrantState, Item, RemovedReason, Report, ReportResponse, Setting, MAX_MINUTES,
    MIN_MINUTES,
};
use mdm_core::admin_access::{
    display_argv, valid_argv, CommandRunState, Launch, QueuedCommand, COMMAND_TIMEOUT_SECS,
    MAX_LAUNCHES, SYSTEM_PATH, VIA_UAC_PROMPT,
};
use mdm_core::local::{AdminAccess, AdminRequestStatus};
use mdm_core::policy::{Command, CommandStatus, MergedPolicy};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

pub const SETTING_TYPE: &str = "desktop.temporary_admin";
const FILE: &str = "admin-access.json";
/// How often grants are checked for expiry.
pub const TICK_SECS: u64 = 15;
/// Closed requests stay visible to the user this long.
const KEEP_CLOSED_HOURS: i64 = 24;
const SUDOERS_DIR: &str = "/etc/sudoers.d";

/// One request as the device keeps it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    #[serde(flatten)]
    pub item: Item,
    /// The agent added the account (or is about to): it must take it out again.
    #[serde(default)]
    pub added: bool,
    /// Seconds of the grant left, counted down by uptime.
    #[serde(default)]
    pub remaining_secs: i64,
    #[serde(default)]
    pub last_tick: Option<DateTime<Utc>>,
    /// Changed since the server last confirmed it.
    #[serde(default)]
    pub dirty: bool,
    /// The admin's note on a denial.
    #[serde(default)]
    pub note: Option<String>,
    /// Windows: the desktop session of the user who asked from the administrator prompt, where
    /// the agent starts the program (never reported).
    #[serde(default)]
    pub prompt_session: Option<u32>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Book {
    #[serde(default)]
    pub entries: Vec<Entry>,
}

/// Serialises every read-modify-write of the book in this process (socket, sync round, ticker).
static LOCK: Mutex<()> = Mutex::new(());

/// The book's lock: [`LOCK`] in this process and a file lock across processes (the service and
/// `mdm-agent sync` or `admin list` run by hand), so neither writes back a stale copy over the
/// other's changes. Released when dropped (the file first).
struct BookLock {
    _file: Option<std::fs::File>,
    _g: std::sync::MutexGuard<'static, ()>,
}

fn lock_book(dir: &Path) -> BookLock {
    let g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let file = std::fs::create_dir_all(dir).ok().and_then(|_| {
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("admin-access.lock"))
            .ok()
    });
    if let Some(f) = &file {
        let _ = f.lock();
    }
    BookLock { _file: file, _g: g }
}

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

pub fn load(dir: &Path) -> Book {
    match std::fs::read(path(dir)) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            // Kept beside it, so an admin can see which grants it held (sudoers rules are named
            // mydm-temp-<uid>; Windows grants show in the server's records).
            let keep = dir.join(format!("{FILE}.corrupt-{}", Utc::now().format("%Y%m%d%H%M%S")));
            let _ = std::fs::copy(path(dir), &keep);
            tracing::error!(error = %e, kept = %keep.display(), "admin-access.json is corrupt; starting empty");
            Book::default()
        }),
        Err(_) => Book::default(),
    }
}

fn save(dir: &Path, b: &Book) -> Result<()> {
    let mut b2;
    let b = if b.entries.iter().any(needs_skip) {
        b2 = Book {
            entries: b.entries.clone(),
        };
        for e in b2.entries.iter_mut().filter(|e| needs_skip(e)) {
            let why = format!("not run: the request was {}", e.item.state.as_str());
            if let Some(c) = e
                .item
                .command
                .as_mut()
                .filter(|c| c.state == CommandRunState::Queued)
            {
                c.state = CommandRunState::Skipped;
                c.detail = Some(why.clone());
            }
            for l in e
                .item
                .launches
                .iter_mut()
                .filter(|l| l.state == CommandRunState::Queued)
            {
                l.state = CommandRunState::Skipped;
                l.detail = Some(why.clone());
            }
            e.dirty = true;
        }
        &b2
    } else {
        b
    };
    write_private(&path(dir), &serde_json::to_vec_pretty(b)?)
}

/// A queued command whose request ended without a grant (denied, expired, withdrawn, failed).
fn needs_skip(e: &Entry) -> bool {
    let queued = e
        .item
        .command
        .as_ref()
        .is_some_and(|c| c.state == CommandRunState::Queued);
    let launch_queued = e
        .item
        .launches
        .iter()
        .any(|l| l.state == CommandRunState::Queued);
    (queued && !matches!(e.item.state, GrantState::Requested | GrantState::Granted))
        || (launch_queued && e.item.state != GrantState::Granted)
}

/// Run `f` on the book under the lock and save it afterwards.
fn with_book<T>(dir: &Path, f: impl FnOnce(&mut Book) -> T) -> Result<T> {
    let _g = lock_book(dir);
    let mut b = load(dir);
    let out = f(&mut b);
    save(dir, &b)?;
    Ok(out)
}

/// `desktop.temporary_admin@1` from the merged policy (`None`: not enabled on this device).
pub fn setting(m: &MergedPolicy) -> Option<Setting> {
    m.settings
        .iter()
        .find(|s| s.setting.type_name() == SETTING_TYPE && s.setting.major() == Some(1))
        .map(|s| Setting::from_value(&s.setting.value))
}

/// This computer's name as Windows writes it before a local account (`PC1\ann`); `None` on Linux.
pub fn local_domain(sys: &dyn Sys) -> Option<String> {
    (sys.platform() == Platform::Windows).then(|| {
        std::env::var("COMPUTERNAME")
            .ok()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| {
                crate::inventory::hostname()
                    .unwrap_or_default()
                    .to_uppercase()
            })
    })
}

/// Who is on the other end of the local socket.
#[derive(Debug, Clone)]
pub struct Caller {
    pub account: Account,
    /// Group SIDs and names (Windows) or group names (Linux) the account is in.
    pub groups: Vec<String>,
    /// Windows: the call came from the administrator prompt (`consent.exe` running as SYSTEM
    /// from System32); `account` is then the user signed in to the prompt's session.
    pub prompt: Option<PromptCaller>,
}

/// The administrator prompt that called (Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptCaller {
    /// Its `consent.exe` process, whose arguments locate the elevation request.
    pub consent_pid: u32,
    /// Its desktop session.
    pub session: u32,
}

// ---------------------------------------------------------------------------------------------
// The operating system

/// A PowerShell expression for the string `s` that never puts `s` itself into the script: the
/// UTF-8 bytes as base64 (only `A-Za-z0-9+/=`), decoded by PowerShell. Account names come from the
/// device (any user can pick a name with quotes, including the typographic ones PowerShell also
/// treats as quotes), and these scripts run as SYSTEM.
fn ps_quote(s: &str) -> String {
    use base64::Engine;
    let b = base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    format!("([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b}')))")
}

fn powershell(sys: &dyn Sys, script: &str) -> Result<String> {
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", script],
        )
        .context("starting PowerShell")?;
    if !o.ok() {
        bail!("{}", o.text());
    }
    Ok(o.stdout)
}

/// The local Administrators group, by its well-known SID (its name is localised).
const PS_GROUP: &str = "$ErrorActionPreference = 'Stop'; \
    $n = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value.Split([char]92)[-1]; \
    $g = [ADSI](\"WinNT://./$n,group\"); ";

/// SIDs in the local Administrators group.
fn windows_admin_sids(sys: &dyn Sys) -> Result<Vec<String>> {
    let script = format!(
        "{PS_GROUP}@($g.Invoke('Members')) | ForEach-Object {{ try {{ (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$_.GetType().InvokeMember('objectSid','GetProperty',$null,$_,$null),0)).Value }} catch {{}} }}"
    );
    Ok(powershell(sys, &script)?
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| valid_sid(l))
        .collect())
}

fn sudoers_file(uid: u32) -> PathBuf {
    // No `.` in the name: sudo skips such files, and the agent's temporary file has one.
    PathBuf::from(format!("{SUDOERS_DIR}/mydm-temp-{uid}"))
}

/// Linux groups of an account by name.
fn linux_groups(sys: &dyn Sys, name: &str) -> Result<Vec<String>> {
    let o = sys.run("id", &["-Gn", "--", name])?;
    if !o.ok() {
        bail!("id {name}: {}", o.text());
    }
    Ok(o.stdout.split_whitespace().map(String::from).collect())
}

/// The account is an administrator already, not counting a grant of this agent.
pub fn already_admin(sys: &dyn Sys, a: &Account) -> Result<bool> {
    match sys.platform() {
        Platform::Windows => Ok(windows_admin_sids(sys)?
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&a.id))),
        _ => {
            if linux_uid(&a.id) == Some(0) {
                return Ok(true);
            }
            if linux_groups(sys, &a.name)?
                .iter()
                .any(|g| matches!(g.as_str(), "sudo" | "wheel" | "admin" | "root"))
            {
                return Ok(true);
            }
            linux_sudoers_admin(sys, a)
        }
    }
}

/// Full sudo rights from a sudoers rule naming the user (cloud images put the first user in
/// /etc/sudoers.d/90-cloud-init-users, not in a group). Our own grant doesn't count: while a
/// `mydm-temp-<uid>` rule exists we can't tell the two apart, so the answer is no.
fn linux_sudoers_admin(sys: &dyn Sys, a: &Account) -> Result<bool> {
    if let Some(uid) = linux_uid(&a.id) {
        if sys.exists(&sudoers_file(uid)) {
            return Ok(false);
        }
    }
    let sudo = ["/usr/bin/sudo", "/bin/sudo"]
        .into_iter()
        .find(|p| sys.exists(Path::new(p)))
        .unwrap_or("/usr/bin/sudo");
    let o = match sys.run(sudo, &["-n", "-l", "-U", &a.name]) {
        Ok(o) if o.ok() => o,
        _ => return Ok(false),
    };
    Ok(sudo_lists_full_rights(&o.stdout))
}

/// `sudo -l -U` output names a rule that runs any command as root, e.g. `(ALL : ALL) ALL` or
/// `(ALL) NOPASSWD: ALL`.
fn sudo_lists_full_rights(out: &str) -> bool {
    out.lines()
        .skip_while(|l| !l.contains("may run the following commands"))
        .skip(1)
        .map(str::trim)
        .any(|l| {
            let Some(rest) = l.strip_prefix('(') else {
                return false;
            };
            let Some((runas, cmd)) = rest.split_once(')') else {
                return false;
            };
            let user = runas.split(':').next().unwrap_or("").trim();
            matches!(user, "ALL" | "root")
                && cmd.trim().rsplit(':').next().map(str::trim) == Some("ALL")
        })
}

fn add_admin(sys: &dyn Sys, a: &Account, until: DateTime<Utc>) -> Result<()> {
    match sys.platform() {
        Platform::Windows => {
            if !valid_sid(&a.id) {
                bail!("not a SID: {}", a.id);
            }
            // By SID, so domain and Entra ID accounts work without a domain controller; `net
            // localgroup` by name as the fallback.
            let script = format!(
                "{PS_GROUP}try {{ $g.Add('WinNT://{sid}') }} catch {{ & net.exe localgroup $n {name} /add | Out-Null; if ($LASTEXITCODE -ne 0) {{ throw }} }}",
                sid = a.id,
                name = ps_quote(&a.name)
            );
            powershell(sys, &script)?;
            if !windows_admin_sids(sys)?
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&a.id))
            {
                bail!("the account is still not in the Administrators group");
            }
            Ok(())
        }
        _ => {
            let uid = linux_uid(&a.id).context("not a Linux account id")?;
            let sudoers = sys
                .read_string(Path::new("/etc/sudoers"))?
                .unwrap_or_default();
            if !sudoers.lines().any(|l| {
                let l = l.trim();
                (l.starts_with("#includedir") || l.starts_with("@includedir"))
                    && l.ends_with(SUDOERS_DIR)
            }) {
                bail!("/etc/sudoers doesn't include {SUDOERS_DIR}");
            }
            let file = sudoers_file(uid);
            // Checked first as a file sudo ignores (it has a `.`), so a rule visudo refuses is
            // never live, not even for a moment.
            let check = PathBuf::from(format!("{SUDOERS_DIR}/mydm-temp-{uid}.check"));
            let text = format!(
                "# MyDM: temporary admin rights for {} until {} (removed by the agent)\n#{uid} ALL=(ALL:ALL) ALL\n",
                a.name.replace(['\n', '\r'], " "),
                until.to_rfc3339()
            );
            sys.write(&check, text.as_bytes(), 0o440)?;
            let path = check.to_string_lossy().to_string();
            let checked = sys.run("visudo", &["-c", "-q", "-f", &path]);
            let _ = sys.remove(&check);
            match checked {
                Ok(o) if o.ok() => {}
                Ok(o) => bail!("visudo refused the rule: {}", o.text()),
                Err(e) => bail!("visudo: {e}"),
            }
            sys.write(&file, text.as_bytes(), 0o440)?;
            Ok(())
        }
    }
}

fn remove_admin(sys: &dyn Sys, a: &Account) -> Result<()> {
    match sys.platform() {
        Platform::Windows => {
            if !valid_sid(&a.id) {
                bail!("not a SID: {}", a.id);
            }
            if !windows_admin_sids(sys)?
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&a.id))
            {
                return Ok(());
            }
            let script = format!(
                "{PS_GROUP}try {{ $g.Remove('WinNT://{sid}') }} catch {{ & net.exe localgroup $n {name} /delete | Out-Null; if ($LASTEXITCODE -ne 0) {{ throw }} }}",
                sid = a.id,
                name = ps_quote(&a.name)
            );
            powershell(sys, &script)?;
            if windows_admin_sids(sys)?
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&a.id))
            {
                bail!("the account is still in the Administrators group");
            }
            Ok(())
        }
        _ => {
            let uid = linux_uid(&a.id).context("not a Linux account id")?;
            sys.remove(&sudoers_file(uid))?;
            Ok(())
        }
    }
}

/// Look an account up by name or id (for a grant an admin starts from the console).
pub fn resolve(sys: &dyn Sys, id: Option<&str>, name: &str) -> Result<Account> {
    match sys.platform() {
        Platform::Windows => {
            let script = match id.filter(|i| valid_sid(i)) {
                Some(sid) => format!(
                    "$ErrorActionPreference = 'Stop'; $s = New-Object System.Security.Principal.SecurityIdentifier('{sid}'); $s.Value; $s.Translate([System.Security.Principal.NTAccount]).Value"
                ),
                None => {
                    if !valid_account_name(name) {
                        bail!("not an account name: {name}");
                    }
                    format!(
                        "$ErrorActionPreference = 'Stop'; $s = (New-Object System.Security.Principal.NTAccount({})).Translate([System.Security.Principal.SecurityIdentifier]); $s.Value; $s.Translate([System.Security.Principal.NTAccount]).Value",
                        ps_quote(name)
                    )
                }
            };
            let out = powershell(sys, &script).with_context(|| format!("no account `{name}`"))?;
            let mut lines = out.lines().map(str::trim).filter(|l| !l.is_empty());
            let sid = lines.next().unwrap_or_default().to_string();
            let name = lines.next().unwrap_or(name).to_string();
            if !valid_sid(&sid) {
                bail!("no account `{name}`");
            }
            Ok(Account { id: sid, name })
        }
        _ => {
            let key = match id.and_then(linux_uid) {
                Some(uid) => uid.to_string(),
                None => {
                    if !valid_account_name(name) || name.contains(char::is_whitespace) {
                        bail!("not a user name: {name}");
                    }
                    name.to_string()
                }
            };
            let o = sys.run("getent", &["passwd", "--", &key])?;
            let line = o.stdout.lines().next().unwrap_or_default().to_string();
            let f: Vec<&str> = line.split(':').collect();
            if !o.ok() || f.len() < 3 {
                bail!("no account `{name}`");
            }
            let uid: u32 = f[2].parse().context("bad uid from getent")?;
            Ok(Account {
                id: format!("uid:{uid}"),
                name: f[0].to_string(),
            })
        }
    }
}

/// The caller of a Unix socket, from its peer uid.
pub fn linux_caller(sys: &dyn Sys, uid: u32) -> Result<Caller> {
    let account = resolve(sys, Some(&format!("uid:{uid}")), "")?;
    let groups = linux_groups(sys, &account.name).unwrap_or_default();
    Ok(Caller {
        account,
        groups,
        prompt: None,
    })
}

// ---------------------------------------------------------------------------------------------
// The setting

/// `desktop.temporary_admin@1` as a plugin: it changes nothing by itself (grants come from
/// requests and commands; the ticker ends them when the setting goes), so it reports the setting
/// as in force, never `unsupported`.
pub struct TemporaryAdmin;

impl crate::plugins::Plugin for TemporaryAdmin {
    fn name(&self) -> &'static str {
        SETTING_TYPE
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(
        &self,
        sys: &dyn Sys,
        _: &str,
        value: &serde_json::Value,
        _: Option<&serde_json::Value>,
    ) -> crate::plugins::Applied {
        if sys.platform() == Platform::Linux {
            // The optional sudo wrapper.
            let s = Setting::from_value(value);
            return if s.sudo_wrapper && s.allow_requests {
                match ensure_sudo_wrapper(sys) {
                    Ok(changed) => crate::plugins::Applied::ok(
                        changed,
                        Some(serde_json::json!({"sudo_wrapper": true})),
                    ),
                    Err(e) => crate::plugins::Applied::failed(e, None),
                }
            } else {
                match remove_sudo_wrapper(sys) {
                    Ok(()) => crate::plugins::Applied::ok(false, None),
                    Err(e) => crate::plugins::Applied::failed(e, None),
                }
            };
        }
        if sys.platform() != Platform::Windows {
            return crate::plugins::Applied::ok(false, None);
        }
        // Windows: the right-click entry "Run as administrator (ask IT)" on programs and
        // installers while users may ask, and the Ask IT tile in the administrator prompt while
        // `uac_tile` is on; removed when they may not or the setting goes.
        let s = Setting::from_value(value);
        if !s.allow_requests {
            return match remove_verbs(sys).and_then(|()| remove_provider(sys)) {
                Ok(()) => crate::plugins::Applied::ok(false, None),
                Err(e) => crate::plugins::Applied::failed(e, None),
            };
        }
        let record = serde_json::json!({"verbs": true, "uac_tile": s.uac_tile});
        // Windows 7 to 8.1: the Ask IT tile's DLL isn't in that package; the tile stays off and
        // the rest of the setting applies.
        let tile = if s.uac_tile && !crate::winver::legacy(sys) {
            ensure_provider(sys)
        } else {
            remove_provider(sys).map(|()| false)
        };
        match ensure_verbs(sys).and_then(|v| tile.map(|t| v || t)) {
            Ok(changed) => crate::plugins::Applied::ok(changed, Some(record)),
            Err(e) => crate::plugins::Applied::failed(e, Some(record)),
        }
    }
    fn remove(&self, sys: &dyn Sys, _: &serde_json::Value) -> Result<(), String> {
        match sys.platform() {
            Platform::Windows => {
                remove_verbs(sys)?;
                remove_provider(sys)?
            }
            Platform::Linux => remove_sudo_wrapper(sys)?,
            _ => {}
        }
        Ok(())
    }
}

pub const SUDO_WRAPPER: &str = "/usr/local/bin/sudo";
const WRAPPER_MARK: &str = "# MyDM sudo wrapper (desktop.temporary_admin@1)";

/// The wrapper: options and anything unusual go straight to the real sudo; a plain
/// `sudo <command>` goes through `mdm-agent admin sudo`, which runs the real sudo at once when the
/// user has the rights, and falls back to it when the agent can't help.
fn sudo_wrapper_text() -> String {
    let agent = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|p| p.starts_with('/') && !p.contains(['\'', '"', '$', '`', '\\', '\n']))
        .unwrap_or_else(|| crate::names::BIN.into());
    format!(
        "#!/bin/sh\n{WRAPPER_MARK}\n\
# Put here by the MyDM agent and removed with the setting. Runs as you; it grants nothing itself.\n\
REAL=/usr/bin/sudo\n\
[ -x \"$REAL\" ] || REAL=/bin/sudo\n\
case \"${{1:-}}\" in ''|-*) exec \"$REAL\" \"$@\" ;; esac\n\
[ -x '{agent}' ] && [ -S /run/mdm/agent.sock ] || exec \"$REAL\" \"$@\"\n\
exec '{agent}' admin sudo --from-wrapper -- \"$@\"\n"
    )
}

fn ensure_sudo_wrapper(sys: &dyn Sys) -> Result<bool, String> {
    let path = Path::new(SUDO_WRAPPER);
    let want = sudo_wrapper_text();
    match sys.read_string(path).map_err(|e| e.to_string())? {
        Some(have) if have == want => return Ok(false),
        Some(have) if !have.contains(WRAPPER_MARK) => {
            return Err(format!(
                "{SUDO_WRAPPER} exists and isn't MyDM's; left alone"
            ));
        }
        _ => {}
    }
    sys.write(path, want.as_bytes(), 0o755)
        .map_err(|e| format!("writing {SUDO_WRAPPER}: {e}"))?;
    Ok(true)
}

fn remove_sudo_wrapper(sys: &dyn Sys) -> Result<(), String> {
    let path = Path::new(SUDO_WRAPPER);
    match sys.read_string(path).map_err(|e| e.to_string())? {
        Some(have) if have.contains(WRAPPER_MARK) => sys
            .remove(path)
            .map_err(|e| format!("removing {SUDO_WRAPPER}: {e}")),
        _ => Ok(()),
    }
}

const VERB: &str = "MyDM.RunAsAdmin";
const VERB_LABEL: &str = "Run as administrator (ask IT)";
/// The file types that get the entry, and what the tray is given for each.
const VERB_TYPES: &[(&str, &str)] = &[
    ("exefile", "\"%1\" %*"),
    (
        "Msi.Package",
        "\"%SystemRoot%\\System32\\msiexec.exe\" /i \"%1\"",
    ),
];

fn tray_exe() -> String {
    crate::names::beside_agent(crate::names::TRAY_EXE)
}

/// Write the entry where it is missing or different. Returns whether anything changed.
fn ensure_verbs(sys: &dyn Sys) -> Result<bool, String> {
    use crate::sys::RegValue;
    let tray = tray_exe();
    let mut changed = false;
    for (ty, args) in VERB_TYPES {
        let key = format!("HKLM\\SOFTWARE\\Classes\\{ty}\\shell\\{VERB}");
        let want = [
            (key.clone(), "MUIVerb", RegValue::String(VERB_LABEL.into())),
            (key.clone(), "Icon", RegValue::String(format!("{tray},0"))),
            (key.clone(), "HasLUAShield", RegValue::String(String::new())),
            (
                format!("{key}\\command"),
                "",
                RegValue::ExpandString(format!("\"{tray}\" --run-as-admin {args}")),
            ),
        ];
        for (k, n, v) in want {
            if sys.reg_get(&k, n).ok().flatten().as_ref() != Some(&v) {
                sys.reg_set(&k, n, &v).map_err(|e| format!("{k}: {e}"))?;
                changed = true;
            }
        }
    }
    Ok(changed)
}

/// The Ask IT tile's credential provider (`mydm-credprov.dll`, installed beside the agent): its
/// COM class and its registration for the credential UI. The agent registers it only while the
/// policy turns the tile on, so taking the setting away takes the tile out of every prompt.
pub const PROVIDER_CLSID: &str = "{E2CA05E5-9BF4-453E-BD0C-F9C536F14437}";
const PROVIDER_NAME: &str = "MyDM Ask IT";

fn provider_keys() -> [String; 2] {
    [
        format!("HKLM\\SOFTWARE\\Classes\\CLSID\\{PROVIDER_CLSID}"),
        format!(
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\{PROVIDER_CLSID}"
        ),
    ]
}

pub fn provider_dll() -> String {
    crate::names::beside_agent(crate::names::CREDPROV_DLL)
}

fn ensure_provider(sys: &dyn Sys) -> Result<bool, String> {
    use crate::sys::RegValue;
    let dll = provider_dll();
    if !sys.exists(Path::new(&dll)) {
        return Err(format!(
            "{dll} isn't installed: this agent package has no Ask IT tile"
        ));
    }
    let [class, provider] = provider_keys();
    let want = [
        (class.clone(), "", RegValue::String(PROVIDER_NAME.into())),
        (
            format!("{class}\\InprocServer32"),
            "",
            RegValue::String(dll.clone()),
        ),
        (
            format!("{class}\\InprocServer32"),
            "ThreadingModel",
            RegValue::String("Apartment".into()),
        ),
        (provider, "", RegValue::String(PROVIDER_NAME.into())),
    ];
    let mut changed = false;
    for (k, n, v) in want {
        if sys.reg_get(&k, n).ok().flatten().as_ref() != Some(&v) {
            sys.reg_set(&k, n, &v).map_err(|e| format!("{k}: {e}"))?;
            changed = true;
        }
    }
    Ok(changed)
}

fn remove_provider(sys: &dyn Sys) -> Result<(), String> {
    // The Credential Providers entry first: Windows stops loading the tile at once.
    for key in provider_keys().iter().rev() {
        if !sys.reg_key_exists(key).unwrap_or(true) {
            continue;
        }
        let o = sys
            .run("reg.exe", &["delete", key, "/f"])
            .map_err(|e| format!("reg delete {key}: {e}"))?;
        if !o.ok() && sys.reg_key_exists(key).unwrap_or(true) {
            return Err(format!("reg delete {key}: {}", o.text()));
        }
    }
    Ok(())
}

fn remove_verbs(sys: &dyn Sys) -> Result<(), String> {
    for (ty, _) in VERB_TYPES {
        let key = format!("HKLM\\SOFTWARE\\Classes\\{ty}\\shell\\{VERB}");
        if sys.reg_get(&key, "MUIVerb").ok().flatten().is_none() {
            continue;
        }
        let o = sys
            .run("reg.exe", &["delete", &key, "/f"])
            .map_err(|e| format!("reg delete {key}: {e}"))?;
        if !o.ok() {
            return Err(format!("reg delete {key}: {}", o.text()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Grants

fn start(sys: &dyn Sys, e: &mut Entry, minutes: u32, now: DateTime<Utc>) -> Result<(), String> {
    let minutes = minutes.clamp(MIN_MINUTES, MAX_MINUTES);
    e.item.granted_at = Some(now);
    e.item.expires_at = Some(now + Duration::minutes(minutes as i64));
    e.remaining_secs = minutes as i64 * 60;
    e.last_tick = Some(now);
    e.dirty = true;
    e.added = true;
    e.item.state = GrantState::Granted;
    match add_admin(
        sys,
        &e.item.account,
        now + Duration::minutes(minutes as i64),
    ) {
        Ok(()) => Ok(()),
        Err(err) => {
            // Take back whatever half happened.
            let _ = remove_admin(sys, &e.item.account);
            e.added = false;
            e.item.state = GrantState::Failed;
            e.item.detail = Some(short(&format!("{err:#}")));
            Err(e.item.detail.clone().unwrap_or_default())
        }
    }
}

fn finish(sys: &dyn Sys, e: &mut Entry, reason: RemovedReason, now: DateTime<Utc>) -> Result<()> {
    if e.added {
        if let Err(err) = remove_admin(sys, &e.item.account) {
            e.item.detail = Some(short(&format!("removing the rights failed: {err:#}")));
            return Err(err);
        }
    }
    e.added = false;
    e.item.state = GrantState::Removed;
    e.item.removed_at = Some(now);
    e.item.removed_reason = Some(reason);
    e.item.detail = None;
    e.dirty = true;
    tracing::info!(account = %e.item.account.name, reason = reason.as_str(), "temporary admin rights removed");
    Ok(())
}

fn short(s: &str) -> String {
    s.chars().take(500).collect()
}

fn open_for<'a>(b: &'a mut Book, account_id: &str) -> Option<&'a mut Entry> {
    b.entries
        .iter_mut()
        .rev()
        .find(|e| e.item.account.id.eq_ignore_ascii_case(account_id) && !e.item.state.is_final())
}

/// What the calling user sees.
pub fn view(
    b: &Book,
    sys: &dyn Sys,
    caller: Option<&Caller>,
    setting: Option<&Setting>,
    enrolled: bool,
) -> AdminAccess {
    let mut a = AdminAccess::default();
    let Some(c) = caller else {
        a.unavailable_reason = Some("the agent couldn't tell who you are".into());
        return a;
    };
    a.account = Some(c.account.name.clone());
    let mine = b
        .entries
        .iter()
        .rev()
        .find(|e| e.item.account.id.eq_ignore_ascii_case(&c.account.id));
    a.current = mine.map(|e| AdminRequestStatus {
        request_id: e.item.request_id,
        state: e.item.state,
        minutes: e.item.minutes,
        reason: e.item.reason.clone(),
        requested_at: e.item.requested_at,
        granted_at: e.item.granted_at,
        expires_at: e.item.expires_at.map(|x| {
            // The uptime countdown may end it sooner than the clock says.
            let by_uptime = e.last_tick.unwrap_or(x) + Duration::seconds(e.remaining_secs);
            x.min(by_uptime)
        }),
        approval: e.item.approval,
        removed_reason: e.item.removed_reason,
        detail: e.note.clone().or_else(|| e.item.detail.clone()),
        request_expires_at: e.item.request_expires_at,
        command: e.item.command.clone(),
        launches: e.item.launches.clone(),
    });
    let granted_by_us = mine.is_some_and(|e| e.item.state == GrantState::Granted);
    if let Some(s) = setting {
        a.default_minutes = s.default_minutes;
        a.max_minutes = s.max_minutes;
        a.require_reason = s.require_reason;
        a.auto_approve = s.auto_approves(&c.account, &c.groups, local_domain(sys).as_deref());
        a.auto_approve_max_minutes = s.auto_approve_max_minutes;
        a.uac_tile = s.uac_tile
            && s.allow_requests
            && sys.platform() == Platform::Windows
            && !crate::winver::legacy(sys);
    }
    if let Some(p) = c.prompt.filter(|_| a.uac_tile) {
        a.prompt_program = sys
            .prompt_program(p.consent_pid)
            .map_err(|e| tracing::info!(error = %e, "the administrator prompt's program"))
            .ok()
            .filter(|argv| valid_argv(argv).is_ok());
    }
    // Only where requests are possible: the check runs PowerShell or `id`, and the tray asks
    // every half minute.
    if !granted_by_us && enrolled && setting.is_some_and(|s| s.allow_requests) {
        a.already_admin = already_admin(sys, &c.account).unwrap_or(false);
    }
    a.unavailable_reason = if !enrolled {
        Some("this device is not enrolled".into())
    } else if setting.is_none() {
        Some("temporary admin rights are not enabled on this device".into())
    } else if !setting.is_some_and(|s| s.allow_requests) {
        Some("your IT department doesn't take requests from this device".into())
    } else if !eligible_account_id(&c.account.id) {
        Some("this account can't get admin rights".into())
    } else if a.already_admin {
        Some("you are an administrator already".into())
    } else if mine.is_some_and(|e| !e.item.state.is_final()) {
        Some("you have a request open already".into())
    } else {
        None
    };
    a.available = a.unavailable_reason.is_none();
    a
}

/// `admin_status` on the local socket.
pub fn status(
    dir: &Path,
    sys: &dyn Sys,
    caller: Option<&Caller>,
    setting: Option<&Setting>,
    enrolled: bool,
) -> AdminAccess {
    let _g = lock_book(dir);
    view(&load(dir), sys, caller, setting, enrolled)
}

/// `admin_request` on the local socket. `Err` is a message for the user.
#[allow(clippy::too_many_arguments)]
pub fn request(
    dir: &Path,
    sys: &dyn Sys,
    caller: Option<&Caller>,
    setting: Option<&Setting>,
    enrolled: bool,
    minutes: Option<u32>,
    reason: Option<&str>,
    now: DateTime<Utc>,
) -> Result<AdminAccess, String> {
    request_with(
        dir, sys, caller, setting, enrolled, minutes, reason, now, None,
    )
}

/// [`request`], with the program the administrator prompt asked for (Windows, `uac_tile`)
/// attached before anything is saved, so an automatic grant starts it too.
#[allow(clippy::too_many_arguments)]
fn request_with(
    dir: &Path,
    sys: &dyn Sys,
    caller: Option<&Caller>,
    setting: Option<&Setting>,
    enrolled: bool,
    minutes: Option<u32>,
    reason: Option<&str>,
    now: DateTime<Utc>,
    command: Option<QueuedCommand>,
) -> Result<AdminAccess, String> {
    let _g = lock_book(dir);
    let mut b = load(dir);
    let v = view(&b, sys, caller, setting, enrolled);
    if !v.available {
        return Err(v
            .unavailable_reason
            .unwrap_or_else(|| "not available".into()));
    }
    let (c, s) = (caller.expect("checked"), setting.expect("checked"));
    let minutes = minutes.unwrap_or(s.default_minutes);
    if !(MIN_MINUTES..=s.max_minutes).contains(&minutes) {
        return Err(format!(
            "ask for {MIN_MINUTES} to {} minutes",
            s.max_minutes
        ));
    }
    let reason = reason.and_then(clean_reason);
    if s.require_reason && reason.is_none() {
        return Err("say why you need admin rights".into());
    }
    let auto = s.auto_approves(&c.account, &c.groups, local_domain(sys).as_deref())
        && minutes <= s.auto_approve_max_minutes;
    let mut e = Entry {
        item: Item {
            request_id: Uuid::now_v7(),
            account: c.account.clone(),
            minutes,
            reason,
            requested_at: now,
            state: GrantState::Requested,
            approval: auto.then_some(Approval::Auto),
            command_id: None,
            granted_at: None,
            expires_at: None,
            removed_at: None,
            removed_reason: None,
            detail: None,
            request_expires_at: (!auto)
                .then(|| now + Duration::minutes(s.request_expiry_minutes as i64)),
            command,
            launches: vec![],
        },
        added: false,
        remaining_secs: 0,
        last_tick: None,
        dirty: true,
        note: None,
        prompt_session: c.prompt.map(|p| p.session),
    };
    if auto {
        // Written down before the group changes, so a crash still ends the grant.
        e.added = true;
        e.item.state = GrantState::Granted;
        b.entries.push(e.clone());
        save(dir, &b).map_err(|e| format!("{e:#}"))?;
        b.entries.pop();
        let _ = start(sys, &mut e, minutes, now);
        tracing::info!(account = %c.account.name, minutes, state = e.item.state.as_str(), "temporary admin rights granted automatically");
    } else {
        tracing::info!(account = %c.account.name, minutes, "temporary admin rights requested");
    }
    b.entries.push(e);
    save(dir, &b).map_err(|e| format!("{e:#}"))?;
    Ok(view(&b, sys, caller, setting, enrolled))
}

/// `admin_end`: withdraw the caller's pending request or end their grant now.
pub fn end(
    dir: &Path,
    sys: &dyn Sys,
    caller: Option<&Caller>,
    setting: Option<&Setting>,
    enrolled: bool,
    now: DateTime<Utc>,
) -> Result<AdminAccess, String> {
    let c = caller.ok_or("the agent couldn't tell who you are")?;
    let _g = lock_book(dir);
    let mut b = load(dir);
    let Some(e) = open_for(&mut b, &c.account.id) else {
        return Err("you have no open request".into());
    };
    match e.item.state {
        GrantState::Requested => {
            e.item.state = GrantState::Cancelled;
            e.item.removed_at = Some(now);
            e.dirty = true;
        }
        GrantState::Granted => {
            finish(sys, e, RemovedReason::Ended, now).map_err(|e| format!("{e:#}"))?;
        }
        _ => {}
    }
    save(dir, &b).map_err(|e| format!("{e:#}"))?;
    Ok(view(&b, sys, caller, setting, enrolled))
}

/// `grant_admin`: an admin approved a request, or granted rights from the console.
pub fn grant_command(
    dir: &Path,
    sys: &dyn Sys,
    setting: Option<&Setting>,
    c: &Command,
    now: DateTime<Utc>,
) -> (CommandStatus, String) {
    let p = &c.params;
    let Some(rid) = p
        .get("request_id")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<Uuid>().ok())
    else {
        return (CommandStatus::Rejected, "`request_id` is missing".into());
    };
    let minutes = p
        .get("minutes")
        .and_then(|v| v.as_u64())
        .unwrap_or(60)
        .clamp(MIN_MINUTES as u64, MAX_MINUTES as u64) as u32;
    if setting.is_none() {
        return (
            CommandStatus::Failed,
            "temporary admin rights are not enabled on this device (desktop.temporary_admin@1)"
                .into(),
        );
    }
    let r = with_book(dir, |b| {
        if let Some(i) = b.entries.iter().position(|e| e.item.request_id == rid) {
            let e = &mut b.entries[i];
            return match e.item.state {
                GrantState::Requested => {
                    if already_admin(sys, &e.item.account).unwrap_or(false) {
                        e.item.state = GrantState::Failed;
                        e.item.detail = Some("the account is an administrator already".into());
                        e.dirty = true;
                        return (CommandStatus::Failed, "already an administrator".into());
                    }
                    e.item.approval = Some(Approval::Admin);
                    e.item.command_id = Some(c.command_id);
                    // A queued command runs only if this signed approval names it.
                    let approved = p.get("command_digest").and_then(|v| v.as_str());
                    if let Some(q) = e.item.command.as_mut() {
                        if q.state == CommandRunState::Queued
                            && approved != Some(mdm_core::admin_access::command_digest(q).as_str())
                        {
                            q.state = CommandRunState::Skipped;
                            q.detail = Some(
                                "not run: the approval doesn't cover this command (queued or \
                                 changed after the approver looked)"
                                    .into(),
                            );
                        }
                    }
                    // Write-ahead: mark it added before the group changes.
                    e.added = true;
                    match start(sys, e, minutes, now) {
                        Ok(()) => (
                            CommandStatus::Done,
                            format!("granted for {minutes} minutes"),
                        ),
                        Err(m) => (CommandStatus::Failed, m),
                    }
                }
                GrantState::Granted if e.item.command_id == Some(c.command_id) => {
                    (CommandStatus::Done, "granted already".into())
                }
                s => (
                    CommandStatus::Rejected,
                    format!("the request is {} on the device", s.as_str()),
                ),
            };
        }
        // Started from the console: look the account up.
        let acct = p.get("account");
        let id = acct.and_then(|a| a.get("id")).and_then(|v| v.as_str());
        let name = acct
            .and_then(|a| a.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let account = match resolve(sys, id, name) {
            Ok(a) => a,
            Err(e) => return (CommandStatus::Failed, short(&format!("{e:#}"))),
        };
        if !eligible_account_id(&account.id) {
            return (
                CommandStatus::Rejected,
                format!("`{}` is not a person's account", account.name),
            );
        }
        if open_for(b, &account.id).is_some() {
            return (
                CommandStatus::Rejected,
                format!("`{}` has a request or grant open already", account.name),
            );
        }
        match already_admin(sys, &account) {
            Ok(true) => {
                return (
                    CommandStatus::Failed,
                    format!("`{}` is an administrator already", account.name),
                )
            }
            Ok(false) => {}
            Err(e) => return (CommandStatus::Failed, short(&format!("{e:#}"))),
        }
        let mut e = Entry {
            item: Item {
                request_id: rid,
                account,
                minutes,
                reason: None,
                requested_at: now,
                state: GrantState::Granted,
                approval: Some(Approval::Admin),
                command_id: Some(c.command_id),
                granted_at: None,
                expires_at: None,
                removed_at: None,
                removed_reason: None,
                detail: None,
                request_expires_at: None,
                command: None,
                launches: vec![],
            },
            added: true,
            remaining_secs: 0,
            last_tick: None,
            dirty: true,
            note: None,
            prompt_session: None,
        };
        let r = match start(sys, &mut e, minutes, now) {
            Ok(()) => (
                CommandStatus::Done,
                format!("granted to {} for {minutes} minutes", e.item.account.name),
            ),
            Err(m) => (CommandStatus::Failed, m),
        };
        b.entries.push(e);
        r
    });
    r.unwrap_or_else(|e| (CommandStatus::Failed, format!("{e:#}")))
}

/// `revoke_admin`: end a grant early.
pub fn revoke_command(
    dir: &Path,
    sys: &dyn Sys,
    c: &Command,
    now: DateTime<Utc>,
) -> (CommandStatus, String) {
    let Some(rid) = c
        .params
        .get("request_id")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<Uuid>().ok())
    else {
        return (CommandStatus::Rejected, "`request_id` is missing".into());
    };
    let r = with_book(dir, |b| {
        let Some(e) = b.entries.iter_mut().find(|e| e.item.request_id == rid) else {
            return (CommandStatus::Done, "no such grant on this device".into());
        };
        match e.item.state {
            GrantState::Granted => match finish(sys, e, RemovedReason::Revoked, now) {
                Ok(()) => (CommandStatus::Done, "rights removed".into()),
                Err(err) => (CommandStatus::Failed, short(&format!("{err:#}"))),
            },
            GrantState::Requested => {
                e.item.state = GrantState::Cancelled;
                e.item.removed_at = Some(now);
                e.item.detail = Some("revoked before it started".into());
                e.dirty = true;
                (CommandStatus::Done, "request closed".into())
            }
            s => (CommandStatus::Done, format!("already {}", s.as_str())),
        }
    });
    r.unwrap_or_else(|e| (CommandStatus::Failed, format!("{e:#}")))
}

// ---------------------------------------------------------------------------------------------
// Queued commands (Linux): `mdm-agent admin sudo -- <command>` when no approval came in time

/// The program a queued command names, on the fixed system PATH (never the user's), and checked:
/// a regular file owned by root, not writable by group or others, so the user can't change what
/// runs after the approver saw it. Returns its path and SHA-256.
fn resolve_program(sys: &dyn Sys, name: &str) -> Result<(String, String), String> {
    if name.contains('=') {
        return Err(format!("`{name}`: a program name can't contain `=`"));
    }
    let candidates: Vec<String> = if name.starts_with('/') {
        vec![name.to_string()]
    } else {
        SYSTEM_PATH
            .split(':')
            .map(|d| format!("{d}/{name}"))
            .collect()
    };
    let path = candidates
        .into_iter()
        .find(|c| sys.exists(Path::new(c)))
        .ok_or_else(|| format!("`{name}` is not a program on the system path"))?;
    // Owner uid and mode of the file itself (symlinks followed: what runs is the target).
    let o = sys
        .run("stat", &["-L", "-c", "%u %a %F", "--", &path])
        .map_err(|e| format!("stat {path}: {e}"))?;
    let out = o.stdout.trim().to_string();
    let mut f = out.splitn(3, ' ');
    let (uid, mode, kind) = (
        f.next().unwrap_or(""),
        u32::from_str_radix(f.next().unwrap_or("777"), 8).unwrap_or(0o777),
        f.next().unwrap_or(""),
    );
    if !o.ok() || uid != "0" || mode & 0o022 != 0 || !kind.starts_with("regular") {
        return Err(format!(
            "`{path}` must be a regular file owned by root that only root can change"
        ));
    }
    let bytes = sys
        .read(Path::new(&path))
        .map_err(|e| format!("reading {path}: {e}"))?
        .ok_or_else(|| format!("{path} is gone"))?;
    Ok((path, mdm_core::secrets::sha256_hex(&bytes)))
}

/// `admin_queue`: leave a command with the caller's pending request, to run as root once it is
/// approved. Linux only; the setting must allow it.
#[allow(clippy::too_many_arguments)]
pub fn queue_command(
    dir: &Path,
    sys: &dyn Sys,
    caller: Option<&Caller>,
    setting: Option<&Setting>,
    enrolled: bool,
    argv: &[String],
    cwd: Option<&str>,
) -> Result<AdminAccess, String> {
    let c = caller.ok_or("the agent couldn't tell who you are")?;
    let windows = sys.platform() == Platform::Windows;
    if !setting.is_some_and(|s| s.queued_commands) {
        return Err("your IT department doesn't allow queued commands on this device".into());
    }
    valid_argv(argv).map_err(String::from)?;
    let cwd = cwd
        .filter(|d| d.starts_with('/') && d.len() <= 1024 && !d.contains(['\0', '\n']))
        .map(String::from);
    let (program, sha) = if windows {
        windows_program(sys, &argv[0])?
    } else {
        resolve_program(sys, &argv[0])?
    };
    let _g = lock_book(dir);
    let mut b = load(dir);
    let Some(e) = open_for(&mut b, &c.account.id) else {
        return Err("you have no open request to queue it with".into());
    };
    if e.item.state != GrantState::Requested {
        return Err("your request isn't waiting for approval".into());
    }
    if e.item.command.is_some() {
        return Err("a command is queued with this request already".into());
    }
    let mut full = vec![program];
    full.extend(argv[1..].iter().cloned());
    tracing::info!(account = %c.account.name, command = %display_argv(&full), "command queued with an admin request");
    e.item.command = Some(QueuedCommand {
        argv: full,
        cwd,
        program_sha256: Some(sha),
        state: CommandRunState::Queued,
        started_at: None,
        finished_at: None,
        exit_code: None,
        output_tail: None,
        detail: None,
        launch: windows,
        via: None,
    });
    e.dirty = true;
    save(dir, &b).map_err(|e| format!("{e:#}"))?;
    Ok(view(&b, sys, caller, setting, enrolled))
}

/// Windows: the program the user wants to open as administrator: an absolute path to a file
/// (the right-click entry passes it). Its hash is shown to the approver with the path. Nothing
/// runs as SYSTEM: the user's tray opens it with the Windows prompt once approved.
fn windows_program(sys: &dyn Sys, path: &str) -> Result<(String, String), String> {
    let absolute = path.len() > 3 && (path.as_bytes()[1] == b':' || path.starts_with("\\\\"));
    if !absolute {
        return Err("give the program's full path".into());
    }
    let bytes = sys
        .read(Path::new(path))
        .map_err(|e| format!("reading {path}: {e}"))?
        .ok_or_else(|| format!("{path} doesn't exist"))?;
    Ok((path.to_string(), mdm_core::secrets::sha256_hex(&bytes)))
}

/// `admin_launched` (Windows): the caller's tray opened the queued program after the approval.
pub fn launched(
    dir: &Path,
    sys: &dyn Sys,
    caller: Option<&Caller>,
    setting: Option<&Setting>,
    enrolled: bool,
) -> Result<AdminAccess, String> {
    let c = caller.ok_or("the agent couldn't tell who you are")?;
    let _g = lock_book(dir);
    let mut b = load(dir);
    let e = b
        .entries
        .iter_mut()
        .rev()
        .find(|e| e.item.account.id.eq_ignore_ascii_case(&c.account.id))
        .filter(|e| e.item.state == GrantState::Granted)
        .ok_or("no granted request")?;
    let q = e
        .item
        .command
        .as_mut()
        .filter(|q| q.launch && !q.from_prompt() && q.state == CommandRunState::Queued)
        .ok_or("no program waiting to be opened")?;
    q.state = CommandRunState::Done;
    q.started_at = Some(Utc::now());
    q.finished_at = q.started_at;
    q.detail = Some("opened in the user's session with the administrator prompt".into());
    e.dirty = true;
    tracing::info!(account = %c.account.name, "queued program opened by the user's session");
    save(dir, &b).map_err(|e| format!("{e:#}"))?;
    Ok(view(&b, sys, caller, setting, enrolled))
}

/// `admin_prompt` (Windows): the administrator prompt's Ask IT tile asks for the user signed
/// in to the prompt's session. The program comes from Windows (the prompt's own elevation
/// request), never from the caller: it must be a local file, which is hashed for the approver.
/// Without a grant, a request is made with the program attached (an automatic grant starts it
/// at once); during a grant of this agent the program is started straight away (recorded in the
/// grant's `launches`).
#[allow(clippy::too_many_arguments)]
pub fn prompt_request(
    dir: &Path,
    sys: &dyn Sys,
    caller: Option<&Caller>,
    setting: Option<&Setting>,
    enrolled: bool,
    minutes: Option<u32>,
    reason: Option<&str>,
    now: DateTime<Utc>,
) -> Result<AdminAccess, String> {
    let c = caller.ok_or("the agent couldn't tell who you are")?;
    let p = c
        .prompt
        .ok_or("only the Windows administrator prompt asks this way")?;
    if sys.platform() != Platform::Windows {
        return Err("only on Windows".into());
    }
    if !setting.is_some_and(|s| s.uac_tile && s.allow_requests) {
        return Err(
            "your IT department hasn't turned on Ask IT in the administrator prompt".into(),
        );
    }
    let argv = sys
        .prompt_program(p.consent_pid)
        .map_err(|e| format!("Windows didn't say which program asked ({e})"))?;
    valid_argv(&argv).map_err(String::from)?;
    let (program, sha) = windows_program(sys, &argv[0])?;
    let mut full = vec![program];
    full.extend(argv[1..].iter().cloned());
    // During a grant of ours: start it now, no new request.
    {
        let _g = lock_book(dir);
        let mut b = load(dir);
        if let Some(e) = open_for(&mut b, &c.account.id) {
            match e.item.state {
                GrantState::Granted => {
                    if e.item.launches.len() >= MAX_LAUNCHES {
                        return Err("too many programs started during this grant".into());
                    }
                    tracing::info!(account = %c.account.name, command = %display_argv(&full), "program asked for from the administrator prompt during a grant");
                    e.item.launches.push(Launch {
                        id: Uuid::now_v7(),
                        argv: full,
                        program_sha256: Some(sha),
                        state: CommandRunState::Queued,
                        started_at: None,
                        detail: None,
                    });
                    e.prompt_session = Some(p.session);
                    e.dirty = true;
                    save(dir, &b).map_err(|e| format!("{e:#}"))?;
                    return Ok(view(&b, sys, caller, setting, enrolled));
                }
                GrantState::Requested => {
                    return Err(
                        "you have a request waiting for IT already; it starts its program once approved"
                            .into(),
                    );
                }
                _ => {}
            }
        }
    }
    tracing::info!(account = %c.account.name, command = %display_argv(&full), "admin rights asked for from the administrator prompt");
    request_with(
        dir,
        sys,
        caller,
        setting,
        enrolled,
        minutes,
        reason,
        now,
        Some(QueuedCommand {
            argv: full,
            cwd: None,
            program_sha256: Some(sha),
            state: CommandRunState::Queued,
            started_at: None,
            finished_at: None,
            exit_code: None,
            output_tail: None,
            detail: None,
            launch: true,
            via: Some(VIA_UAC_PROMPT.into()),
        }),
    )
}

/// A program the agent starts from the administrator prompt (Windows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueLaunch {
    pub request_id: Uuid,
    /// `None`: the request's own program (`command`); otherwise one of its `launches`.
    pub launch_id: Option<Uuid>,
    pub account_id: String,
    pub session: Option<u32>,
    pub argv: Vec<String>,
    pub program_sha256: Option<String>,
}

/// Programs from the administrator prompt whose request is granted and that haven't started:
/// marked `running` first (so they never start twice, not even after a crash) and returned for
/// [`start_launch`]. One found `running` from before a restart is marked failed.
pub fn take_due_launches(dir: &Path, first_look: bool) -> Vec<DueLaunch> {
    let mut due = vec![];
    let _ = with_book(dir, |b| {
        let now = Utc::now();
        for e in &mut b.entries {
            let granted = e.item.state == GrantState::Granted;
            let (rid, acct, session) = (
                e.item.request_id,
                e.item.account.id.clone(),
                e.prompt_session,
            );
            if let Some(c) = e.item.command.as_mut().filter(|c| c.from_prompt()) {
                if first_look && c.state == CommandRunState::Running {
                    c.state = CommandRunState::Failed;
                    c.detail =
                        Some("the agent stopped while starting it; not started again".into());
                    c.finished_at = Some(now);
                    e.dirty = true;
                } else if granted && c.state == CommandRunState::Queued {
                    c.state = CommandRunState::Running;
                    c.started_at = Some(now);
                    e.dirty = true;
                    due.push(DueLaunch {
                        request_id: rid,
                        launch_id: None,
                        account_id: acct.clone(),
                        session,
                        argv: c.argv.clone(),
                        program_sha256: c.program_sha256.clone(),
                    });
                }
            }
            for l in &mut e.item.launches {
                if first_look && l.state == CommandRunState::Running {
                    l.state = CommandRunState::Failed;
                    l.detail =
                        Some("the agent stopped while starting it; not started again".into());
                    e.dirty = true;
                } else if granted && l.state == CommandRunState::Queued {
                    l.state = CommandRunState::Running;
                    l.started_at = Some(now);
                    e.dirty = true;
                    due.push(DueLaunch {
                        request_id: rid,
                        launch_id: Some(l.id),
                        account_id: acct.clone(),
                        session,
                        argv: l.argv.clone(),
                        program_sha256: l.program_sha256.clone(),
                    });
                }
            }
        }
    });
    due
}

/// Start one program from the administrator prompt as its user, elevated, in their session:
/// only while the grant still lasts, and only when the file still has the hash the approver saw.
pub fn start_launch(dir: &Path, sys: &dyn Sys, d: &DueLaunch) {
    let still_granted = {
        let _g = lock_book(dir);
        load(dir)
            .entries
            .iter()
            .any(|e| e.item.request_id == d.request_id && e.item.state == GrantState::Granted)
    };
    let now_sha = d
        .argv
        .first()
        .and_then(|p| sys.read(Path::new(p)).ok().flatten())
        .map(|b| mdm_core::secrets::sha256_hex(&b));
    let result = if !still_granted {
        Err("the grant ended before it started".to_string())
    } else if now_sha.is_none() || now_sha != d.program_sha256 {
        Err(format!(
            "{} changed since it was asked for; not started",
            d.argv[0]
        ))
    } else if let Some(session) = d.session {
        sys.start_elevated(&d.account_id, session, &d.argv, None)
            .map_err(|e| format!("starting it failed: {e}"))
    } else {
        Err("the agent doesn't know the user's session".into())
    };
    match &result {
        Ok(pid) => {
            tracing::info!(command = %display_argv(&d.argv), pid, "program from the administrator prompt started elevated")
        }
        Err(e) => {
            tracing::warn!(command = %display_argv(&d.argv), error = %e, "program from the administrator prompt not started")
        }
    }
    let _ = with_book(dir, |b| {
        let Some(e) = b
            .entries
            .iter_mut()
            .find(|e| e.item.request_id == d.request_id)
        else {
            return;
        };
        let (state, detail) = match &result {
            Ok(pid) => (
                CommandRunState::Done,
                format!("started as the user, elevated (process {pid})"),
            ),
            Err(m) => (CommandRunState::Failed, short(m)),
        };
        match d.launch_id {
            None => {
                if let Some(c) = e.item.command.as_mut() {
                    c.state = state;
                    c.finished_at = Some(Utc::now());
                    c.detail = Some(detail);
                }
            }
            Some(id) => {
                if let Some(l) = e.item.launches.iter_mut().find(|l| l.id == id) {
                    l.state = state;
                    l.detail = Some(detail);
                }
            }
        }
        e.dirty = true;
    });
}

/// Start what is due now (after a request from the prompt was granted at once, or an approval).
pub fn launch_due(dir: &Path, sys: &dyn Sys, first_look: bool) {
    for d in take_due_launches(dir, first_look) {
        start_launch(dir, sys, &d);
    }
}

/// Queued commands whose request was granted and that haven't run: marked `running` (so they
/// never run twice, not even after a crash) and returned for [`run_command`]. A command found
/// `running` from before a restart is marked failed, never run again.
pub fn take_due_commands(dir: &Path, first_look: bool) -> Vec<Uuid> {
    let mut due = vec![];
    let _ = with_book(dir, |b| {
        for e in &mut b.entries {
            let Some(c) = e.item.command.as_mut() else {
                continue;
            };
            if first_look && c.state == CommandRunState::Running {
                c.state = CommandRunState::Failed;
                c.detail = Some("the agent stopped while it ran; not run again".into());
                c.finished_at = Some(Utc::now());
                e.dirty = true;
            } else if c.state == CommandRunState::Queued
                && !c.launch
                && e.item.state == GrantState::Granted
                && e.item.approval == Some(Approval::Admin)
            {
                c.state = CommandRunState::Running;
                c.started_at = Some(Utc::now());
                e.dirty = true;
                due.push(e.item.request_id);
            }
        }
    });
    due
}

/// Run one queued command as root: the program checked again against the hash taken when it was
/// queued, no shell, a clean environment with the system PATH, its working directory, no input,
/// stopped after [`COMMAND_TIMEOUT_SECS`]. The full output goes to a root-only log on the device;
/// the exit code and the last lines are reported. Blocks while the command runs.
pub fn run_command(dir: &Path, sys: &dyn Sys, rid: Uuid) {
    let cmd = {
        let _g = lock_book(dir);
        load(dir)
            .entries
            .into_iter()
            .find(|e| e.item.request_id == rid)
            .and_then(|e| e.item.command)
    };
    let Some(cmd) = cmd.filter(|c| c.state == CommandRunState::Running) else {
        return;
    };
    let finish =
        |state: CommandRunState, exit: Option<i32>, tail: Option<String>, detail: String| {
            let _ = with_book(dir, |b| {
                if let Some(e) = b.entries.iter_mut().find(|e| e.item.request_id == rid) {
                    if let Some(c) = e.item.command.as_mut() {
                        c.state = state;
                        c.exit_code = exit;
                        c.output_tail = tail.clone();
                        c.detail = Some(detail.clone());
                        c.finished_at = Some(Utc::now());
                        e.dirty = true;
                    }
                }
            });
        };
    let program = cmd.argv[0].clone();
    let now_sha = sys
        .read(Path::new(&program))
        .ok()
        .flatten()
        .map(|b| mdm_core::secrets::sha256_hex(&b));
    if program.contains('=') || now_sha.is_none() || now_sha != cmd.program_sha256 {
        finish(
            CommandRunState::Failed,
            None,
            None,
            format!("{program} changed since the command was queued; not run"),
        );
        return;
    }
    let timeout = COMMAND_TIMEOUT_SECS.to_string();
    let path_env = format!("PATH={SYSTEM_PATH}");
    let cwd = cmd.cwd.clone().unwrap_or_else(|| "/".into());
    let mut args: Vec<&str> = vec![
        "--kill-after=30",
        &timeout,
        "env",
        "-i",
        "-C",
        &cwd,
        // `--` ends env's options; NAME=VALUE pairs still follow it, then the program (which
        // therefore must not contain `=`, checked when it was queued and again below).
        "--",
        &path_env,
        "HOME=/root",
        "LANG=C.UTF-8",
        "DEBIAN_FRONTEND=noninteractive",
    ];
    args.extend(cmd.argv.iter().map(String::as_str));
    tracing::info!(command = %display_argv(&cmd.argv), "running a queued command as root");
    let log = crate::state::log_dir().join(format!("admin-run-{rid}.log"));
    match sys.run("timeout", &args) {
        Ok(o) => {
            let all = format!("{}{}", o.stdout, o.stderr);
            let _ = sys.write(
                &log,
                format!("$ {}\n{all}\nexit {}\n", display_argv(&cmd.argv), o.code).as_bytes(),
                0o600,
            );
            let tail: String = {
                let chars: Vec<char> = all.chars().collect();
                chars[chars.len().saturating_sub(2000)..].iter().collect()
            };
            let (state, detail) = match o.code {
                124 | 137 => (
                    CommandRunState::Failed,
                    format!(
                        "stopped after {} seconds; log {}",
                        COMMAND_TIMEOUT_SECS,
                        log.display()
                    ),
                ),
                _ => (CommandRunState::Done, format!("log {}", log.display())),
            };
            finish(state, Some(o.code), Some(tail), detail);
        }
        Err(e) => finish(
            CommandRunState::Failed,
            None,
            None,
            format!("couldn't start: {e}"),
        ),
    }
}

/// The service's uptime (seconds) when each grant was last looked at in this process.
pub type Clock = HashMap<Uuid, u64>;

/// End what is due: grants whose time ran out, every grant when the policy no longer has the
/// setting (`policy` = `Some(None)`; `None` = policy unknown, leave them), requests nobody
/// decided in time. Drops closed requests after a day. `uptime` is the service's monotonic
/// uptime in seconds. Returns whether anything changed.
pub fn tick(
    dir: &Path,
    sys: &dyn Sys,
    policy: Option<Option<&Setting>>,
    clock: &mut Clock,
    uptime: u64,
    now: DateTime<Utc>,
) -> Result<bool> {
    let _g = lock_book(dir);
    let mut b = load(dir);
    if b.entries.is_empty() {
        return Ok(false);
    }
    let mut changed = false;
    let disabled = matches!(policy, Some(None));
    for e in &mut b.entries {
        match e.item.state {
            GrantState::Granted => {
                let id = e.item.request_id;
                let elapsed = match clock.get(&id) {
                    // Seen before in this process: the monotonic uptime, which no clock
                    // change moves.
                    Some(seen) => uptime.saturating_sub(*seen) as i64,
                    // First look in this process (agent restart, reboot): the clock's word,
                    // never negative.
                    None => e
                        .last_tick
                        .map(|t| (now - t).num_seconds().max(0))
                        .unwrap_or(0),
                };
                clock.insert(id, uptime);
                if elapsed > 0 || e.last_tick != Some(now) {
                    e.remaining_secs -= elapsed;
                    e.last_tick = Some(now);
                    changed = true;
                }
                let over = e.remaining_secs <= 0 || e.item.expires_at.is_some_and(|x| now >= x);
                let reason = if disabled {
                    Some(RemovedReason::Policy)
                } else if over {
                    Some(RemovedReason::Expired)
                } else {
                    None
                };
                if let Some(r) = reason {
                    match finish(sys, e, r, now) {
                        Ok(()) => {
                            clock.remove(&id);
                        }
                        Err(err) => {
                            tracing::warn!(error = %format!("{err:#}"), account = %e.item.account.name, "couldn't remove temporary admin rights; retrying")
                        }
                    }
                    changed = true;
                }
            }
            GrantState::Requested if disabled || request_lapsed(&e.item, policy.flatten(), now) => {
                e.item.state = if disabled {
                    GrantState::Cancelled
                } else {
                    GrantState::Expired
                };
                e.item.removed_at = Some(now);
                e.dirty = true;
                changed = true;
            }
            _ => {}
        }
    }
    let before = b.entries.len();
    b.entries.retain(|e| {
        let closed_at = e.item.removed_at.unwrap_or(e.item.requested_at);
        !(e.item.state.is_final()
            && !e.dirty
            && now - closed_at > Duration::hours(KEEP_CLOSED_HOURS))
    });
    changed |= b.entries.len() != before;
    if changed {
        save(dir, &b)?;
    }
    Ok(changed)
}

/// A request nobody decided is past its time: the expiry it was made with, or (made before the
/// setting had one) the current setting's `request_expiry_minutes` after it was made.
fn request_lapsed(i: &Item, setting: Option<&Setting>, now: DateTime<Utc>) -> bool {
    let at = i.request_expires_at.unwrap_or_else(|| {
        let minutes = setting
            .map(|s| s.request_expiry_minutes)
            .unwrap_or(mdm_core::admin_access::REQUEST_HOURS as u32 * 60);
        i.requested_at + Duration::minutes(minutes as i64)
    });
    now >= at
}

/// End every grant and open request (unenroll).
pub fn end_all(dir: &Path, sys: &dyn Sys, now: DateTime<Utc>) -> Vec<String> {
    let mut problems = vec![];
    let _ = with_book(dir, |b| {
        for e in &mut b.entries {
            match e.item.state {
                GrantState::Granted => {
                    if let Err(err) = finish(sys, e, RemovedReason::Unenroll, now) {
                        problems.push(format!("admin rights of {}: {err:#}", e.item.account.name));
                    }
                }
                GrantState::Requested => {
                    e.item.state = GrantState::Cancelled;
                    e.item.removed_at = Some(now);
                }
                _ => {}
            }
        }
    });
    problems
}

/// Report what changed and what still waits for a decision; apply the decisions. Part of the
/// sync round, after commands ran.
pub async fn sync(client: &Client, dir: &Path) -> Result<()> {
    let items: Vec<Item> = {
        let _g = lock_book(dir);
        load(dir)
            .entries
            .iter()
            .filter(|e| e.dirty || e.item.state == GrantState::Requested)
            .map(|e| e.item.clone())
            .collect()
    };
    if items.is_empty() {
        return Ok(());
    }
    // What was sent, whole: a change to a command or launch (running -> done) while the report
    // was on its way must stay to be reported, not only a change of the grant's state.
    let sent: Vec<Item> = items.clone();
    let resp = client
        .post("/device/v1/admin-access/report", &Report { items })
        .await?;
    if resp.status == reqwest::StatusCode::NOT_FOUND {
        // A server from before temporary admin rights: requests can't reach anyone.
        with_book(dir, |b| {
            for e in &mut b.entries {
                if e.item.state == GrantState::Requested {
                    e.item.state = GrantState::Failed;
                    e.item.detail = Some("the MDM server doesn't take admin requests yet".into());
                }
                e.dirty = false;
            }
        })?;
        return Ok(());
    }
    let r: ReportResponse = resp.ok()?.json()?;
    with_book(dir, |b| {
        for e in &mut b.entries {
            // Confirmed unless it changed again while the report was on its way.
            if sent.contains(&e.item) {
                e.dirty = false;
            }
        }
        for d in &r.decisions {
            let Some(e) = b.entries.iter_mut().find(|e| {
                e.item.request_id == d.request_id && e.item.state == GrantState::Requested
            }) else {
                continue;
            };
            match d.status {
                DecisionStatus::Denied => {
                    e.item.state = GrantState::Denied;
                    e.item.removed_at = Some(Utc::now());
                    e.note = d.note.clone();
                    tracing::info!(account = %e.item.account.name, "temporary admin request denied");
                }
                DecisionStatus::Expired => {
                    e.item.state = GrantState::Expired;
                    e.item.removed_at = Some(Utc::now());
                }
                // Approved: the signed grant_admin command does the rest.
                _ => {}
            }
        }
    })?;
    Ok(())
}

/// The rights of the setting's users, checked every [`TICK_SECS`] by the service.
pub async fn watch(store: crate::state::Store, sys: std::sync::Arc<dyn Sys>) {
    let mut clock = Clock::new();
    let started = std::time::Instant::now();
    loop {
        let uptime = started.elapsed().as_secs();
        let st = store.load().ok().flatten();
        let now = Utc::now();
        let r = match &st {
            Some(st) => {
                let merged = crate::agent::held_merged(st, sys.platform());
                let s = setting(&merged);
                tick(
                    &store.dir,
                    sys.as_ref(),
                    Some(s.as_ref()),
                    &mut clock,
                    uptime,
                    now,
                )
            }
            None => {
                // Not enrolled (any more): nothing may stay granted.
                let p = end_all(&store.dir, sys.as_ref(), now);
                if p.is_empty() {
                    Ok(false)
                } else {
                    Err(anyhow::anyhow!(p.join("; ")))
                }
            }
        };
        if let Err(e) = r {
            tracing::warn!(error = %format!("{e:#}"), "temporary admin rights check");
        }
        // Queued commands of approved requests run in the background (they may take a while).
        if st.is_some() && sys.platform() == Platform::Linux {
            for rid in take_due_commands(&store.dir, uptime < TICK_SECS) {
                let (dir, sys) = (store.dir.clone(), sys.clone());
                tokio::task::spawn_blocking(move || run_command(&dir, sys.as_ref(), rid));
            }
        }
        // Programs asked for from the administrator prompt start once granted (Windows).
        if st.is_some() && sys.platform() == Platform::Windows {
            let (dir, sys, first) = (store.dir.clone(), sys.clone(), uptime < TICK_SECS);
            tokio::task::spawn_blocking(move || launch_due(&dir, sys.as_ref(), first));
        }
        tokio::time::sleep(std::time::Duration::from_secs(TICK_SECS)).await;
    }
}

/// Requests and grants on this device, for `mdm-agent admin list` run as root/administrator.
pub fn summary(dir: &Path) -> Vec<Item> {
    let _g = lock_book(dir);
    load(dir).entries.into_iter().map(|e| e.item).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use serde_json::json;

    const ANN: &str = "S-1-5-21-1-2-3-1001";

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mdm-admin-{name}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn ann() -> Caller {
        Caller {
            account: Account {
                id: ANN.into(),
                name: format!(
                    "{}\\ann",
                    local_domain(&FakeSys::new(Platform::Windows)).unwrap()
                ),
            },
            groups: vec!["S-1-5-32-545".into(), r"BUILTIN\Users".into()],
            prompt: None,
        }
    }

    fn win() -> FakeSys {
        let s = FakeSys::new(Platform::Windows);
        // Administrators: the built-in admin only.
        s.answer("powershell.exe", 0, "S-1-5-21-1-2-3-500\n");
        s
    }

    fn cmd(ty: mdm_core::policy::CommandType, params: serde_json::Value) -> Command {
        let now = Utc::now();
        Command {
            format: "command@1".into(),
            tenant_id: Uuid::nil(),
            device_id: Uuid::nil(),
            command_id: Uuid::now_v7(),
            command_type: ty,
            params,
            issued_at: now,
            expires_at: now + Duration::hours(1),
        }
    }

    #[test]
    fn request_waits_for_an_admin_then_the_grant_expires() {
        let d = dir("approve");
        let sys = win();
        let s = Setting::from_value(&json!({"max_minutes": 120}));
        let now = Utc::now();
        // Too long, and no reason.
        assert!(request(
            &d,
            &sys,
            Some(&ann()),
            Some(&s),
            true,
            Some(500),
            Some("x"),
            now
        )
        .is_err());
        assert!(request(&d, &sys, Some(&ann()), Some(&s), true, Some(30), None, now).is_err());
        let v = request(
            &d,
            &sys,
            Some(&ann()),
            Some(&s),
            true,
            Some(30),
            Some("install a driver"),
            now,
        )
        .unwrap();
        let cur = v.current.unwrap();
        assert_eq!(cur.state, GrantState::Requested);
        assert!(!v.available, "one open request at a time");
        // Nothing changed on the device yet.
        assert!(!sys.ran().iter().any(|c| c.contains(".Add(")));
        // The admin approves for 20 minutes, but on this device the account never shows up in
        // the group after the add: the agent reports the failure and takes the half-grant back.
        let c = cmd(
            mdm_core::policy::CommandType::GrantAdmin,
            json!({"request_id": cur.request_id, "account": {"id": ANN, "name": "ann"}, "minutes": 20}),
        );
        let (st, detail) = grant_command(&d, &sys, Some(&s), &c, now);
        assert_eq!(st, CommandStatus::Failed, "{detail}");
        let b = load(&d);
        assert_eq!(b.entries[0].item.state, GrantState::Failed);
        assert!(!b.entries[0].added);

        // Again with a device where the add takes effect.
        let d = dir("approve2");
        let v = request(
            &d,
            &sys,
            Some(&ann()),
            Some(&s),
            true,
            Some(30),
            Some("driver"),
            now,
        )
        .unwrap();
        let rid = v.current.unwrap().request_id;
        let c = cmd(
            mdm_core::policy::CommandType::GrantAdmin,
            json!({"request_id": rid, "minutes": 20}),
        );
        let sys3 = AddsSys::new();
        let (st, detail) = grant_command(&d, &sys3, Some(&s), &c, now);
        assert_eq!(st, CommandStatus::Done, "{detail}");
        assert!(sys3.member(ANN));
        // Same command again: nothing more.
        assert_eq!(
            grant_command(&d, &sys3, Some(&s), &c, now).0,
            CommandStatus::Done
        );
        // 19 minutes later (an agent restart: the clock's word): still granted.
        let mut clock = Clock::new();
        tick(
            &d,
            &sys3,
            Some(Some(&s)),
            &mut clock,
            0,
            now + Duration::minutes(19),
        )
        .unwrap();
        assert!(sys3.member(ANN));
        // Two more minutes of uptime: removed, reported as expired.
        tick(
            &d,
            &sys3,
            Some(Some(&s)),
            &mut clock,
            120,
            now + Duration::minutes(21),
        )
        .unwrap();
        assert!(!sys3.member(ANN));
        let e = &load(&d).entries[0];
        assert_eq!(e.item.state, GrantState::Removed);
        assert_eq!(e.item.removed_reason, Some(RemovedReason::Expired));
        assert!(e.dirty);
    }

    #[test]
    fn clock_turned_back_doesnt_extend_a_grant() {
        let d = dir("clock");
        let sys = AddsSys::new();
        let s = Setting::from_value(
            &json!({"auto_approve_accounts": ["ann"], "require_reason": false}),
        );
        let now = Utc::now();
        let v = request(&d, &sys, Some(&ann()), Some(&s), true, Some(10), None, now).unwrap();
        assert_eq!(v.current.unwrap().state, GrantState::Granted);
        assert!(sys.member(ANN));
        // 6 minutes pass, then the user sets the clock back an hour: the uptime countdown keeps
        // going.
        let mut clock = Clock::new();
        tick(
            &d,
            &sys,
            Some(Some(&s)),
            &mut clock,
            360,
            now + Duration::minutes(6),
        )
        .unwrap();
        tick(
            &d,
            &sys,
            Some(Some(&s)),
            &mut clock,
            420,
            now - Duration::minutes(60),
        )
        .unwrap();
        assert!(sys.member(ANN));
        tick(
            &d,
            &sys,
            Some(Some(&s)),
            &mut clock,
            660,
            now - Duration::minutes(56),
        )
        .unwrap();
        assert!(!sys.member(ANN), "10 minutes of countdown used up");
        let e = load(&d).entries.pop().unwrap();
        assert_eq!(e.item.removed_reason, Some(RemovedReason::Expired));
    }

    #[test]
    fn auto_approval_limits_and_policy_removal() {
        let d = dir("auto");
        let sys = AddsSys::new();
        let s = Setting::from_value(&json!({
            "auto_approve_groups": ["BUILTIN\\Users"], "auto_approve_max_minutes": 15,
            "require_reason": false
        }));
        let now = Utc::now();
        // Longer than the automatic limit: waits for an admin.
        let v = request(&d, &sys, Some(&ann()), Some(&s), true, Some(30), None, now).unwrap();
        assert_eq!(v.current.as_ref().unwrap().state, GrantState::Requested);
        assert!(v.auto_approve);
        end(&d, &sys, Some(&ann()), Some(&s), true, now).unwrap();
        let v = request(&d, &sys, Some(&ann()), Some(&s), true, Some(15), None, now).unwrap();
        let cur = v.current.unwrap();
        assert_eq!(cur.state, GrantState::Granted);
        assert_eq!(cur.approval, Some(Approval::Auto));
        assert!(sys.member(ANN));
        // The setting is removed from the policy: rights end at once.
        let mut clock = Clock::new();
        tick(
            &d,
            &sys,
            Some(None),
            &mut clock,
            0,
            now + Duration::minutes(1),
        )
        .unwrap();
        assert!(!sys.member(ANN));
        let e = load(&d).entries.pop().unwrap();
        assert_eq!(e.item.removed_reason, Some(RemovedReason::Policy));
    }

    #[test]
    fn refuses_admins_and_system_accounts() {
        let d = dir("refuse");
        let sys = AddsSys::new();
        sys.admins.lock().unwrap().push(ANN.into());
        let s = Setting::default();
        let v = status(&d, &sys, Some(&ann()), Some(&s), true);
        assert!(v.already_admin && !v.available);
        let sys = AddsSys::new();
        let system = Caller {
            account: Account {
                id: "S-1-5-18".into(),
                name: r"NT AUTHORITY\SYSTEM".into(),
            },
            groups: vec![],
            prompt: None,
        };
        assert!(!status(&d, &sys, Some(&system), Some(&s), true).available);
        assert!(!status(&d, &sys, Some(&ann()), None, true).available);
        assert!(!status(&d, &sys, Some(&ann()), Some(&s), false).available);
        assert!(!status(&d, &sys, None, Some(&s), true).available);
        let off = Setting::from_value(&json!({"allow_requests": false}));
        assert!(!status(&d, &sys, Some(&ann()), Some(&off), true).available);
    }

    #[test]
    fn console_grant_by_name_and_revoke() {
        let d = dir("console");
        let sys = AddsSys::new();
        let s = Setting::default();
        let now = Utc::now();
        let rid = Uuid::now_v7();
        let c = cmd(
            mdm_core::policy::CommandType::GrantAdmin,
            json!({"request_id": rid, "account": {"name": "ann"}, "minutes": 60}),
        );
        // Without the setting the device refuses.
        assert_eq!(
            grant_command(&d, &sys, None, &c, now).0,
            CommandStatus::Failed
        );
        let (st, detail) = grant_command(&d, &sys, Some(&s), &c, now);
        assert_eq!(st, CommandStatus::Done, "{detail}");
        assert!(sys.member(ANN));
        let r = cmd(
            mdm_core::policy::CommandType::RevokeAdmin,
            json!({"request_id": rid}),
        );
        assert_eq!(revoke_command(&d, &sys, &r, now).0, CommandStatus::Done);
        assert!(!sys.member(ANN));
        let e = load(&d).entries.pop().unwrap();
        assert_eq!(e.item.removed_reason, Some(RemovedReason::Revoked));
        assert_eq!(e.item.approval, Some(Approval::Admin));
    }

    #[test]
    fn crash_after_write_ahead_still_ends_the_grant() {
        let d = dir("crash");
        let sys = AddsSys::new();
        let now = Utc::now();
        // As if the agent died right after adding the account, before finishing the record.
        sys.admins.lock().unwrap().push(ANN.into());
        let b = Book {
            entries: vec![Entry {
                item: Item {
                    request_id: Uuid::now_v7(),
                    account: ann().account,
                    minutes: 5,
                    reason: None,
                    requested_at: now,
                    state: GrantState::Granted,
                    approval: Some(Approval::Auto),
                    command_id: None,
                    granted_at: None,
                    expires_at: None,
                    removed_at: None,
                    removed_reason: None,
                    detail: None,
                    request_expires_at: None,
                    command: None,
                    launches: vec![],
                },
                added: true,
                remaining_secs: 0,
                last_tick: None,
                dirty: true,
                note: None,
                prompt_session: None,
            }],
        };
        save(&d, &b).unwrap();
        let mut clock = Clock::new();
        tick(
            &d,
            &sys,
            Some(Some(&Setting::default())),
            &mut clock,
            0,
            now,
        )
        .unwrap();
        assert!(!sys.member(ANN));
        assert!(end_all(&d, &sys, now).is_empty());
    }

    /// A Linux device with ann (uid 1000) asking, `apt` on the system path owned by root.
    fn linux_with_apt() -> (FakeSys, Caller, Setting) {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/sudoers", "@includedir /etc/sudoers.d\n");
        sys.put("/usr/bin/apt", "apt binary v1");
        sys.answer("id -Gn", 0, "ann users\n");
        sys.answer(
            "stat -L -c %u %a %F -- /usr/bin/apt",
            0,
            "0 755 regular file\n",
        );
        sys.answer(
            "timeout",
            0,
            "Reading package lists...\nhtop is already the newest version\n",
        );
        let c = Caller {
            account: Account {
                id: "uid:1000".into(),
                name: "ann".into(),
            },
            groups: vec![],
            prompt: None,
        };
        let s = Setting::from_value(&json!({"require_reason": false}));
        (sys, c, s)
    }

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn approve_cmd(rid: Uuid, digest: Option<String>) -> Command {
        cmd(
            mdm_core::policy::CommandType::GrantAdmin,
            json!({"request_id": rid, "minutes": 30, "command_digest": digest}),
        )
    }

    fn ask(d: &Path, sys: &dyn Sys, c: &Caller, s: &Setting) -> Uuid {
        request(d, sys, Some(c), Some(s), true, Some(30), None, Utc::now())
            .unwrap()
            .current
            .unwrap()
            .request_id
    }

    #[test]
    fn queued_command_runs_once_when_the_approval_names_it() {
        let d = dir("queue");
        let (sys, c, s) = linux_with_apt();
        let apt = argv(&["apt", "install", "-y", "htop"]);
        // Only with an open request, only programs on the system path or absolute ones.
        assert!(queue_command(&d, &sys, Some(&c), Some(&s), true, &apt, None).is_err());
        let rid = ask(&d, &sys, &c, &s);
        assert!(queue_command(&d, &sys, Some(&c), Some(&s), true, &argv(&["./x"]), None).is_err());
        assert!(
            queue_command(&d, &sys, Some(&c), Some(&s), true, &argv(&["nosuch"]), None).is_err()
        );
        let off = Setting::from_value(&json!({"queued_commands": false}));
        assert!(queue_command(&d, &sys, Some(&c), Some(&off), true, &apt, None).is_err());
        let a = queue_command(&d, &sys, Some(&c), Some(&s), true, &apt, Some("/home/ann")).unwrap();
        let q = a.current.unwrap().command.unwrap();
        assert_eq!(q.argv, argv(&["/usr/bin/apt", "install", "-y", "htop"]));
        assert_eq!(q.state, CommandRunState::Queued);
        assert!(
            queue_command(&d, &sys, Some(&c), Some(&s), true, &apt, None).is_err(),
            "one per request"
        );
        // Nothing runs before the approval.
        assert!(take_due_commands(&d, false).is_empty());
        // The approval names the command: granted, then it runs once, as root, without a shell.
        let digest = mdm_core::admin_access::command_digest(&q);
        let (st, detail) = grant_command(
            &d,
            &sys,
            Some(&s),
            &approve_cmd(rid, Some(digest)),
            Utc::now(),
        );
        assert_eq!(st, CommandStatus::Done, "{detail}");
        assert_eq!(take_due_commands(&d, false), vec![rid]);
        assert!(take_due_commands(&d, false).is_empty(), "never twice");
        run_command(&d, &sys, rid);
        let ran = sys
            .ran()
            .into_iter()
            .find(|l| l.starts_with("timeout"))
            .unwrap();
        assert_eq!(
            ran,
            "timeout --kill-after=30 3600 env -i -C /home/ann -- PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive /usr/bin/apt install -y htop"
        );
        let e = load(&d).entries.pop().unwrap();
        let q = e.item.command.unwrap();
        assert_eq!(q.state, CommandRunState::Done);
        assert_eq!(q.exit_code, Some(0));
        assert!(q.output_tail.unwrap().contains("newest version"));
        assert!(e.dirty);
        assert!(sys
            .file(
                &crate::state::log_dir()
                    .join(format!("admin-run-{rid}.log"))
                    .to_string_lossy()
            )
            .is_some());
    }

    #[test]
    fn queued_command_guards() {
        // An approval without the command's digest grants the rights but never runs it.
        let d = dir("queue-nodigest");
        let (sys, c, s) = linux_with_apt();
        let rid = ask(&d, &sys, &c, &s);
        let up = argv(&["apt", "upgrade"]);
        queue_command(&d, &sys, Some(&c), Some(&s), true, &up, None).unwrap();
        grant_command(&d, &sys, Some(&s), &approve_cmd(rid, None), Utc::now());
        assert!(take_due_commands(&d, false).is_empty());
        let q = load(&d).entries.pop().unwrap().item.command.unwrap();
        assert_eq!(q.state, CommandRunState::Skipped);

        // The program changed after it was queued: not run.
        let d = dir("queue-changed");
        let (sys, c, s) = linux_with_apt();
        let rid = ask(&d, &sys, &c, &s);
        let q = queue_command(&d, &sys, Some(&c), Some(&s), true, &up, None)
            .unwrap()
            .current
            .unwrap()
            .command
            .unwrap();
        let digest = mdm_core::admin_access::command_digest(&q);
        grant_command(
            &d,
            &sys,
            Some(&s),
            &approve_cmd(rid, Some(digest)),
            Utc::now(),
        );
        sys.put("/usr/bin/apt", "apt binary v2 (swapped)");
        for r in take_due_commands(&d, false) {
            run_command(&d, &sys, r);
        }
        let q = load(&d).entries.pop().unwrap().item.command.unwrap();
        assert_eq!(q.state, CommandRunState::Failed);
        assert!(q.detail.unwrap().contains("changed"));
        assert!(!sys.ran().iter().any(|l| l.starts_with("timeout")));

        // A program the user can change is refused.
        let d = dir("queue-writable");
        let (sys, c, s) = linux_with_apt();
        sys.put("/usr/local/bin/tool", "x");
        sys.answer(
            "stat -L -c %u %a %F -- /usr/local/bin/tool",
            0,
            "1000 755 regular file\n",
        );
        ask(&d, &sys, &c, &s);
        let e =
            queue_command(&d, &sys, Some(&c), Some(&s), true, &argv(&["tool"]), None).unwrap_err();
        assert!(e.contains("owned by root"), "{e}");

        // Denied: skipped. Found running after a restart: failed, never run again.
        let d = dir("queue-denied");
        let (sys, c, s) = linux_with_apt();
        ask(&d, &sys, &c, &s);
        queue_command(&d, &sys, Some(&c), Some(&s), true, &up, None).unwrap();
        with_book(&d, |b| b.entries[0].item.state = GrantState::Denied).unwrap();
        let q = load(&d).entries.pop().unwrap().item.command.unwrap();
        assert_eq!(q.state, CommandRunState::Skipped);
        with_book(&d, |b| {
            b.entries[0].item.command.as_mut().unwrap().state = CommandRunState::Running
        })
        .unwrap();
        assert!(take_due_commands(&d, true).is_empty());
        let q = load(&d).entries.pop().unwrap().item.command.unwrap();
        assert_eq!(q.state, CommandRunState::Failed);

        // Windows: no queued commands.
        let d = dir("queue-win");
        let sys = AddsSys::new();
        let s = Setting::default();
        request(
            &d,
            &sys,
            Some(&ann()),
            Some(&s),
            true,
            Some(30),
            Some("x"),
            Utc::now(),
        )
        .unwrap();
        assert!(queue_command(
            &d,
            &sys,
            Some(&ann()),
            Some(&s),
            true,
            &argv(&["cmd"]),
            None
        )
        .is_err());
    }

    #[test]
    fn windows_queued_program_is_opened_by_the_users_tray() {
        let d = dir("win-launch");
        let sys = AddsSys::new();
        let s = Setting::default();
        let setup = r"C:\Users\ann\Downloads\setup.exe";
        sys.inner.put(setup, "installer bytes");
        let rid = request(
            &d,
            &sys,
            Some(&ann()),
            Some(&s),
            true,
            Some(30),
            Some("x"),
            Utc::now(),
        )
        .unwrap()
        .current
        .unwrap()
        .request_id;
        // A relative path or a missing file is refused.
        assert!(queue_command(
            &d,
            &sys,
            Some(&ann()),
            Some(&s),
            true,
            &argv(&["setup.exe"]),
            None
        )
        .is_err());
        assert!(queue_command(
            &d,
            &sys,
            Some(&ann()),
            Some(&s),
            true,
            &argv(&[r"C:\nope.exe"]),
            None
        )
        .is_err());
        let q = queue_command(
            &d,
            &sys,
            Some(&ann()),
            Some(&s),
            true,
            &argv(&[setup, "/S"]),
            None,
        )
        .unwrap()
        .current
        .unwrap()
        .command
        .unwrap();
        assert!(q.launch, "opened by the user's session, never by the agent");
        let digest = mdm_core::admin_access::command_digest(&q);
        grant_command(
            &d,
            &sys,
            Some(&s),
            &approve_cmd(rid, Some(digest)),
            Utc::now(),
        );
        assert!(sys.member(ANN));
        // The agent's runner leaves it alone; the tray reports that it opened it.
        assert!(take_due_commands(&d, false).is_empty());
        let a = launched(&d, &sys, Some(&ann()), Some(&s), true).unwrap();
        assert_eq!(
            a.current.unwrap().command.unwrap().state,
            CommandRunState::Done
        );
        assert!(
            launched(&d, &sys, Some(&ann()), Some(&s), true).is_err(),
            "only once"
        );
    }

    #[test]
    fn windows_right_click_entry_follows_the_setting() {
        use crate::plugins::Plugin;
        let sys = FakeSys::new(Platform::Windows);
        let key = r"HKLM\SOFTWARE\Classes\exefile\shell\MyDM.RunAsAdmin";
        let a = TemporaryAdmin.apply(&sys, "default", &json!({}), None);
        assert_eq!(a.state, mdm_core::policy::SettingState::Applied);
        assert_eq!(
            sys.reg_get(key, "MUIVerb").unwrap(),
            Some(crate::sys::RegValue::String(VERB_LABEL.into()))
        );
        let cmd = sys.reg_get(&format!(r"{key}\command"), "").unwrap();
        assert!(
            matches!(&cmd, Some(crate::sys::RegValue::ExpandString(c)) if c.contains("--run-as-admin \"%1\" %*")),
            "{cmd:?}"
        );
        assert!(sys
            .reg_get(
                r"HKLM\SOFTWARE\Classes\Msi.Package\shell\MyDM.RunAsAdmin\command",
                ""
            )
            .unwrap()
            .is_some());
        // Again: nothing to change.
        let a = TemporaryAdmin.apply(&sys, "default", &json!({}), a.record.as_ref());
        assert_eq!(a.state, mdm_core::policy::SettingState::Compliant);
        // Requests turned off, or the setting dropped: the entry goes.
        TemporaryAdmin.apply(&sys, "default", &json!({"allow_requests": false}), None);
        assert!(sys
            .ran()
            .iter()
            .any(|c| c == &format!("reg.exe delete {key} /f")));
    }

    #[test]
    fn linux_sudo_wrapper_follows_the_setting() {
        use crate::plugins::Plugin;
        let sys = FakeSys::new(Platform::Linux);
        // Off by default: nothing written.
        TemporaryAdmin.apply(&sys, "default", &json!({}), None);
        assert!(sys.file(SUDO_WRAPPER).is_none());
        let on = json!({"sudo_wrapper": true});
        let a = TemporaryAdmin.apply(&sys, "default", &on, None);
        assert_eq!(a.state, mdm_core::policy::SettingState::Applied);
        let w = sys.file(SUDO_WRAPPER).unwrap();
        assert!(w.starts_with("#!/bin/sh\n"));
        assert!(w.contains("REAL=/usr/bin/sudo"));
        assert!(
            w.contains(r#"case "${1:-}" in ''|-*) exec "$REAL" "$@" ;; esac"#),
            "{w}"
        );
        assert!(w.contains("admin sudo --from-wrapper -- \"$@\""));
        let a = TemporaryAdmin.apply(&sys, "default", &on, a.record.as_ref());
        assert_eq!(a.state, mdm_core::policy::SettingState::Compliant);
        // Turned off or dropped: ours goes.
        TemporaryAdmin
            .remove(&sys, &json!({"sudo_wrapper": true}))
            .unwrap();
        assert!(sys.file(SUDO_WRAPPER).is_none());
        // Someone else's /usr/local/bin/sudo is never replaced or removed.
        sys.put(SUDO_WRAPPER, "#!/bin/sh\nexec /opt/other/sudo \"$@\"\n");
        let a = TemporaryAdmin.apply(&sys, "default", &on, None);
        assert_eq!(a.state, mdm_core::policy::SettingState::Failed);
        TemporaryAdmin.remove(&sys, &json!({})).unwrap();
        assert!(sys.file(SUDO_WRAPPER).unwrap().contains("/opt/other"));
    }

    #[test]
    fn sudoers_rights_from_sudo_l() {
        let full = "Matching Defaults entries for lab on vm:
    env_reset

User lab may run the following commands on vm:
    (ALL) NOPASSWD: ALL
";
        assert!(sudo_lists_full_rights(full));
        assert!(sudo_lists_full_rights(
            "User a may run the following commands on h:
    (ALL : ALL) ALL
"
        ));
        assert!(!sudo_lists_full_rights(
            "User a may run the following commands on h:
    (root) /usr/bin/apt
"
        ));
        assert!(!sudo_lists_full_rights(
            "User a is not allowed to run sudo on h.
"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn sudo_wrapper_is_valid_sh() {
        let f = std::env::temp_dir().join(format!("mdm-sudo-{}", Uuid::now_v7()));
        std::fs::write(&f, sudo_wrapper_text()).unwrap();
        let o = std::process::Command::new("sh")
            .arg("-n")
            .arg(&f)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }

    #[test]
    fn linux_sudoers_rule() {
        let d = dir("linux");
        let sys = FakeSys::new(Platform::Linux);
        sys.put(
            "/etc/sudoers",
            "Defaults env_reset\n@includedir /etc/sudoers.d\n",
        );
        sys.answer("id -Gn", 0, "ann users\n");
        sys.answer(
            "getent passwd",
            0,
            "ann:x:1000:1000:Ann:/home/ann:/bin/bash\n",
        );
        let caller = linux_caller(&sys, 1000).unwrap();
        assert_eq!(caller.account.id, "uid:1000");
        assert_eq!(caller.groups, vec!["ann", "users"]);
        let s = Setting::from_value(
            &json!({"auto_approve_accounts": ["ann"], "require_reason": false}),
        );
        let now = Utc::now();
        let v = request(&d, &sys, Some(&caller), Some(&s), true, Some(30), None, now).unwrap();
        assert_eq!(v.current.unwrap().state, GrantState::Granted);
        let rule = sys.file("/etc/sudoers.d/mydm-temp-1000").unwrap();
        assert!(rule.contains("#1000 ALL=(ALL:ALL) ALL"), "{rule}");
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.starts_with("visudo -c -q -f /etc/sudoers.d/mydm-temp-1000.check")));
        end(&d, &sys, Some(&caller), Some(&s), true, now).unwrap();
        assert!(sys.file("/etc/sudoers.d/mydm-temp-1000").is_none());
        // A sudo-group member is an admin already.
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("id -Gn", 0, "bob sudo\n");
        let bob = Account {
            id: "uid:1001".into(),
            name: "bob".into(),
        };
        assert!(already_admin(&sys, &bob).unwrap());
    }

    #[test]
    fn visudo_refusal_leaves_no_rule() {
        let d = dir("visudo");
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/sudoers", "#includedir /etc/sudoers.d\n");
        sys.answer("id -Gn", 0, "ann\n");
        sys.answer("visudo", 1, "parse error");
        let caller = Caller {
            account: Account {
                id: "uid:1000".into(),
                name: "ann".into(),
            },
            groups: vec![],
            prompt: None,
        };
        let s = Setting::from_value(
            &json!({"auto_approve_accounts": ["ann"], "require_reason": false}),
        );
        let v = request(
            &d,
            &sys,
            Some(&caller),
            Some(&s),
            true,
            Some(30),
            None,
            Utc::now(),
        )
        .unwrap();
        let cur = v.current.unwrap();
        assert_eq!(cur.state, GrantState::Failed);
        assert!(sys.file("/etc/sudoers.d/mydm-temp-1000").is_none());
    }

    #[test]
    fn request_expiry_follows_the_setting() {
        let d = dir("expiry");
        let sys = AddsSys::new();
        let s =
            Setting::from_value(&json!({"request_expiry_minutes": 30, "require_reason": false}));
        let now = Utc::now();
        let v = request(&d, &sys, Some(&ann()), Some(&s), true, Some(60), None, now).unwrap();
        let cur = v.current.unwrap();
        assert_eq!(cur.request_expires_at, Some(now + Duration::minutes(30)));
        let mut clock = Clock::new();
        tick(
            &d,
            &sys,
            Some(Some(&s)),
            &mut clock,
            0,
            now + Duration::minutes(29),
        )
        .unwrap();
        assert_eq!(load(&d).entries[0].item.state, GrantState::Requested);
        // A later, longer setting doesn't stretch a request already made.
        let longer = Setting::from_value(&json!({"request_expiry_minutes": 600}));
        tick(
            &d,
            &sys,
            Some(Some(&longer)),
            &mut clock,
            0,
            now + Duration::minutes(31),
        )
        .unwrap();
        let e = load(&d).entries.pop().unwrap();
        assert_eq!(e.item.state, GrantState::Expired);
        assert!(e.dirty, "reported to the server");
        // The user may ask again.
        assert!(status(&d, &sys, Some(&ann()), Some(&s), true).available);
        // A request kept from an older agent (no expiry of its own) uses the current setting.
        let mut i = e.item.clone();
        i.request_expires_at = None;
        i.requested_at = now;
        assert!(!request_lapsed(&i, Some(&s), now + Duration::minutes(29)));
        assert!(request_lapsed(&i, Some(&s), now + Duration::minutes(30)));
        assert!(!request_lapsed(&i, None, now + Duration::hours(23)));
    }

    #[test]
    fn unanswered_requests_expire_and_closed_ones_are_dropped() {
        let d = dir("expire");
        let sys = AddsSys::new();
        let s = Setting::default();
        let then = Utc::now() - Duration::hours(30);
        request(
            &d,
            &sys,
            Some(&ann()),
            Some(&s),
            true,
            Some(30),
            Some("x"),
            then,
        )
        .unwrap();
        let mut clock = Clock::new();
        tick(&d, &sys, Some(Some(&s)), &mut clock, 0, Utc::now()).unwrap();
        assert_eq!(load(&d).entries[0].item.state, GrantState::Expired);
        // Once reported (not dirty) and a day old, it goes.
        with_book(&d, |b| b.entries[0].dirty = false).unwrap();
        tick(
            &d,
            &sys,
            Some(Some(&s)),
            &mut clock,
            0,
            Utc::now() + Duration::hours(25),
        )
        .unwrap();
        assert!(load(&d).entries.is_empty());
    }

    #[test]
    fn powershell_quoting() {
        let q = ps_quote("o’brien'; Remove-Item C:\\ -Recurse #");
        assert!(q.starts_with("([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"));
        let b64 = q.split('\'').nth(1).unwrap();
        assert!(b64
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c)));
        assert!(PS_GROUP.contains(mdm_core::admin_access::ADMINISTRATORS_SID));
    }

    /// A Windows FakeSys whose Administrators group follows the agent's add/remove scripts.
    struct AddsSys {
        inner: FakeSys,
        admins: Mutex<Vec<String>>,
    }

    impl AddsSys {
        fn new() -> Self {
            AddsSys {
                inner: FakeSys::new(Platform::Windows),
                admins: Mutex::new(vec!["S-1-5-21-1-2-3-500".into()]),
            }
        }
        fn member(&self, sid: &str) -> bool {
            self.admins.lock().unwrap().iter().any(|s| s == sid)
        }
    }

    impl Sys for AddsSys {
        fn platform(&self) -> Platform {
            Platform::Windows
        }
        fn read(&self, p: &Path) -> std::io::Result<Option<Vec<u8>>> {
            self.inner.read(p)
        }
        fn write(&self, p: &Path, d: &[u8], m: u32) -> std::io::Result<()> {
            self.inner.write(p, d, m)
        }
        fn remove(&self, p: &Path) -> std::io::Result<()> {
            self.inner.remove(p)
        }
        fn list_dir(&self, p: &Path) -> std::io::Result<Vec<String>> {
            self.inner.list_dir(p)
        }
        fn run(&self, program: &str, args: &[&str]) -> std::io::Result<crate::sys::Output> {
            let script = args.last().copied().unwrap_or("");
            let mut out = String::new();
            if let Some(i) = script.find(".Add('WinNT://") {
                let sid: String = script[i + 14..]
                    .chars()
                    .take_while(|c| *c != '\'')
                    .collect();
                self.admins.lock().unwrap().push(sid);
            } else if let Some(i) = script.find(".Remove('WinNT://") {
                let sid: String = script[i + 17..]
                    .chars()
                    .take_while(|c| *c != '\'')
                    .collect();
                self.admins.lock().unwrap().retain(|s| *s != sid);
            } else if script.contains("Invoke('Members')") {
                out = self.admins.lock().unwrap().join("\n");
            } else if script.contains("NTAccount(") && script.contains(&ps_quote("ann")) {
                out = format!("{ANN}\nPC1\\ann\n");
            }
            let _ = program;
            Ok(crate::sys::Output {
                code: 0,
                stdout: out,
                stderr: String::new(),
            })
        }
        fn run_input(&self, p: &str, a: &[&str], _: &[u8]) -> std::io::Result<crate::sys::Output> {
            self.run(p, a)
        }
        fn reg_get(&self, k: &str, n: &str) -> std::io::Result<Option<crate::sys::RegValue>> {
            self.inner.reg_get(k, n)
        }
        fn reg_set(&self, k: &str, n: &str, v: &crate::sys::RegValue) -> std::io::Result<()> {
            self.inner.reg_set(k, n, v)
        }
        fn reg_delete(&self, k: &str, n: &str) -> std::io::Result<()> {
            self.inner.reg_delete(k, n)
        }
        fn reg_key_exists(&self, k: &str) -> std::io::Result<bool> {
            self.inner.reg_key_exists(k)
        }
        fn exists(&self, p: &Path) -> bool {
            self.inner.exists(p)
        }
        fn prompt_program(&self, pid: u32) -> std::io::Result<Vec<String>> {
            self.inner.prompt_program(pid)
        }
        fn start_elevated(
            &self,
            sid: &str,
            session: u32,
            argv: &[String],
            cwd: Option<&str>,
        ) -> std::io::Result<u32> {
            // Only an administrator gets an elevated token.
            if !self.member(sid) {
                return Err(std::io::Error::other("not an administrator"));
            }
            self.inner.start_elevated(sid, session, argv, cwd)
        }
    }

    const SETUP: &str = r"C:\Users\ann\Downloads\setup tool.exe";

    /// ann at the administrator prompt of session 2 for `setup tool.exe /S`.
    fn at_prompt() -> (AddsSys, Caller) {
        let sys = AddsSys::new();
        sys.inner.put(SETUP, "setup v1");
        sys.inner
            .prompts
            .lock()
            .unwrap()
            .insert(77, vec![SETUP.to_string(), "/S".into()]);
        let mut c = ann();
        c.prompt = Some(PromptCaller {
            consent_pid: 77,
            session: 2,
        });
        (sys, c)
    }

    fn tile_on(extra: serde_json::Value) -> Setting {
        let mut v = json!({"uac_tile": true, "require_reason": false});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        Setting::from_value(&v)
    }

    #[test]
    fn prompt_needs_the_tile_and_the_prompt() {
        let d = dir("prompt-guards");
        let (sys, c) = at_prompt();
        let now = Utc::now();
        // Setting off: refused, and the tile isn't offered.
        let off = Setting::from_value(&json!({"require_reason": false}));
        assert!(prompt_request(&d, &sys, Some(&c), Some(&off), true, None, None, now).is_err());
        let v = status(&d, &sys, Some(&c), Some(&off), true);
        assert!(!v.uac_tile && v.prompt_program.is_none());
        // Not from the prompt (the tray or any other program): refused.
        let s = tile_on(json!({}));
        let e =
            prompt_request(&d, &sys, Some(&ann()), Some(&s), true, None, None, now).unwrap_err();
        assert!(e.contains("administrator prompt"), "{e}");
        // A prompt for something that isn't a local file: refused.
        let mut other = c.clone();
        other.prompt = Some(PromptCaller {
            consent_pid: 99,
            session: 2,
        });
        assert!(prompt_request(&d, &sys, Some(&other), Some(&s), true, None, None, now).is_err());
        assert!(load(&d).entries.is_empty());
        // The status answers the tile with the program Windows named.
        let v = status(&d, &sys, Some(&c), Some(&s), true);
        assert!(v.uac_tile && v.available);
        assert_eq!(
            v.prompt_program.unwrap(),
            vec![SETUP.to_string(), "/S".into()]
        );
    }

    #[test]
    fn prompt_request_starts_the_program_once_approved() {
        let d = dir("prompt-approve");
        let (sys, c) = at_prompt();
        let s = tile_on(json!({}));
        let v = prompt_request(
            &d,
            &sys,
            Some(&c),
            Some(&s),
            true,
            Some(30),
            None,
            Utc::now(),
        )
        .unwrap();
        let cur = v.current.unwrap();
        assert_eq!(cur.state, GrantState::Requested);
        let q = cur.command.unwrap();
        assert!(q.from_prompt() && q.launch);
        assert_eq!(q.argv, vec![SETUP.to_string(), "/S".into()]);
        assert_eq!(
            q.program_sha256.as_deref(),
            Some(mdm_core::secrets::sha256_hex(b"setup v1").as_str())
        );
        // Asking again from another prompt while it waits: refused.
        assert!(
            prompt_request(&d, &sys, Some(&c), Some(&s), true, None, None, Utc::now()).is_err()
        );
        // Nothing starts before the approval.
        assert!(take_due_launches(&d, false).is_empty());
        // An approval without the digest grants the rights but doesn't start the program.
        let rid = cur.request_id;
        let (st, _) = grant_command(&d, &sys, Some(&s), &approve_cmd(rid, None), Utc::now());
        assert_eq!(st, CommandStatus::Done);
        assert!(take_due_launches(&d, false).is_empty());
        assert!(sys.inner.elevated.lock().unwrap().is_empty());
        end(&d, &sys, Some(&ann()), Some(&s), true, Utc::now()).unwrap();

        // Again, approved with the digest: started once, as ann, elevated, in her session.
        let d = dir("prompt-approve2");
        let (sys, c) = at_prompt();
        let v = prompt_request(
            &d,
            &sys,
            Some(&c),
            Some(&s),
            true,
            Some(30),
            None,
            Utc::now(),
        )
        .unwrap();
        let cur = v.current.unwrap();
        let digest = mdm_core::admin_access::command_digest(cur.command.as_ref().unwrap());
        grant_command(
            &d,
            &sys,
            Some(&s),
            &approve_cmd(cur.request_id, Some(digest)),
            Utc::now(),
        );
        assert!(sys.member(ANN));
        launch_due(&d, &sys, false);
        launch_due(&d, &sys, false);
        let started = sys.inner.elevated.lock().unwrap().clone();
        assert_eq!(
            started,
            vec![(ANN.to_string(), 2, vec![SETUP.to_string(), "/S".into()])]
        );
        let q = load(&d).entries.pop().unwrap().item.command.unwrap();
        assert_eq!(q.state, CommandRunState::Done);
        assert!(q.detail.unwrap().contains("elevated"));
    }

    #[test]
    fn prompt_program_changed_or_grant_over_is_not_started() {
        // The file changed after it was asked for.
        let d = dir("prompt-changed");
        let (sys, c) = at_prompt();
        let s = tile_on(json!({"auto_approve_accounts": ["ann"]}));
        sys.inner.elevated.lock().unwrap().clear();
        prompt_request(
            &d,
            &sys,
            Some(&c),
            Some(&s),
            true,
            Some(30),
            None,
            Utc::now(),
        )
        .unwrap();
        sys.inner.put(SETUP, "setup v2 (swapped)");
        launch_due(&d, &sys, false);
        assert!(sys.inner.elevated.lock().unwrap().is_empty());
        let q = load(&d).entries.pop().unwrap().item.command.unwrap();
        assert_eq!(q.state, CommandRunState::Failed);
        assert!(q.detail.unwrap().contains("changed"));

        // Found `running` after a restart: failed, never started again.
        let d = dir("prompt-restart");
        let (sys, c) = at_prompt();
        prompt_request(
            &d,
            &sys,
            Some(&c),
            Some(&s),
            true,
            Some(30),
            None,
            Utc::now(),
        )
        .unwrap();
        let due = take_due_launches(&d, false);
        assert_eq!(due.len(), 1);
        assert!(take_due_launches(&d, true).is_empty());
        let q = load(&d).entries.pop().unwrap().item.command.unwrap();
        assert_eq!(q.state, CommandRunState::Failed);
        // The grant ended before the start: not started.
        let d = dir("prompt-ended");
        let (sys, c) = at_prompt();
        prompt_request(
            &d,
            &sys,
            Some(&c),
            Some(&s),
            true,
            Some(30),
            None,
            Utc::now(),
        )
        .unwrap();
        let due = take_due_launches(&d, false);
        end(&d, &sys, Some(&ann()), Some(&s), true, Utc::now()).unwrap();
        start_launch(&d, &sys, &due[0]);
        assert!(sys.inner.elevated.lock().unwrap().is_empty());
    }

    #[test]
    fn auto_approved_prompt_starts_at_once_and_later_prompts_during_the_grant() {
        let d = dir("prompt-auto");
        let (sys, c) = at_prompt();
        let s = tile_on(json!({"auto_approve_accounts": ["ann"]}));
        let v = prompt_request(
            &d,
            &sys,
            Some(&c),
            Some(&s),
            true,
            Some(30),
            None,
            Utc::now(),
        )
        .unwrap();
        assert_eq!(v.current.unwrap().state, GrantState::Granted);
        launch_due(&d, &sys, false);
        assert_eq!(sys.inner.elevated.lock().unwrap().len(), 1);
        // A second prompt during the grant: started straight away, recorded as a launch.
        let mmc = r"C:\Windows\System32\mmc.exe";
        sys.inner.put(mmc, "mmc");
        sys.inner
            .prompts
            .lock()
            .unwrap()
            .insert(78, vec![mmc.to_string(), "compmgmt.msc".into()]);
        let mut c2 = c.clone();
        c2.prompt = Some(PromptCaller {
            consent_pid: 78,
            session: 2,
        });
        let v =
            prompt_request(&d, &sys, Some(&c2), Some(&s), true, None, None, Utc::now()).unwrap();
        assert_eq!(v.current.as_ref().unwrap().launches.len(), 1);
        launch_due(&d, &sys, false);
        let started = sys.inner.elevated.lock().unwrap().clone();
        assert_eq!(started.len(), 2);
        assert_eq!(started[1].2, vec![mmc.to_string(), "compmgmt.msc".into()]);
        let item = load(&d).entries.pop().unwrap().item;
        assert_eq!(item.launches[0].state, CommandRunState::Done);
        // The grant ends: a launch still queued is skipped, never started later.
        let mut c3 = c.clone();
        c3.prompt = Some(PromptCaller {
            consent_pid: 78,
            session: 2,
        });
        prompt_request(&d, &sys, Some(&c3), Some(&s), true, None, None, Utc::now()).unwrap();
        end(&d, &sys, Some(&ann()), Some(&s), true, Utc::now()).unwrap();
        assert!(take_due_launches(&d, false).is_empty());
        let item = load(&d).entries.pop().unwrap().item;
        assert_eq!(item.launches[1].state, CommandRunState::Skipped);
    }

    #[test]
    fn tile_registration_follows_the_setting() {
        use crate::plugins::Plugin;
        let sys = FakeSys::new(Platform::Windows);
        let dll = provider_dll();
        // Not installed: the setting fails rather than registering a missing DLL.
        let a = TemporaryAdmin.apply(&sys, "default", &json!({"uac_tile": true}), None);
        assert_eq!(a.state, mdm_core::policy::SettingState::Failed);
        sys.put(&dll, "dll");
        let a = TemporaryAdmin.apply(&sys, "default", &json!({"uac_tile": true}), None);
        assert_eq!(a.state, mdm_core::policy::SettingState::Applied);
        let [class, provider] = provider_keys();
        assert!(sys.reg_key_exists(&provider).unwrap());
        assert_eq!(
            sys.reg_get(&format!("{class}\\InprocServer32"), "")
                .unwrap(),
            Some(crate::sys::RegValue::String(dll.clone()))
        );
        // Turned off: unregistered (reg.exe delete on the real system).
        TemporaryAdmin.apply(&sys, "default", &json!({"uac_tile": false}), None);
        assert!(sys
            .ran()
            .iter()
            .any(|l| l.contains("reg.exe delete") && l.contains("Credential Providers")));
    }
}
