// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Rotating local admin passwords with the credential vault (PLAN.md, "Credential vault: rotating
//! device admin accounts"; docs/contracts/v1.md §13). Setting `desktop.credential_rotation@1`.
//!
//! Each round, for every managed account: report the version and epoch held
//! (`/device/v1/credentials/status`), then rotate when the server asks (rollback, view, console
//! request, unknown version) or locally due (first time, schedule, interrupted rotation).
//!
//! Rotation is **escrow first, then change**: make the password here, seal it to the vault key from
//! the verified key manifest, send it, and only once the server has stored it (and answered with
//! the version number) set it on the account, then report the outcome. A password is never set
//! without a stored copy; without a vault key or a server the account keeps its current password.
//! The password reaches the OS tools on standard input, never as an argument.
//!
//! With `existing: refuse` an account the agent didn't make is never touched, and with
//! `disable_builtin` the built-in Windows Administrator is disabled once the managed account
//! works (docs/design/company-admin-and-default-sign-in.md).

use crate::net::Client;
use crate::plugins::{Applied, Plugin};
use crate::state::{State, VaultAccount, VaultPending};
use crate::sys::{LocalUser, PasswordChange, RegValue, Sys};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::vault::{
    self, AccountReport, AppliedRequest, EscrowRequest, EscrowResponse, RotateReason,
    StatusRequest, StatusResponse,
};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeSet;

pub const SETTING: &str = "desktop.credential_rotation";

/// The setting's value (`schema/settings/desktop.credential_rotation@1.schema.json`).
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default = "builtin")]
    pub account: String,
    #[serde(default = "length")]
    pub length: usize,
    #[serde(default = "yes")]
    pub symbols: bool,
    #[serde(default = "every")]
    pub rotate_every_days: u32,
    #[serde(default = "grace")]
    pub after_view_grace_hours: u32,
    #[serde(default)]
    pub create_if_missing: bool,
    #[serde(default)]
    pub existing: Existing,
    /// Windows: disable the built-in Administrator once this account works.
    #[serde(default)]
    pub disable_builtin: bool,
}

/// What to do with an account of that name which MyDM didn't make.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Existing {
    /// Give it a new password (policies published before the field existed).
    #[default]
    TakeOver,
    /// Leave it alone and report the setting `failed`. A value this agent doesn't know is
    /// treated the same: the direction that changes nothing.
    #[serde(other)]
    Refuse,
}

fn builtin() -> String {
    "builtin".into()
}
fn length() -> usize {
    vault::DEFAULT_LENGTH
}
fn yes() -> bool {
    true
}
fn every() -> u32 {
    30
}
fn grace() -> u32 {
    8
}

impl Config {
    pub fn parse(v: &Value) -> Result<Config, String> {
        let c: Config = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
        if !vault::valid_local_account(&c.account) {
            return Err(format!("`{}` is not a valid account name", c.account));
        }
        if c.disable_builtin && c.account == "builtin" {
            return Err("`disable_builtin` needs another account than the built-in one".into());
        }
        Ok(c)
    }
}

/// The OS account behind a setting's account name.
pub fn os_account(sys: &dyn Sys, account: &str) -> Result<String> {
    if account != "builtin" {
        return Ok(account.to_string());
    }
    match sys.platform() {
        Platform::Windows => {
            // The built-in Administrator (RID 500) under whatever name it has (renamed, localised).
            let o = sys.run(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    if crate::winver::legacy(sys) {
                        // Windows 7 to 8.1: no LocalAccounts module (PowerShell 5.1 from WMF 5.1
                        // doesn't bring it), but WMI has the accounts.
                        LEGACY_BUILTIN
                    } else {
                        "(Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-500' }).Name"
                    },
                ],
            )?;
            let name = o.stdout.trim().to_string();
            if !o.ok() || !vault::valid_local_account(&name) {
                bail!("could not find the built-in administrator: {}", o.text());
            }
            Ok(name)
        }
        _ => Ok("root".into()),
    }
}

/// The built-in Administrator (RID 500) through WMI, for Windows 7 to 8.1.
const LEGACY_BUILTIN: &str = "(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Where-Object { $_.SID -like 'S-1-5-21-*-500' }).Name";

/// Set (or create as an administrator) a local account's password through ADSI, for Windows 7
/// to 8.1. The password comes on standard input, as with the LocalAccounts cmdlets.
fn legacy_set_script(name: &str, create: bool) -> String {
    let set = "$p = [Console]::In.ReadLine(); $c = [ADSI]('WinNT://' + $env:COMPUTERNAME + ',computer'); ";
    if create {
        // UserFlags 0x10201: normal account, logon script, password never expires. The
        // Administrators group by its SID, so a localised name works too.
        format!(
            "{set}$u = $c.Create('User', '{name}'); $u.SetPassword($p); \
             $u.Put('Description', 'Managed by MyDM'); $u.Put('UserFlags', 0x10201); $u.SetInfo(); \
             $g = ([Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\\')[-1]; \
             ([ADSI]('WinNT://' + $env:COMPUTERNAME + '/' + $g + ',group')).Add($u.Path)"
        )
    } else {
        format!("{set}$u = $c.Children.Find('{name}', 'user'); $u.SetPassword($p); $u.SetInfo()")
    }
}

/// Fingerprint of the "Password last set" line of `net user <name>` (Windows 7 to 8.1, where
/// there's no `PasswordLastSet` cmdlet): it is the first line after the first blank one in every
/// language, and changes with every password change.
fn legacy_marker(net_user: &str) -> Option<String> {
    let mut lines = net_user.lines().map(str::trim);
    lines.by_ref().find(|l| l.is_empty())?;
    let line = lines.find(|l| !l.is_empty())?;
    Some(mdm_core::secrets::sha256_hex(line.as_bytes()))
}

fn exists(sys: &dyn Sys, name: &str) -> bool {
    match sys.platform() {
        Platform::Windows => sys.run("net.exe", &["user", name]).is_ok_and(|o| o.ok()),
        _ => sys.run("id", &["-u", name]).is_ok_and(|o| o.ok()),
    }
}

/// Accounts a network install made for MyDM, written by its first-boot script where only SYSTEM
/// or root can write: the registry value `InstalledAccounts`, or one name per line in a file.
const INSTALLED_KEY: &str = r"HKLM\SOFTWARE\MyDM";
const INSTALLED_VALUE: &str = "InstalledAccounts";
const INSTALLED_FILE: &str = "/etc/mydm/installed-accounts";

/// Whether MyDM's network install made the account.
fn installer_made(sys: &dyn Sys, name: &str) -> bool {
    let names: Vec<String> = if sys.platform() == Platform::Windows {
        match sys.reg_get(INSTALLED_KEY, INSTALLED_VALUE) {
            Ok(Some(RegValue::MultiString(v))) => v,
            Ok(Some(RegValue::String(v))) => vec![v],
            _ => vec![],
        }
    } else {
        sys.read_string(std::path::Path::new(INSTALLED_FILE))
            .ok()
            .flatten()
            .map(|t| t.lines().map(|l| l.trim().to_string()).collect())
            .unwrap_or_default()
    };
    names.iter().any(|n| n == name)
}

/// Whether the vault record says the account's password is (or is being) set by this agent, or
/// that the agent made the account.
fn held_owned(h: &VaultAccount) -> bool {
    h.counter.is_some() || h.pending.is_some() || h.made
}

/// Why the account must not be touched: it is there, MyDM didn't make it, and the setting says
/// `refuse`.
fn refused(sys: &dyn Sys, c: &Config, name: &str, owned: bool) -> Option<String> {
    (c.existing == Existing::Refuse && !owned && exists(sys, name) && !installer_made(sys, name))
        .then(|| {
            format!(
                "an account `{name}` that MyDM didn't make is already on this device; it was left \
                 alone. Rename or remove it, choose another name in the policy, or let the policy \
                 take over existing accounts"
            )
        })
}

/// What the plugin has to know about the round: which accounts the vault holds, and whether
/// another setting needs the built-in Administrator.
struct RoundContext {
    owned: BTreeSet<String>,
    /// Accounts whose password is stored in the vault and set.
    set: BTreeSet<String>,
    builtin_wanted: Option<&'static str>,
}

thread_local! {
    static CURRENT: RefCell<Option<RoundContext>> = const { RefCell::new(None) };
}

/// Keeps the round's context current until dropped.
pub struct Entered;

impl Drop for Entered {
    fn drop(&mut self) {
        CURRENT.with(|c| *c.borrow_mut() = None);
    }
}

/// Enter before applying `merged`: the plugin then knows the vault's accounts.
pub fn enter(
    merged: &MergedPolicy,
    vault: &std::collections::BTreeMap<String, VaultAccount>,
) -> Entered {
    let names = |f: &dyn Fn(&VaultAccount) -> bool| {
        vault
            .iter()
            .filter(|(_, h)| f(h))
            .map(|(n, _)| n.clone())
            .collect()
    };
    let ctx = RoundContext {
        owned: names(&held_owned),
        set: names(&|h| h.counter.is_some() && h.pending.is_none()),
        builtin_wanted: builtin_wanted(merged),
    };
    CURRENT.with(|c| *c.borrow_mut() = Some(ctx));
    Entered
}

/// Another setting that decides about the built-in Administrator.
fn builtin_wanted(merged: &MergedPolicy) -> Option<&'static str> {
    if configs(merged).iter().any(|c| c.account == "builtin") {
        return Some("another setting keeps the password of the built-in administrator");
    }
    merged
        .settings
        .iter()
        .any(|m| {
            m.setting.type_name() == "windows.security_policy"
                && !m.setting.value["account"]["EnableAdminAccount"].is_null()
        })
        .then_some("the security policy setting decides whether it is enabled")
}

/// Set (or, when allowed and missing, create as an administrator) `name` with `password`.
/// `admin`: an existing account is (put back) in the administrators group too.
fn set_password(
    sys: &dyn Sys,
    name: &str,
    password: &str,
    create: bool,
    admin: bool,
) -> Result<()> {
    let missing = !exists(sys, name);
    if missing && !create {
        bail!("account `{name}` does not exist");
    }
    let check = |o: crate::sys::Output, what: &str| -> Result<()> {
        if o.ok() {
            Ok(())
        } else {
            bail!("{what} failed ({}): {}", o.code, o.text())
        }
    };
    match sys.platform() {
        Platform::Windows => {
            // The name is validated (letters, digits, _ - . $), so it is safe inside single quotes.
            let script = if crate::winver::legacy(sys) {
                legacy_set_script(name, missing)
            } else if missing {
                format!(
                    "$p = ConvertTo-SecureString ([Console]::In.ReadLine()) -AsPlainText -Force; \
                     New-LocalUser -Name '{name}' -Password $p -PasswordNeverExpires -Description 'Managed by MyDM' | Out-Null; \
                     Add-LocalGroupMember -SID 'S-1-5-32-544' -Member '{name}'"
                )
            } else {
                format!(
                    "$p = ConvertTo-SecureString ([Console]::In.ReadLine()) -AsPlainText -Force; \
                     Set-LocalUser -Name '{name}' -Password $p -ErrorAction Stop{}",
                    if admin {
                        format!("; if (-not (Get-LocalGroupMember -SID 'S-1-5-32-544' -Member '{name}' -ErrorAction SilentlyContinue)) {{ Add-LocalGroupMember -SID 'S-1-5-32-544' -Member '{name}' -ErrorAction Stop }}; exit 0")
                    } else {
                        String::new()
                    }
                )
            };
            let o = sys.run_input(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &script],
                format!("{password}\r\n").as_bytes(),
            )?;
            check(o, "setting the password")
        }
        Platform::Freebsd => {
            if missing {
                check(
                    sys.run(
                        "pw",
                        &["useradd", "-n", name, "-m", "-s", "/bin/sh", "-G", "wheel"],
                    )?,
                    "pw useradd",
                )?;
            }
            // `-h 0`: the password comes on standard input, never on the command line.
            let o = sys.run_input(
                "pw",
                &["usermod", "-n", name, "-h", "0"],
                format!("{password}\n").as_bytes(),
            )?;
            check(o, "pw usermod")
        }
        _ => {
            if missing {
                check(
                    sys.run("useradd", &["-m", "-s", "/bin/bash", name])?,
                    "useradd",
                )?;
            }
            if missing || admin {
                let group = if sys.run("getent", &["group", "sudo"]).is_ok_and(|o| o.ok()) {
                    "sudo"
                } else {
                    "wheel"
                };
                check(sys.run("usermod", &["-aG", group, name])?, "usermod")?;
            }
            let o = sys.run_input("chpasswd", &[], format!("{name}:{password}\n").as_bytes())?;
            check(o, "chpasswd")
        }
    }
}

/// A fingerprint of the account's current password as the OS records it, without the password:
/// Linux, the SHA-256 of the account's hash field in `/etc/shadow` (changes with every password
/// change); Windows, `PasswordLastSet`. `None` when it can't be read.
pub fn os_marker(sys: &dyn Sys, name: &str) -> Option<String> {
    match sys.platform() {
        Platform::Windows if crate::winver::legacy(sys) => {
            let o = sys.run("net.exe", &["user", name]).ok()?;
            o.ok().then(|| legacy_marker(&o.stdout)).flatten()
        }
        Platform::Windows => {
            let o = sys
                .run(
                    "powershell.exe",
                    &[
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        &format!(
                            "(Get-LocalUser -Name '{name}').PasswordLastSet.ToUniversalTime().ToString('o')"
                        ),
                    ],
                )
                .ok()?;
            let v = o.stdout.trim();
            (o.ok() && !v.is_empty()).then(|| v.chars().take(64).collect())
        }
        p => {
            // FreeBSD keeps the hashes in master.passwd, in the same second field.
            let file = if p == Platform::Freebsd {
                "/etc/master.passwd"
            } else {
                "/etc/shadow"
            };
            let shadow = sys.read_string(std::path::Path::new(file)).ok()??;
            let hash = shadow
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{name}:")))?
                .split(':')
                .next()?
                .to_string();
            Some(mdm_core::secrets::sha256_hex(hash.as_bytes()))
        }
    }
}

fn boot_id(sys: &dyn Sys) -> Option<String> {
    if sys.platform() == Platform::Freebsd {
        // No boot id on FreeBSD: the boot time (`{ sec = …, usec = … } …`) differs per boot.
        return sys
            .run("sysctl", &["-n", "kern.boottime"])
            .ok()
            .filter(|o| o.ok())
            .map(|o| o.stdout.trim().chars().take(100).collect());
    }
    (sys.platform() == Platform::Linux)
        .then(|| sys.read_string(std::path::Path::new("/proc/sys/kernel/random/boot_id")))
        .and_then(|r| r.ok().flatten())
        .map(|s| s.trim().chars().take(100).collect())
}

/// The plugin side: checks the setting and the account; rotation itself needs the server and
/// runs in [`run`]. Dropping the setting leaves the password as it is (the vault keeps it).
pub struct CredentialRotation;

impl Plugin for CredentialRotation {
    fn name(&self) -> &'static str {
        SETTING
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let mut record = json!({});
        // What was done to the built-in Administrator is kept until it is undone.
        if let Some(b) = prev.and_then(|p| p.get("builtin")) {
            record["builtin"] = b.clone();
        }
        let c = match Config::parse(value) {
            Ok(c) => c,
            Err(e) => return Applied::failed(e, Some(record)),
        };
        record["account"] = json!(c.account);
        let owned = CURRENT.with(|x| {
            x.borrow()
                .as_ref()
                // Outside a round nothing is known: `run` looks again before it changes anything.
                .is_none_or(|x| x.owned.contains(&c.account))
        });
        let a = match os_account(sys, &c.account) {
            Ok(name) => match refused(sys, &c, &name, owned) {
                Some(why) => Applied::failed(why, None),
                None if exists(sys, &name) || c.create_if_missing => Applied::ok(false, None),
                None => Applied::failed(format!("account `{name}` does not exist"), None),
            },
            Err(e) => Applied::failed(format!("{e:#}"), None),
        };
        if sys.platform() != Platform::Windows {
            return Applied {
                record: Some(record),
                ..a
            };
        }
        let mut b: Builtin = record
            .get("builtin")
            .and_then(|b| serde_json::from_value(b.clone()).ok())
            .unwrap_or_default();
        let before = b.clone();
        let usable = a.state != SettingState::Failed;
        let r = if c.disable_builtin {
            keep_builtin_disabled(sys, &c, usable, &mut b)
        } else {
            enable_builtin(sys, &mut b).map(|()| None)
        };
        if b != Builtin::default() {
            record["builtin"] = json!(b);
        } else if let Some(o) = record.as_object_mut() {
            o.remove("builtin");
        }
        let record = Some(record);
        match r {
            // The account itself comes first: its failure is what the admin has to look at.
            _ if !usable => Applied { record, ..a },
            Err(e) => Applied::failed(format!("the built-in administrator: {e}"), record),
            Ok(Some((state, why))) => Applied {
                state,
                detail: Some(format!("the built-in administrator stays as it is: {why}")),
                record,
            },
            Ok(None) => Applied::ok(b.disabled && !before.disabled, record),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        match record.get("builtin") {
            Some(b) if sys.platform() == Platform::Windows => {
                let mut b: Builtin =
                    serde_json::from_value(b.clone()).map_err(|e| e.to_string())?;
                enable_builtin(sys, &mut b)
            }
            _ => Ok(()),
        }
    }
}

/// What the agent did to the built-in Windows Administrator, for undo.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Builtin {
    /// It was disabled before MyDM looked at it the first time: never enabled by MyDM.
    #[serde(default)]
    was_disabled: bool,
    /// The agent disabled it.
    #[serde(default)]
    disabled: bool,
}

/// The built-in Administrator (RID 500, whatever its name).
fn builtin_user(users: &[LocalUser]) -> Option<&LocalUser> {
    users.iter().find(|u| u.rid == 500)
}

fn set_enabled(sys: &dyn Sys, name: &str, enabled: bool) -> Result<(), String> {
    let c = PasswordChange {
        enabled: Some(enabled),
        ..Default::default()
    };
    sys.change_local_password(name, &c)
        .map_err(|e| e.to_string())
}

/// Enable the built-in Administrator again if the agent disabled it.
fn enable_builtin(sys: &dyn Sys, b: &mut Builtin) -> Result<(), String> {
    if b.disabled && !b.was_disabled {
        let users = sys.local_users().map_err(|e| e.to_string())?;
        if let Some(u) = builtin_user(&users).filter(|u| u.disabled) {
            set_enabled(sys, &u.name, true)?;
            tracing::info!("the built-in administrator is enabled again");
        }
    }
    *b = Builtin::default();
    Ok(())
}

/// Disable the built-in Administrator, but only while the managed account can administer this PC
/// (docs/design/company-admin-and-default-sign-in.md, "The built-in Administrator"). Answers why
/// it isn't disabled, if it isn't; enables it again when the managed account stopped working.
fn keep_builtin_disabled(
    sys: &dyn Sys,
    c: &Config,
    usable: bool,
    b: &mut Builtin,
) -> Result<Option<(SettingState, String)>, String> {
    let as_is = |why: &str| Ok(Some((SettingState::Compliant, why.to_string())));
    let wait = |why: String| Ok(Some((SettingState::Pending, why)));
    if matches!(sys.reg_get(r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions", "ProductType"),
        Ok(Some(RegValue::String(s))) if s.eq_ignore_ascii_case("LanmanNT"))
    {
        return as_is("on a domain controller it is the domain's account");
    }
    let (set, wanted) = CURRENT.with(|x| {
        x.borrow()
            .as_ref()
            .map(|x| (x.set.contains(&c.account), x.builtin_wanted))
            .unwrap_or_default()
    });
    if let Some(why) = wanted {
        // The other setting decides from now on; it is left as it is now (the undo record stays).
        return as_is(why);
    }
    let users = sys.local_users().map_err(|e| e.to_string())?;
    let Some(admin) = builtin_user(&users) else {
        return as_is("this PC has none");
    };
    let mine = users
        .iter()
        .find(|u| u.name.eq_ignore_ascii_case(&c.account) && u.rid != 500);
    let works = match mine {
        _ if !usable || !set => Err("the password of the managed account is not set yet"),
        None => Err("the managed account is missing"),
        Some(u) if u.disabled => Err("the managed account is disabled"),
        Some(u) if !u.admin => Err("the managed account is not an administrator"),
        Some(_) => Ok(()),
    };
    if let Err(why) = works {
        enable_builtin(sys, b)?;
        return wait(why.into());
    }
    if admin.disabled {
        if !b.disabled {
            b.was_disabled = true;
        }
        return Ok(None);
    }
    match sys.local_signed_in(&admin.name) {
        Ok(false) => {}
        Ok(true) => return wait("somebody is signed in with it".into()),
        Err(e) => return wait(format!("could not see who is signed in: {e}")),
    }
    set_enabled(sys, &admin.name, false)?;
    b.disabled = true;
    tracing::info!("the built-in administrator is disabled");
    Ok(None)
}

/// The managed accounts in a merged policy; for an account several settings name, the one from
/// the policy with the highest priority wins.
pub fn configs(merged: &MergedPolicy) -> Vec<Config> {
    let mut out: Vec<Config> = vec![];
    let mut settings: Vec<_> = merged.settings.iter().collect();
    settings.sort_by_key(|m| std::cmp::Reverse(m.priority));
    for m in settings {
        let s = &m.setting;
        if s.type_name() != SETTING || s.major() != Some(1) {
            continue;
        }
        if let Ok(c) = Config::parse(&s.value) {
            if !out.iter().any(|o| o.account == c.account) {
                out.push(c);
            }
        }
    }
    out
}

/// One vault account the agent manages this round: a local account's password or a BitLocker
/// volume's recovery password (`crate::bitlocker`).
#[derive(Debug, Clone)]
pub struct Target {
    pub account: String,
    pub grace_hours: u32,
    /// Days between scheduled rotations; 0 = no schedule.
    pub rotate_every_days: u32,
    /// Shown in the console (BitLocker: the drive letter).
    pub label: Option<String>,
    pub kind: Kind,
}

#[derive(Debug, Clone)]
pub enum Kind {
    Password(Config),
    BitLocker(crate::bitlocker::Managed),
    /// A LUKS recovery key (Linux, `mdm.disk_encryption@1`).
    Luks(crate::disk_encryption::LuksManaged),
    /// A break-glass code for an `unlock@1` action (contract §27.3), armed in the state folder.
    Breakglass {
        action: String,
        dir: std::path::PathBuf,
    },
}

impl Target {
    pub fn password(c: Config) -> Target {
        Target {
            account: c.account.clone(),
            grace_hours: c.after_view_grace_hours,
            rotate_every_days: c.rotate_every_days.max(1),
            label: None,
            kind: Kind::Password(c),
        }
    }
}

/// Every vault target of a merged policy: managed accounts, then BitLocker volumes. Problems
/// finding the volumes are returned; the accounts still go ahead.
pub fn targets(merged: &MergedPolicy, sys: &dyn Sys) -> (Vec<Target>, Vec<String>) {
    let mut out: Vec<Target> = configs(merged).into_iter().map(Target::password).collect();
    let (vols, problems) = crate::bitlocker::targets(merged, sys);
    out.extend(vols);
    out.extend(crate::disk_encryption::luks_targets(merged, sys));
    (out, problems)
}

/// The break-glass codes the held `mdm.offline_codes@1` asks for; codes of actions no longer
/// listed are disarmed here.
pub fn breakglass_targets(merged: &MergedPolicy, dir: &std::path::Path) -> Vec<Target> {
    let actions = crate::kiosk_unlock::breakglass_actions_of(merged);
    if let Err(e) = crate::kiosk_unlock::keep_only(dir, &actions) {
        tracing::warn!(error = %format!("{e:#}"), "disarming break-glass codes");
    }
    let grace = crate::kiosk_unlock::grace_hours_of(merged);
    actions
        .into_iter()
        .map(|action| Target {
            account: vault::breakglass_account(&action),
            grace_hours: grace,
            rotate_every_days: 0,
            label: None,
            kind: Kind::Breakglass {
                action,
                dir: dir.to_path_buf(),
            },
        })
        .collect()
}

/// Local reason to rotate, before asking the server.
fn local_reason(
    held: Option<&VaultAccount>,
    every_days: u32,
    now: DateTime<Utc>,
) -> Option<RotateReason> {
    let Some(h) = held.filter(|h| h.counter.is_some()) else {
        return Some(if held.is_some_and(|h| h.pending.is_some()) {
            RotateReason::Interrupted
        } else {
            RotateReason::Initial
        });
    };
    if h.pending.is_some() {
        return Some(RotateReason::Interrupted);
    }
    if every_days == 0 {
        return None;
    }
    let due = h
        .set_at
        .is_none_or(|t| now - t >= Duration::days(i64::from(every_days)));
    due.then_some(RotateReason::Schedule)
}

/// What a vault round did.
#[derive(Debug, Default)]
pub struct Outcome {
    /// (account, new counter, reason)
    pub rotated: Vec<(String, i64, RotateReason)>,
    pub problems: Vec<String>,
}

/// Report every managed account and rotate the ones that need it. Never fails the round: problems
/// are returned and the next round tries again.
pub async fn run(
    client: &Client,
    st: &mut State,
    sys: &dyn Sys,
    targets: &[Target],
    now: DateTime<Utc>,
    save: &dyn Fn(&State) -> Result<()>,
) -> Outcome {
    let mut out = Outcome::default();
    // Accounts that are somebody else's: nothing is reported, stored or changed for them.
    let mut managed: Vec<&Target> = vec![];
    for t in targets {
        let why = match &t.kind {
            Kind::Password(c) => os_account(sys, &c.account).ok().and_then(|name| {
                let owned = st.vault.get(&c.account).is_some_and(held_owned);
                refused(sys, c, &name, owned)
            }),
            _ => None,
        };
        match why {
            Some(why) => out.problems.push(why),
            None => managed.push(t),
        }
    }
    if managed.is_empty() {
        return out;
    }
    let boot = boot_id(sys);
    let report = |st: &State, list: &[&Target]| StatusRequest {
        accounts: list
            .iter()
            .map(|c| {
                let h = st.vault.get(&c.account);
                AccountReport {
                    account: c.account.clone(),
                    counter: h.and_then(|h| h.counter),
                    epoch: h.and_then(|h| h.epoch.clone()),
                    pending_counter: h.and_then(|h| h.pending.as_ref().map(|p| p.counter)),
                    boot_id: boot.clone(),
                    grace_hours: Some(c.grace_hours),
                    label: c.label.clone(),
                }
            })
            .collect(),
    };
    let mut list = managed;
    let mut told: Option<StatusResponse> = None;
    for attempt in 0..2 {
        match client
            .post("/device/v1/credentials/status", &report(st, &list))
            .await
        {
            // A server older than BitLocker escrow refuses `bitlocker:` accounts: keep rotating
            // the passwords without them.
            Ok(r)
                if attempt == 0
                    && r.status == reqwest::StatusCode::BAD_REQUEST
                    && list.iter().any(|t| {
                        matches!(
                            t.kind,
                            Kind::BitLocker(_) | Kind::Luks(_) | Kind::Breakglass { .. }
                        )
                    }) =>
            {
                out.problems.push(
                    "the server does not take recovery keys or break-glass codes yet; they stay as they are"
                        .into(),
                );
                list.retain(|t| matches!(t.kind, Kind::Password(_)));
                if list.is_empty() {
                    break;
                }
            }
            Ok(r) => {
                match r.ok().and_then(|r| r.json()) {
                    Ok(s) => told = Some(s),
                    Err(e) => out.problems.push(format!("vault status: {e:#}")),
                }
                break;
            }
            Err(e) => {
                out.problems.push(format!("vault status: {e:#}"));
                break;
            }
        }
    }
    // Without an answer nothing rotates: escrow needs the server anyway.
    let Some(told) = told else { return out };
    for c in list {
        let server = told
            .accounts
            .iter()
            .find(|a| a.account == c.account && a.rotate)
            .map(|a| a.reason.unwrap_or(RotateReason::Unknown));
        let changed = || {
            let held = st.vault.get(&c.account)?;
            let marker = held.os_marker.as_ref()?;
            let now_marker = match &c.kind {
                Kind::Password(_) => os_marker(sys, &os_account(sys, &c.account).ok()?),
                // The escrowed key must still be on the volume.
                Kind::BitLocker(m) => m
                    .volume
                    .recovery_ids
                    .contains(marker)
                    .then(|| marker.clone()),
                // The escrowed key's slot must still be in the LUKS header.
                Kind::Luks(m) => m.keyslots.contains(marker).then(|| marker.clone()),
                Kind::Breakglass { .. } => Some(marker.clone()),
            };
            (now_marker.as_ref() != Some(marker)).then_some(RotateReason::LocalChange)
        };
        // A break-glass code used on the device, or not armed (state lost): a new one.
        let breakglass = || match &c.kind {
            Kind::Breakglass { action, dir } => {
                let held = st.vault.get(&c.account).and_then(|h| h.counter)?;
                match crate::kiosk_unlock::armed(dir, action) {
                    (_, true) => Some(RotateReason::Used),
                    (Some(n), _) if n == held => None,
                    _ => Some(RotateReason::LocalChange),
                }
            }
            _ => None,
        };
        // Checked out: no rotation of the agent's own (schedule, local change) until it ends; a
        // first rotation or an interrupted one still runs, as do the server's requests.
        let held_out = told
            .accounts
            .iter()
            .find(|a| a.account == c.account)
            .and_then(|a| a.hold_until)
            .is_some_and(|t| t > now);
        let local = local_reason(st.vault.get(&c.account), c.rotate_every_days, now)
            .filter(|r| !held_out || *r != RotateReason::Schedule);
        let Some(reason) =
            server
                .or(local)
                .or_else(breakglass)
                .or_else(|| if held_out { None } else { changed() })
        else {
            if let Kind::BitLocker(m) = &c.kind {
                if let Some(keep) = st.vault.get(&c.account).and_then(|h| h.os_marker.clone()) {
                    remove_unescrowed(sys, m, &keep, &mut out);
                }
                continue;
            }
            if matches!(c.kind, Kind::Luks(_) | Kind::Breakglass { .. }) {
                continue;
            }
            // An account last rotated by an older agent has no marker yet: take today's as the
            // baseline (the vault agrees on the version, or the server would have asked for a
            // rotation above), so later local changes are noticed without a fleet-wide rotation.
            let baseline = st.vault.get(&c.account).is_some_and(|h| {
                h.counter.is_some() && h.pending.is_none() && h.os_marker.is_none()
            });
            if baseline {
                if let Some(m) = os_account(sys, &c.account)
                    .ok()
                    .and_then(|name| os_marker(sys, &name))
                {
                    if let Some(h) = st.vault.get_mut(&c.account) {
                        h.os_marker = Some(m);
                    }
                    if let Err(e) = save(st) {
                        out.problems
                            .push(format!("saving the password marker: {e:#}"));
                    }
                }
            }
            continue;
        };
        let done = match &c.kind {
            Kind::Password(p) => rotate(client, st, sys, p, reason, boot.clone(), now, save).await,
            Kind::BitLocker(m) => {
                rotate_bitlocker(client, st, sys, c, m, reason, boot.clone(), now, save).await
            }
            Kind::Luks(m) => {
                rotate_luks(client, st, sys, c, m, reason, boot.clone(), now, save).await
            }
            Kind::Breakglass { action, dir } => {
                rotate_breakglass(client, st, c, action, dir, reason, boot.clone(), now, save).await
            }
        };
        match done {
            Ok(counter) => {
                out.rotated.push((c.account.clone(), counter, reason));
                if let Kind::BitLocker(m) = &c.kind {
                    if let Some(keep) = st.vault.get(&c.account).and_then(|h| h.os_marker.clone()) {
                        remove_unescrowed(sys, m, &keep, &mut out);
                    }
                }
            }
            Err(e) => out
                .problems
                .push(format!("rotating `{}`: {e:#}", c.account)),
        }
    }
    out
}

/// The vault key to seal to, from the verified key manifest.
fn vault_key(st: &State, now: DateTime<Utc>) -> Result<(String, [u8; 32])> {
    let manifest = st
        .trust
        .manifest
        .as_ref()
        .context("no key manifest held yet")?;
    let key = vault::vault_key(manifest, now)
        .context("the key manifest names no vault key; ask an admin to add one")?;
    let pk: [u8; 32] = mdm_core::envelope::unb64(&key.public_key)
        .and_then(|b| b.try_into().ok())
        .context("vault key is not 32 bytes")?;
    Ok((key.kid.clone(), pk))
}

/// Remove the volume's recovery passwords the vault doesn't hold (when the setting says so). Only
/// ever called with `keep` known to be on the volume, so the volume keeps a recovery key.
fn remove_unescrowed(sys: &dyn Sys, m: &crate::bitlocker::Managed, keep: &str, out: &mut Outcome) {
    if !m.config.remove_unescrowed_keys {
        return;
    }
    for id in m.volume.recovery_ids.iter().filter(|i| *i != keep) {
        match crate::bitlocker::remove_protector(sys, &m.volume, id) {
            Ok(()) => tracing::info!(volume = %m.volume.label(), key_id = %id,
                "unescrowed BitLocker recovery key removed"),
            Err(e) => out
                .problems
                .push(format!("BitLocker {}: {e:#}", m.volume.label())),
        }
    }
}

/// LUKS: escrow a new recovery key, then add it to the header as a passphrase slot (authorised
/// by the drive's current passphrase, which the user gave once through the tray), report the
/// slot, and wipe the slot of the recovery key it replaces. Without that passphrase nothing
/// changes: the rotation waits for the user.
#[allow(clippy::too_many_arguments)]
async fn rotate_luks(
    client: &Client,
    st: &mut State,
    sys: &dyn Sys,
    t: &Target,
    m: &crate::disk_encryption::LuksManaged,
    reason: RotateReason,
    boot_id: Option<String>,
    now: DateTime<Utc>,
    save: &dyn Fn(&State) -> Result<()>,
) -> Result<i64> {
    let Some(current) = crate::disk_encryption::pending_passphrase() else {
        crate::disk_encryption::want_passphrase();
        bail!("waiting for the drive's passphrase: the user enters it once in the MyDM tray");
    };
    let (kid, pk) = vault_key(st, now)?;
    let key = vault::generate_luks_recovery_key();
    let epoch = vault::new_epoch();
    let sealed = vault::seal(
        &kid,
        &pk,
        &vault::aad(st.tenant_id, st.device_id, &t.account),
        key.as_bytes(),
    );
    let previous = st.vault.get(&t.account).and_then(|h| h.os_marker.clone());
    // 1. Escrow. Nothing has changed on the drive if this fails.
    let e: EscrowResponse = client
        .post(
            "/device/v1/credentials/escrow",
            &EscrowRequest {
                account: t.account.clone(),
                epoch: epoch.clone(),
                sealed,
                reason,
                previous_counter: st.vault.get(&t.account).and_then(|h| h.counter),
                boot_id,
                label: t.label.clone(),
                key_id: None,
            },
        )
        .await?
        .ok()
        .context("the server did not store the recovery key")?
        .json()?;
    st.vault.entry(t.account.clone()).or_default().pending = Some(VaultPending {
        counter: e.counter,
        epoch: epoch.clone(),
    });
    save(st)?;
    // 2. Add it as a key slot.
    let set = crate::disk_encryption::luks_add_password(sys, &m.device, &current, &key);
    drop(key);
    let entry = st.vault.entry(t.account.clone()).or_default();
    entry.pending = None;
    if let Ok(slot) = &set {
        entry.counter = Some(e.counter);
        entry.epoch = Some(epoch);
        entry.set_at = Some(Utc::now());
        entry.os_marker = Some(slot.clone());
    }
    save(st)?;
    let _ = client
        .post(
            "/device/v1/credentials/applied",
            &AppliedRequest {
                account: t.account.clone(),
                counter: e.counter,
                ok: set.is_ok(),
                detail: set.as_ref().err().map(|e| format!("{e:#}")),
                key_id: None,
            },
        )
        .await
        .and_then(|r| r.ok());
    let slot = set?;
    // 3. The recovery key it replaces stops working.
    if let Some(old) = previous.filter(|o| *o != slot && m.keyslots.contains(o)) {
        if let Err(e) = crate::disk_encryption::luks_wipe_slot(sys, &m.device, &old, &current) {
            tracing::warn!(error = %format!("{e:#}"), "removing the old LUKS recovery key");
        }
    }
    tracing::info!(device = %m.device, counter = e.counter, slot = %slot,
        reason = reason.as_str(), "LUKS recovery key escrowed");
    Ok(e.counter)
}

/// A break-glass code (contract §27.3): made here, escrowed, then armed as a hash. The code
/// itself is never kept on the device.
#[allow(clippy::too_many_arguments)]
async fn rotate_breakglass(
    client: &Client,
    st: &mut State,
    t: &Target,
    action: &str,
    dir: &std::path::Path,
    reason: RotateReason,
    boot_id: Option<String>,
    now: DateTime<Utc>,
    save: &dyn Fn(&State) -> Result<()>,
) -> Result<i64> {
    let (kid, pk) = vault_key(st, now)?;
    let code = mdm_core::unlock::breakglass_new();
    let hash = mdm_core::unlock::breakglass_hash(&st.device_id.to_string(), action, &code);
    let epoch = vault::new_epoch();
    let sealed = vault::seal(
        &kid,
        &pk,
        &vault::aad(st.tenant_id, st.device_id, &t.account),
        code.as_bytes(),
    );
    drop(code);
    // 1. Escrow. Nothing is armed if this fails.
    let e: EscrowResponse = client
        .post(
            "/device/v1/credentials/escrow",
            &EscrowRequest {
                account: t.account.clone(),
                epoch: epoch.clone(),
                sealed,
                reason,
                previous_counter: st.vault.get(&t.account).and_then(|h| h.counter),
                boot_id,
                label: None,
                key_id: None,
            },
        )
        .await?
        .ok()
        .context("the server did not store the break-glass code")?
        .json()?;
    st.vault.entry(t.account.clone()).or_default().pending = Some(VaultPending {
        counter: e.counter,
        epoch: epoch.clone(),
    });
    save(st)?;
    // 2. Arm it (replaces the old code, which stops working).
    let set = crate::kiosk_unlock::arm(dir, action, hash, e.counter);
    let entry = st.vault.entry(t.account.clone()).or_default();
    entry.pending = None;
    if set.is_ok() {
        entry.counter = Some(e.counter);
        entry.epoch = Some(epoch);
        entry.set_at = Some(Utc::now());
        entry.os_marker = Some(format!("armed:{}", e.counter));
    }
    save(st)?;
    let _ = client
        .post(
            "/device/v1/credentials/applied",
            &AppliedRequest {
                account: t.account.clone(),
                counter: e.counter,
                ok: set.is_ok(),
                detail: set.as_ref().err().map(|e| format!("{e:#}")),
                key_id: None,
            },
        )
        .await
        .and_then(|r| r.ok());
    set?;
    tracing::info!(
        action,
        counter = e.counter,
        reason = reason.as_str(),
        "break-glass code escrowed and armed"
    );
    Ok(e.counter)
}

/// BitLocker: escrow a recovery password, then add it to the volume (or, the first time, escrow
/// the volume's one existing key as it is), then report the protector ID.
#[allow(clippy::too_many_arguments)]
async fn rotate_bitlocker(
    client: &Client,
    st: &mut State,
    sys: &dyn Sys,
    t: &Target,
    m: &crate::bitlocker::Managed,
    reason: RotateReason,
    boot_id: Option<String>,
    now: DateTime<Utc>,
    save: &dyn Fn(&State) -> Result<()>,
) -> Result<i64> {
    let (kid, pk) = vault_key(st, now)?;
    let vol = &m.volume;
    let existing = (reason == RotateReason::Initial
        && !m.config.replace_existing_key
        && vol.recovery_ids.len() == 1)
        .then(|| vol.recovery_ids[0].clone());
    let password = match &existing {
        Some(id) => crate::bitlocker::read_recovery_password(sys, vol, id)?,
        None => vault::generate_recovery_password(),
    };
    let epoch = vault::new_epoch();
    let sealed = vault::seal(
        &kid,
        &pk,
        &vault::aad(st.tenant_id, st.device_id, &t.account),
        password.as_bytes(),
    );
    // 1. Escrow. Nothing has changed on the volume if this fails.
    let e: EscrowResponse = client
        .post(
            "/device/v1/credentials/escrow",
            &EscrowRequest {
                account: t.account.clone(),
                epoch: epoch.clone(),
                sealed,
                reason,
                previous_counter: st.vault.get(&t.account).and_then(|h| h.counter),
                boot_id,
                label: t.label.clone(),
                key_id: existing.clone(),
            },
        )
        .await?
        .ok()
        .context("the server did not store the recovery key")?
        .json()?;
    // 2. Remember the attempt, so a crash while adding it is noticed and rotated again.
    st.vault.entry(t.account.clone()).or_default().pending = Some(VaultPending {
        counter: e.counter,
        epoch: epoch.clone(),
    });
    save(st)?;
    // 3. Add the new protector (an existing key is already there).
    let set = match &existing {
        Some(id) => Ok(id.clone()),
        None => crate::bitlocker::add_recovery_password(sys, vol, &password),
    };
    drop(password);
    let entry = st.vault.entry(t.account.clone()).or_default();
    entry.pending = None;
    if let Ok(id) = &set {
        entry.counter = Some(e.counter);
        entry.epoch = Some(epoch);
        entry.set_at = Some(Utc::now());
        entry.os_marker = Some(id.clone());
    }
    save(st)?;
    // 4. Report; if this is lost, the next status report tells the server anyway (the key ID then
    //    stays unknown to the console until the next rotation).
    let _ = client
        .post(
            "/device/v1/credentials/applied",
            &AppliedRequest {
                account: t.account.clone(),
                counter: e.counter,
                ok: set.is_ok(),
                detail: set.as_ref().err().map(|e| format!("{e:#}")),
                key_id: set.as_ref().ok().cloned(),
            },
        )
        .await
        .and_then(|r| r.ok());
    let id = set?;
    tracing::info!(volume = %vol.label(), counter = e.counter, key_id = %id,
        reason = reason.as_str(), "BitLocker recovery key escrowed");
    Ok(e.counter)
}

#[allow(clippy::too_many_arguments)]
async fn rotate(
    client: &Client,
    st: &mut State,
    sys: &dyn Sys,
    c: &Config,
    reason: RotateReason,
    boot_id: Option<String>,
    now: DateTime<Utc>,
    save: &dyn Fn(&State) -> Result<()>,
) -> Result<i64> {
    let (kid, pk) = vault_key(st, now)?;
    let name = os_account(sys, &c.account)?;
    let password = vault::generate_password(c.length, c.symbols);
    let epoch = vault::new_epoch();
    let sealed = vault::seal(
        &kid,
        &pk,
        &vault::aad(st.tenant_id, st.device_id, &c.account),
        password.as_bytes(),
    );
    // 1. Escrow. Nothing has changed on the device if this fails.
    let e: EscrowResponse = client
        .post(
            "/device/v1/credentials/escrow",
            &EscrowRequest {
                account: c.account.clone(),
                epoch: epoch.clone(),
                sealed,
                reason,
                previous_counter: st.vault.get(&c.account).and_then(|h| h.counter),
                boot_id,
                label: None,
                key_id: None,
            },
        )
        .await?
        .ok()
        .context("the server did not store the new password")?
        .json()?;
    // 2. Remember the attempt, so a crash while setting it is noticed and rotated again.
    let missing = !exists(sys, &name);
    let installed = !missing && installer_made(sys, &name);
    let entry = st.vault.entry(c.account.clone()).or_default();
    entry.pending = Some(VaultPending {
        counter: e.counter,
        epoch: epoch.clone(),
    });
    entry.made |= (missing && c.create_if_missing) || installed;
    let (made, first) = (entry.made, entry.counter.is_none());
    save(st)?;
    // 3. Change the account.
    let set = set_password(
        sys,
        &name,
        &password,
        c.create_if_missing,
        made && c.create_if_missing,
    );
    drop(password);
    if set.is_ok() && installed && first && sys.platform() == Platform::Windows {
        // The installer left "must change the password at the next sign-in" on the account.
        let c = PasswordChange {
            never_expires: Some(true),
            must_change: Some(false),
            ..Default::default()
        };
        if let Err(e) = sys.change_local_password(&name, &c) {
            tracing::warn!(error = %e, "taking away the password change at the next sign-in");
        }
    }
    let gone = set.is_err() && missing && !exists(sys, &name);
    let marker = set.is_ok().then(|| os_marker(sys, &name)).flatten();
    let entry = st.vault.entry(c.account.clone()).or_default();
    entry.pending = None;
    if gone {
        entry.made = false;
    }
    if set.is_ok() {
        entry.counter = Some(e.counter);
        entry.epoch = Some(epoch);
        entry.set_at = Some(Utc::now());
        entry.os_marker = marker;
    }
    save(st)?;
    // 4. Report; if this is lost, the next status report tells the server anyway.
    let detail = set.as_ref().err().map(|e| format!("{e:#}"));
    let _ = client
        .post(
            "/device/v1/credentials/applied",
            &AppliedRequest {
                account: c.account.clone(),
                counter: e.counter,
                ok: set.is_ok(),
                detail: detail.clone(),
                key_id: None,
            },
        )
        .await
        .and_then(|r| r.ok());
    set?;
    tracing::info!(account = %c.account, counter = e.counter, reason = reason.as_str(), "password rotated");
    Ok(e.counter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;

    #[test]
    fn config_defaults_and_validation() {
        let c = Config::parse(&json!({})).unwrap();
        assert_eq!(c.account, "builtin");
        assert_eq!(c.length, 24);
        assert_eq!(c.rotate_every_days, 30);
        assert!(Config::parse(&json!({"account": "x; rm -rf /"})).is_err());
    }

    #[test]
    fn local_reasons() {
        let c = Config::parse(&json!({"rotate_every_days": 30})).unwrap();
        let now: DateTime<Utc> = "2026-12-01T00:00:00Z".parse().unwrap();
        let c = c.rotate_every_days;
        assert_eq!(local_reason(None, c, now), Some(RotateReason::Initial));
        let mut h = VaultAccount {
            counter: Some(3),
            epoch: Some("ab".repeat(16)),
            set_at: Some(now - Duration::days(2)),
            pending: None,
            os_marker: None,
            made: false,
        };
        assert_eq!(local_reason(Some(&h), c, now), None);
        assert_eq!(
            local_reason(Some(&h), 0, now + Duration::days(999)),
            None,
            "no schedule"
        );
        h.set_at = Some(now - Duration::days(31));
        assert_eq!(local_reason(Some(&h), c, now), Some(RotateReason::Schedule));
        h.set_at = Some(now);
        h.pending = Some(VaultPending {
            counter: 4,
            epoch: "cd".repeat(16),
        });
        assert_eq!(
            local_reason(Some(&h), c, now),
            Some(RotateReason::Interrupted)
        );
    }

    #[test]
    fn passwords_go_through_stdin() {
        let sys = FakeSys::new(Platform::Linux);
        set_password(&sys, "root", "S3cret-pass-word", false, false).unwrap();
        let ran = sys.ran().join("\n");
        assert!(!ran.contains("S3cret"), "password on a command line: {ran}");
        let inputs = sys.inputs.lock().unwrap().clone();
        assert_eq!(inputs[0].0, "chpasswd");
        assert_eq!(inputs[0].1, b"root:S3cret-pass-word\n");

        let bsd = FakeSys::new(Platform::Freebsd);
        set_password(&bsd, "root", "S3cret-pass-word", false, false).unwrap();
        assert!(!bsd.ran().join("\n").contains("S3cret"));
        let inputs = bsd.inputs.lock().unwrap().clone();
        assert_eq!(inputs[0].0, "pw usermod -n root -h 0");
        assert_eq!(inputs[0].1, b"S3cret-pass-word\n");
        bsd.put(
            "/etc/master.passwd",
            "root:$6$x$h1:0:0::0:0:Charlie &:/root:/bin/sh\n",
        );
        assert!(os_marker(&bsd, "root").is_some());

        let win = FakeSys::new(Platform::Windows);
        set_password(&win, "Administrator", "S3cret-pass-word", false, false).unwrap();
        assert!(!win.ran().join("\n").contains("S3cret"));
        assert!(win.inputs.lock().unwrap()[0]
            .0
            .contains("Set-LocalUser -Name 'Administrator'"));
    }

    #[test]
    fn windows_7_uses_adsi_and_net_user() {
        let win = FakeSys::new(Platform::Windows);
        crate::winver::fake_build(&win, 7601);
        set_password(&win, "Administrator", "S3cret-pass-word", false, false).unwrap();
        let (script, input) = win.inputs.lock().unwrap()[0].clone();
        assert!(script.contains("[ADSI]") && script.contains("SetPassword($p)"));
        assert!(!script.contains("LocalUser") && !script.contains("S3cret"));
        assert_eq!(input, b"S3cret-pass-word\r\n");
        let create = legacy_set_script("mydm-admin", true);
        assert!(create.contains("Create('User', 'mydm-admin')") && create.contains("S-1-5-32-544"));
        assert!(create.contains(r"Split('\')"));

        let out = "User name                    Administrator\r\n\
                   Full Name\r\n\
                   Comment                      Built-in\r\n\
                   Account active               Yes\r\n\
                   Account expires              Never\r\n\
                   \r\n\
                   Password last set            12/2/2026 3:04:05 PM\r\n\
                   Password expires             Never\r\n\
                   Last logon                   12/2/2026 4:00:00 PM\r\n";
        let later = out.replace("4:00:00", "5:30:00");
        assert_eq!(
            legacy_marker(out),
            legacy_marker(&later),
            "a logon is not a change"
        );
        let changed = out.replace("3:04:05", "3:09:00");
        assert_ne!(legacy_marker(out), legacy_marker(&changed));
        win.answer("net.exe user Administrator", 0, out);
        assert_eq!(os_marker(&win, "Administrator"), legacy_marker(out));
    }

    #[test]
    fn os_markers() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put(
            "/etc/shadow",
            "root:$6$abc$hash1:20000:0:99999:7:::\nlab:!:20000::::::\n",
        );
        let m1 = os_marker(&sys, "root").unwrap();
        assert!(!m1.contains("hash1"), "only a fingerprint is kept");
        sys.put("/etc/shadow", "root:$6$abc$hash2:20000:0:99999:7:::\n");
        assert_ne!(os_marker(&sys, "root").unwrap(), m1);
        assert!(os_marker(&sys, "nobody").is_none());
        let win = FakeSys::new(Platform::Windows);
        win.answer("powershell.exe", 0, "2026-11-27T10:00:00.0000000Z\r\n");
        assert_eq!(
            os_marker(&win, "Administrator").unwrap(),
            "2026-11-27T10:00:00.0000000Z"
        );
    }

    fn pc() -> FakeSys {
        let sys = FakeSys::new(Platform::Windows);
        *sys.users.lock().unwrap() = vec![
            LocalUser {
                name: "Administrator".into(),
                rid: 500,
                admin: true,
                ..Default::default()
            },
            LocalUser {
                name: "acme-admin".into(),
                rid: 1001,
                admin: true,
                ..Default::default()
            },
        ];
        sys
    }

    fn builtin_disabled(sys: &FakeSys) -> bool {
        sys.users.lock().unwrap()[0].disabled
    }

    fn policy(settings: &[(&str, Value, i32)]) -> MergedPolicy {
        let settings = settings
            .iter()
            .enumerate()
            .map(
                |(i, (ty, value, priority))| mdm_core::policy::MergedSetting {
                    setting: mdm_core::policy::Setting {
                        setting_type: (*ty).into(),
                        id: format!("s{i}"),
                        scope: mdm_core::policy::Scope::Device,
                        platforms: vec![],
                        value: value.clone(),
                    },
                    policy_id: uuid::Uuid::nil(),
                    policy_version: 1,
                    priority: *priority,
                },
            )
            .collect();
        MergedPolicy {
            settings,
            overridden: vec![],
        }
    }

    /// The vault as it is once the password of `acme-admin` is stored and set.
    fn vault_set() -> std::collections::BTreeMap<String, VaultAccount> {
        let held = VaultAccount {
            counter: Some(1),
            ..Default::default()
        };
        [("acme-admin".to_string(), held)].into()
    }

    fn company() -> Value {
        json!({"account": "acme-admin", "create_if_missing": true, "existing": "refuse",
               "disable_builtin": true})
    }

    #[test]
    fn built_in_administrator_is_disabled_only_when_the_other_one_works() {
        let p = CredentialRotation;
        let v = company();
        let merged = policy(&[("desktop.credential_rotation@1", v.clone(), 0)]);
        let sys = pc();
        // The vault doesn't hold the password yet.
        {
            let held = VaultAccount {
                made: true,
                ..Default::default()
            };
            let _c = enter(&merged, &[("acme-admin".to_string(), held)].into());
            let a = p.apply(&sys, "a", &v, None);
            assert_eq!(a.state, SettingState::Pending, "{:?}", a.detail);
            assert!(!builtin_disabled(&sys));
        }
        // Without a round's context nothing is disabled either.
        assert_eq!(p.apply(&sys, "a", &v, None).state, SettingState::Pending);
        let vault = vault_set();
        let _c = enter(&merged, &vault);
        // Somebody is signed in with it.
        sys.signed_in.lock().unwrap().push("ADMINISTRATOR".into());
        let a = p.apply(&sys, "a", &v, None);
        assert_eq!(a.state, SettingState::Pending);
        assert!(!builtin_disabled(&sys));
        sys.signed_in.lock().unwrap().clear();
        // The managed account can't administer the PC.
        sys.users.lock().unwrap()[1].admin = false;
        assert_eq!(p.apply(&sys, "a", &v, None).state, SettingState::Pending);
        assert!(!builtin_disabled(&sys));
        sys.users.lock().unwrap()[1].admin = true;

        let a = p.apply(&sys, "a", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(builtin_disabled(&sys));
        let r = a.record.unwrap();
        // Enabled by hand: disabled again.
        sys.users.lock().unwrap()[0].disabled = false;
        let a = p.apply(&sys, "a", &v, Some(&r));
        assert!(builtin_disabled(&sys));
        let r = a.record.unwrap();
        // The managed account was disabled: the built-in one comes back.
        sys.users.lock().unwrap()[1].disabled = true;
        let a = p.apply(&sys, "a", &v, Some(&r));
        assert_eq!(a.state, SettingState::Pending);
        assert!(!builtin_disabled(&sys));
        sys.users.lock().unwrap()[1].disabled = false;
        let r = p.apply(&sys, "a", &v, a.record.as_ref()).record.unwrap();
        assert!(builtin_disabled(&sys));
        // The setting is dropped.
        p.remove(&sys, &r).unwrap();
        assert!(!builtin_disabled(&sys));
        // The choice is taken out of the setting.
        let r = p.apply(&sys, "a", &v, None).record.unwrap();
        assert!(builtin_disabled(&sys));
        let mut off = v.clone();
        off["disable_builtin"] = json!(false);
        let a = p.apply(&sys, "a", &off, Some(&r));
        assert!(!builtin_disabled(&sys));
        assert!(a.record.unwrap().get("builtin").is_none());
    }

    #[test]
    fn built_in_administrator_disabled_before_mydm_is_never_enabled() {
        let p = CredentialRotation;
        let v = company();
        let merged = policy(&[("desktop.credential_rotation@1", v.clone(), 0)]);
        let vault = vault_set();
        let _c = enter(&merged, &vault);
        let sys = pc();
        sys.users.lock().unwrap()[0].disabled = true;
        let a = p.apply(&sys, "a", &v, None);
        assert_eq!(a.state, SettingState::Compliant);
        // Enabled by hand and disabled again by the agent: still not MyDM's to enable.
        sys.users.lock().unwrap()[0].disabled = false;
        let a = p.apply(&sys, "a", &v, a.record.as_ref());
        assert!(builtin_disabled(&sys));
        p.remove(&sys, &a.record.unwrap()).unwrap();
        assert!(builtin_disabled(&sys));
    }

    #[test]
    fn built_in_administrator_another_setting_wants_stays() {
        let p = CredentialRotation;
        let v = company();
        let vault = vault_set();
        for other in [
            ("desktop.credential_rotation@1", json!({})),
            (
                "windows.security_policy@1",
                json!({"account": {"EnableAdminAccount": true}}),
            ),
        ] {
            let sys = pc();
            let merged = policy(&[
                ("desktop.credential_rotation@1", v.clone(), 0),
                (other.0, other.1, 0),
            ]);
            let _c = enter(&merged, &vault);
            let a = p.apply(&sys, "a", &v, None);
            assert_eq!(a.state, SettingState::Compliant);
            assert!(a.detail.unwrap().contains("stays as it is"));
            assert!(!builtin_disabled(&sys));
        }
        let sys = pc();
        sys.reg_set(
            r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions",
            "ProductType",
            &RegValue::String("LanmanNT".into()),
        )
        .unwrap();
        let merged = policy(&[("desktop.credential_rotation@1", v.clone(), 0)]);
        let _c = enter(&merged, &vault);
        p.apply(&sys, "a", &v, None);
        assert!(!builtin_disabled(&sys), "a domain controller");
        assert!(Config::parse(&json!({"disable_builtin": true})).is_err());
    }

    #[test]
    fn somebody_elses_account_is_refused() {
        let p = CredentialRotation;
        let mut v = company();
        v["disable_builtin"] = json!(false);
        for platform in [Platform::Windows, Platform::Linux, Platform::Freebsd] {
            let sys = FakeSys::new(platform); // every account exists
            let merged = policy(&[("desktop.credential_rotation@1", v.clone(), 0)]);
            {
                let _c = enter(&merged, &Default::default());
                let a = p.apply(&sys, "a", &v, None);
                assert_eq!(a.state, SettingState::Failed);
                assert!(a.detail.unwrap().contains("didn't make"));
                // Policies published before the field existed take it over as before.
                let old = json!({"account": "acme-admin", "create_if_missing": true});
                assert_eq!(
                    p.apply(&sys, "a", &old, None).state,
                    SettingState::Compliant
                );
                // Made by MyDM's network install.
                if platform == Platform::Windows {
                    let names = RegValue::MultiString(vec!["acme-admin".into()]);
                    sys.reg_set(INSTALLED_KEY, INSTALLED_VALUE, &names).unwrap();
                } else {
                    sys.put(INSTALLED_FILE, "acme-admin\n");
                }
                assert_eq!(p.apply(&sys, "a", &v, None).state, SettingState::Compliant);
            }
            // Its password is in the vault.
            let sys = FakeSys::new(platform);
            let vault = vault_set();
            let _c = enter(&merged, &vault);
            assert_eq!(p.apply(&sys, "a", &v, None).state, SettingState::Compliant);
        }
        let c = Config::parse(&json!({"account": "x", "existing": "something_new"})).unwrap();
        assert_eq!(c.existing, Existing::Refuse);
    }

    #[test]
    fn the_highest_priority_decides_about_an_account() {
        let merged = policy(&[
            (
                "desktop.credential_rotation@1",
                json!({"account": "acme-admin", "rotate_every_days": 30}),
                0,
            ),
            (
                "desktop.credential_rotation@1",
                json!({"account": "acme-admin", "rotate_every_days": 7}),
                10,
            ),
        ]);
        let c = configs(&merged);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].rotate_every_days, 7);
    }

    #[test]
    fn missing_accounts() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("id -u mdm-admin", 1, "");
        assert!(set_password(&sys, "mdm-admin", "x".repeat(20).as_str(), false, false).is_err());
        sys.answer("getent group sudo", 2, "");
        set_password(&sys, "mdm-admin", "Pw-12345678901", true, false).unwrap();
        let ran = sys.ran();
        assert!(ran.iter().any(|r| r == "useradd -m -s /bin/bash mdm-admin"));
        assert!(ran.iter().any(|r| r == "usermod -aG wheel mdm-admin"));
        // The plugin reports a missing account unless it may create it.
        let p = CredentialRotation;
        let a = p.apply(&sys, "a", &json!({"account": "mdm-admin"}), None);
        assert_eq!(a.state, SettingState::Failed);
        let a = p.apply(
            &sys,
            "a",
            &json!({"account": "mdm-admin", "create_if_missing": true}),
            None,
        );
        assert_eq!(a.state, SettingState::Compliant);
    }
}
