// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Whom a Windows app is installed for: everyone, one person, or only the system account
//! (docs/design/install-scope-mismatch.md, contract §70).
//!
//! Windows Installer writes down every product per account, also for people who aren't signed in.
//! An app that a policy installs for everyone can be there twice, once more for a person who
//! installed it before. The copy in the system account's own profile, where nobody can open it,
//! is never taken for an installed app. A person's copy is only reported, unless the setting says
//! `remove_user_copies`; then its uninstaller runs as that person, never as the system account.

use super::{is_product_code, ps_quote, version_older, App};
use crate::sys::{RegValue, Sys};
use serde_json::{json, Value};

const INSTALLER: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer";
const FOR_EVERYONE: &str = r"HKLM\SOFTWARE\Classes\Installer\Products";
const SYSTEM: &str = "S-1-5-18";
/// A removal that failed is tried again after this many seconds, not in every round.
const RETRY_SECS: i64 = 24 * 3600;
/// At most this many copies are handled in one round.
const MAX_COPIES: usize = 20;

/// Whom an MSI product is installed for.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Owners {
    pub everyone: bool,
    /// In the system account's own profile.
    pub system: bool,
    /// Account SIDs of people.
    pub people: Vec<String>,
}

/// One person's copy of an app.
#[derive(Debug, Clone, PartialEq)]
struct Copy {
    sid: String,
    version: Option<String>,
    how: How,
}

#[derive(Debug, Clone, PartialEq)]
enum How {
    /// The product code.
    Msi(String),
    /// The quiet uninstall command its installer registered for that person.
    Quiet(String),
    None,
}

/// Windows Installer's own spelling of a product code: each part with its characters turned round.
fn packed(code: &str) -> Option<String> {
    is_product_code(code).then(|| turn(&code.to_ascii_uppercase().replace(['{', '}', '-'], "")))
}

fn turn(hex: &str) -> String {
    let mut out = String::with_capacity(32);
    let mut at = 0;
    for n in [8, 4, 4, 2, 2, 2, 2, 2, 2, 2, 2] {
        out.extend(hex[at..at + n].chars().rev());
        at += n;
    }
    out
}

fn unpacked(p: &str) -> Option<String> {
    if p.len() != 32 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let h = turn(p);
    Some(format!(
        "{{{}-{}-{}-{}-{}}}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

/// A person's account: a local or domain one, or one of Entra ID.
fn is_person(sid: &str) -> bool {
    let s = sid.to_ascii_uppercase();
    (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-"))
        && s[2..].chars().all(|c| c.is_ascii_digit() || c == '-')
}

fn owners_packed(sys: &dyn Sys, p: &str) -> Owners {
    let has = |key: String| sys.reg_key_exists(&key).unwrap_or(false);
    let everyone = has(format!(r"{FOR_EVERYONE}\{p}"));
    Owners {
        everyone,
        system: !everyone
            && has(format!(
                r"HKU\{SYSTEM}\Software\Microsoft\Installer\Products\{p}"
            )),
        people: sys
            .reg_subkeys(&format!(r"{INSTALLER}\UserData"))
            .unwrap_or_default()
            .into_iter()
            .filter(|sid| is_person(sid))
            .filter(|sid| has(format!(r"{INSTALLER}\UserData\{sid}\Products\{p}")))
            .collect(),
    }
}

pub(super) fn owners(sys: &dyn Sys, code: &str) -> Owners {
    packed(code)
        .map(|p| owners_packed(sys, &p))
        .unwrap_or_default()
}

/// The app is meant for everyone on the PC.
pub(super) fn for_everyone(a: &App) -> bool {
    match a.format.as_str() {
        "exe" => true,
        "msi" => match a
            .msi_properties
            .iter()
            .find_map(|p| p.strip_prefix("ALLUSERS="))
        {
            Some(v) => v == "1",
            None => a.machine,
        },
        _ => false,
    }
}

/// Windows lists the product, but not for everyone: as good as not installed for an app that is
/// meant for everyone. A copy only the system account has counts for no app, also where the
/// setting leaves the choice to the package; only an `ALLUSERS` of the admin's own is left alone.
/// Where Windows doesn't say whose the product is, what is listed counts.
pub(super) fn misses_everyone(sys: &dyn Sys, a: &App) -> bool {
    if a.format != "msi" {
        return false;
    }
    let o = owners(sys, a.product_code.as_deref().unwrap_or_default());
    !o.everyone && (only_system(a, &o) || (for_everyone(a) && !o.people.is_empty()))
}

fn only_system(a: &App, o: &Owners) -> bool {
    let own_choice = a.msi_properties.iter().any(|p| p.starts_with("ALLUSERS="));
    o.system && (for_everyone(a) || !own_choice)
}

/// Only the system account has the setting's MSI: a copy the agent itself put there.
pub(super) fn only_for_system(sys: &dyn Sys, a: &App) -> bool {
    let o = owners(sys, a.product_code.as_deref().unwrap_or_default());
    a.format == "msi" && !o.everyone && only_system(a, &o)
}

/// The app is there for everyone, whatever the setting says.
pub(super) fn is_for_everyone(sys: &dyn Sys, a: &App) -> bool {
    if a.format == "msi" {
        let o = owners(sys, a.product_code.as_deref().unwrap_or_default());
        return o.everyone || (for_everyone(a) && !misses_everyone(sys, a));
    }
    for_everyone(a)
}

/// Installs the app so that people can open it. An MSI built for one person that the setting
/// says nothing about lands in the system account's own profile: it is taken out again and
/// installed for everyone.
pub(super) fn install(sys: &dyn Sys, a: &App) -> Result<Option<String>, String> {
    if clear_system_copy(sys, a)? {
        return super::install(sys, &everyone(a));
    }
    let note = super::install(sys, a)?;
    if clear_system_copy(sys, a)? {
        return super::install(sys, &everyone(a));
    }
    Ok(note)
}

fn everyone(a: &App) -> App {
    App {
        machine: true,
        ..a.clone()
    }
}

/// Takes the copy out of the system account's own profile: Windows Installer would otherwise
/// take the product for installed. Says whether there was one.
fn clear_system_copy(sys: &dyn Sys, a: &App) -> Result<bool, String> {
    let code = a.product_code.as_deref().unwrap_or_default();
    if a.format != "msi" || !only_system(a, &owners(sys, code)) {
        return Ok(false);
    }
    let (ok, exit, text) =
        super::out_text(sys.run("msiexec.exe", &["/x", code, "/qn", "/norestart"]));
    if ok || matches!(exit, 3010 | 1641 | 1605) {
        return Ok(true);
    }
    Err(format!(
        "it was installed only for the system account, and removing that copy exited {exit}: {text}"
    ))
}

fn text(sys: &dyn Sys, key: &str, name: &str) -> Option<String> {
    match sys.reg_get(key, name).ok().flatten()? {
        RegValue::String(s) | RegValue::ExpandString(s) => Some(s.trim().to_string()),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

/// The products with this upgrade code that are installed for everyone, by product code.
pub(super) fn versions_for_everyone(sys: &dyn Sys, upgrade_code: &str) -> Vec<String> {
    let Some(u) = packed(upgrade_code) else {
        return vec![];
    };
    sys.reg_values(&format!(r"{INSTALLER}\UpgradeCodes\{u}"))
        .unwrap_or_default()
        .iter()
        .filter(|p| owners_packed(sys, &p.to_ascii_uppercase()).everyone)
        .filter_map(|p| unpacked(p))
        .collect()
}

/// People's copies of an MSI app: the same product, and other versions of it. Windows ties the
/// versions of one app together by its upgrade code.
fn msi_copies(sys: &dyn Sys, code: &str) -> Vec<Copy> {
    let Some(own) = packed(code) else {
        return vec![];
    };
    let mut all = vec![own.clone()];
    let codes = format!(r"{INSTALLER}\UpgradeCodes");
    for u in sys.reg_subkeys(&codes).unwrap_or_default() {
        let products = sys.reg_values(&format!(r"{codes}\{u}")).unwrap_or_default();
        if products.iter().any(|p| p.eq_ignore_ascii_case(&own)) {
            all.extend(products.into_iter().map(|p| p.to_ascii_uppercase()));
        }
    }
    all.sort();
    all.dedup();
    let mut out = vec![];
    for p in &all {
        let Some(code) = unpacked(p) else { continue };
        for sid in owners_packed(sys, p).people {
            let key = format!(r"{INSTALLER}\UserData\{sid}\Products\{p}\InstallProperties");
            out.push(Copy {
                version: text(sys, &key, "DisplayVersion"),
                sid,
                how: How::Msi(code.clone()),
            });
        }
    }
    out
}

/// People's copies of an app with an EXE installer, by its installed name as
/// `mdm_core::installed_name::is_to_remove` compares it, since these may be removed. Windows only
/// shows them while the person is signed in.
fn exe_copies(sys: &dyn Sys, a: &App) -> Vec<Copy> {
    let Some(want) = a.display_name.as_deref() else {
        return vec![];
    };
    let same = |name: &str| mdm_core::installed_name::is_to_remove(want, a.display_prefix, name);
    let mut out = vec![];
    for sid in sys.reg_subkeys("HKU").unwrap_or_default() {
        if !is_person(&sid) {
            continue;
        }
        let base = format!(r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion\Uninstall");
        for k in sys.reg_subkeys(&base).unwrap_or_default() {
            let key = format!(r"{base}\{k}");
            if !text(sys, &key, "DisplayName").is_some_and(|n| same(&n)) {
                continue;
            }
            let msi = matches!(
                sys.reg_get(&key, "WindowsInstaller"),
                Ok(Some(RegValue::Dword(1)))
            );
            out.push(Copy {
                sid: sid.clone(),
                version: text(sys, &key, "DisplayVersion"),
                how: if msi && is_product_code(&k) {
                    How::Msi(k)
                } else {
                    text(sys, &key, "QuietUninstallString")
                        .filter(|q| q.len() <= 1000 && !q.contains(['\r', '\n']))
                        .map_or(How::None, How::Quiet)
                },
            });
        }
    }
    out
}

/// Runs the uninstaller of a person's copy as that person, in their session and with their own
/// rights: what stands in their part of the registry never runs with more.
const AS_PERSON: &str = r#"$ErrorActionPreference = 'Stop'
$user = (New-Object System.Security.Principal.SecurityIdentifier '__SID__').Translate([System.Security.Principal.NTAccount]).Value
$task = 'MyDM remove copy ' + [guid]::NewGuid().ToString('N')
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName $task -Action (New-ScheduledTaskAction -Execute ($env:SystemRoot + '\System32\__PROGRAM__') -Argument '__ARGS__') `
  -Principal (New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited) -Settings $set | Out-Null
try {
  Start-ScheduledTask -TaskName $task
  $deadline = (Get-Date).AddMinutes(10)
  do { Start-Sleep -Seconds 2; $t = Get-ScheduledTask -TaskName $task } while ($t.State -eq 'Running' -and (Get-Date) -lt $deadline)
  'exit:' + (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
} finally { Unregister-ScheduledTask -TaskName $task -Confirm:$false }
"#;

/// `Ok(false)`: the person has no session on the screen to run it in.
fn remove_as_person(sys: &dyn Sys, c: &Copy) -> Result<bool, String> {
    let (program, args) = match &c.how {
        // Programs in use stay open; Windows then finishes at the next restart.
        How::Msi(code) => (
            "msiexec.exe",
            format!("/x {code} /qn /norestart MSIRESTARTMANAGERCONTROL=Disable"),
        ),
        How::Quiet(line) => ("cmd.exe", format!("/d /s /c \"{line}\"")),
        How::None => return Err("it has no silent uninstaller".into()),
    };
    let ps = AS_PERSON
        .replace("__SID__", &c.sid)
        .replace("__PROGRAM__", program)
        .replace("__ARGS__", &ps_quote(&args));
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &ps],
        )
        .map_err(|e| e.to_string())?;
    let exit = o
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("exit:"))
        .map(str::to_string);
    match exit.as_deref() {
        Some("0" | "1605" | "1614" | "1641" | "3010") => Ok(true),
        // SCHED_S_TASK_HAS_NOT_RUN. Their registry can be loaded without a session (SSH).
        Some("267011") => Ok(false),
        Some(e) => Err(format!("its uninstaller exited {e}")),
        None => Err(o.text().chars().take(200).collect()),
    }
}

/// What [`tidy`] found and did.
#[derive(Debug, Default)]
pub(super) struct Tidied {
    pub removed: usize,
    pub detail: Option<String>,
    /// When a removal that failed was last tried, by copy; kept in the setting's record.
    pub tried: Value,
}

/// People's own copies of an app that is installed for everyone now: said in the report, and
/// removed when the setting asks for it. `allowed` is the update schedule's answer.
pub(super) fn tidy(
    sys: &dyn Sys,
    a: &App,
    installed: &str,
    remove: bool,
    tried: Option<&Value>,
    now: i64,
    allowed: impl Fn() -> bool,
) -> Tidied {
    let mut copies = match a.format.as_str() {
        "msi" => msi_copies(sys, a.product_code.as_deref().unwrap_or_default()),
        "exe" => exe_copies(sys, a),
        _ => vec![],
    };
    copies.truncate(MAX_COPIES);
    let mut t = Tidied::default();
    let mut kept = serde_json::Map::new();
    let (mut found, mut newer, mut away, mut later) = (0, 0, 0, 0);
    let mut errors: Vec<String> = vec![];
    for c in &copies {
        if !remove {
            found += 1;
            continue;
        }
        // A person's newer copy isn't taken away for an older one.
        if c.version
            .as_deref()
            .is_some_and(|v| !installed.is_empty() && version_older(installed, v))
        {
            newer += 1;
            continue;
        }
        if !sys
            .reg_key_exists(&format!(r"HKU\{}\Software", c.sid))
            .unwrap_or(false)
        {
            away += 1;
            continue;
        }
        let id = format!("{} {:?}", c.sid, c.how);
        let id = mdm_core::secrets::sha256_hex(id.as_bytes());
        if let Some(last) = tried.and_then(|t| t[&id]["at"].as_i64()) {
            if (0..RETRY_SECS).contains(&(now - last)) {
                let e = &tried.map(|t| t[&id].clone()).unwrap_or_default();
                errors.push(e["error"].as_str().unwrap_or_default().to_string());
                kept.insert(id, e.clone());
                continue;
            }
        }
        if !allowed() {
            later += 1;
            continue;
        }
        match remove_as_person(sys, c) {
            Ok(true) => t.removed += 1,
            Ok(false) => away += 1,
            Err(e) => {
                kept.insert(id, json!({"at": now, "error": e}));
                errors.push(e);
            }
        }
    }
    let copies = |n: usize| match n {
        1 => "1 person's own copy".to_string(),
        n => format!("{n} people's own copies"),
    };
    let mut said = vec![];
    if found > 0 {
        said.push(format!(
            "installed for everyone; {} is there too",
            copies(found)
        ));
    }
    if t.removed > 0 {
        said.push(format!("removed {}", copies(t.removed)));
    }
    if away > 0 {
        said.push(format!("{} is removed once they sign in", copies(away)));
    }
    if later > 0 {
        said.push(format!(
            "{} is removed when the update schedule allows it",
            copies(later)
        ));
    }
    if newer > 0 {
        said.push(format!("{} is newer and stays", copies(newer)));
    }
    if !errors.is_empty() {
        errors.sort();
        errors.dedup();
        said.push(format!(
            "a person's own copy couldn't be removed ({}); tried again after a day",
            errors.join("; ")
        ));
    }
    t.detail = (!said.is_empty()).then(|| said.join("; "));
    t.tried = if kept.is_empty() {
        Value::Null
    } else {
        Value::Object(kept)
    };
    t
}

/// For the inventory (`scope` of an app, §70): `user` or `system` when the listed MSI product
/// isn't there for everyone; `None` says nothing.
#[cfg(any(windows, test))]
pub(crate) fn reported(sys: &dyn Sys, key: &str) -> Option<&'static str> {
    let o = owners(sys, key);
    if o.everyone {
        None
    } else if o.system {
        Some("system")
    } else {
        (!o.people.is_empty()).then_some("user")
    }
}

#[cfg(test)]
mod tests {
    use super::super::{AppUpgrade, Applications, UNINSTALL};
    use super::*;
    use crate::plugins::Plugin;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;
    use mdm_core::Platform;

    // PdfCraft on a real PC, 25 Dec 2026: 0.23.2 for everyone beside a person's 0.22.0.
    const NEW: &str = "{D944A3D3-2DA6-4DC1-A407-D4162EA4B8EC}";
    const OLD: &str = "{05F4DD23-81D4-4FAA-8A57-4DFD3048F868}";
    const UPGRADE: &str = "763C00AE072705C4D9B87A5A8CA82DF7";
    const ANNA: &str = "S-1-5-21-1-2-3-1001";

    fn set(sys: &FakeSys, key: &str, name: &str, v: &str) {
        sys.reg_set(key, name, &RegValue::String(v.into())).unwrap();
    }
    fn listed(sys: &FakeSys, code: &str, version: &str) {
        set(
            sys,
            &format!(r"{UNINSTALL}\{code}"),
            "DisplayName",
            "PdfCraft",
        );
        set(
            sys,
            &format!(r"{UNINSTALL}\{code}"),
            "DisplayVersion",
            version,
        );
        let u = format!(r"{INSTALLER}\UpgradeCodes\{UPGRADE}");
        set(sys, &u, &packed(code).unwrap(), "");
    }
    fn everyone(sys: &FakeSys, code: &str, version: &str) {
        listed(sys, code, version);
        let p = packed(code).unwrap();
        set(
            sys,
            &format!(r"{FOR_EVERYONE}\{p}"),
            "ProductName",
            "PdfCraft",
        );
    }
    fn person(sys: &FakeSys, sid: &str, code: &str, version: &str) {
        listed(sys, code, version);
        let p = packed(code).unwrap();
        let k = format!(r"{INSTALLER}\UserData\{sid}\Products\{p}\InstallProperties");
        set(sys, &k, "DisplayVersion", version);
    }
    fn signed_in(sys: &FakeSys, sid: &str) {
        set(sys, &format!(r"HKU\{sid}\Software"), "x", "");
    }
    fn policy(remove: bool) -> Value {
        json!({"name": "PdfCraft", "action": "install", "format": "msi", "version": "0.23.2",
               "product_code": NEW, "install_scope": "machine", "remove_user_copies": remove,
               "mdm": {"sha256": "a".repeat(64), "local_path": r"C:\c\a.msi"}})
    }
    fn apply(sys: &FakeSys, v: &Value, prev: Option<&Value>) -> crate::plugins::Applied {
        Applications.apply(sys, "pdf", v, prev)
    }

    #[test]
    fn product_codes_are_packed_as_windows_does() {
        // Read from the registry of that PC.
        assert_eq!(
            packed("{25C8E169-2E44-4566-B679-F6E684F06B27}").unwrap(),
            "961E8C5244E266546B976F6E480FB672"
        );
        assert_eq!(unpacked(&packed(OLD).unwrap()).unwrap(), OLD);
        assert!(packed("{x}").is_none() && unpacked("12").is_none());
        assert!(is_person(ANNA) && is_person("S-1-12-1-5-6-7-8"));
        assert!(
            !is_person(SYSTEM) && !is_person("S-1-5-21-1'; x") && !is_person("S-1-5-21-1_Classes")
        );
    }

    #[test]
    fn a_persons_copy_is_reported_and_stays_without_the_tick() {
        let sys = FakeSys::new(Platform::Windows);
        everyone(&sys, NEW, "0.23.2");
        person(&sys, ANNA, OLD, "0.22.0");
        signed_in(&sys, ANNA);
        let r = apply(&sys, &policy(false), None);
        assert_eq!(r.state, SettingState::Compliant);
        assert_eq!(
            r.detail.as_deref(),
            Some("installed for everyone; 1 person's own copy is there too")
        );
        assert!(sys.ran().is_empty(), "{:?}", sys.ran());
        assert_eq!(reported(&sys, OLD), Some("user"));
        assert_eq!(reported(&sys, NEW), None);
    }

    #[test]
    fn a_persons_copy_is_removed_as_that_person_once_signed_in() {
        let sys = FakeSys::new(Platform::Windows);
        everyone(&sys, NEW, "0.23.2");
        person(&sys, ANNA, OLD, "0.22.0");
        let r = apply(&sys, &policy(true), None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(r.detail.unwrap().contains("once they sign in"));
        assert!(sys.ran().is_empty());

        // Their registry is loaded, but they have no session: not a failure to wait a day for.
        signed_in(&sys, ANNA);
        sys.answer("powershell.exe", 0, "exit:267011");
        let r = apply(&sys, &policy(true), None);
        assert!(r.detail.unwrap().contains("once they sign in"));
        assert!(r.record.as_ref().unwrap()["user_copies_tried"].is_null());
        sys.commands.lock().unwrap().clear();

        sys.answer("powershell.exe", 0, "exit:0\r\n");
        let r = apply(&sys, &policy(true), None);
        assert_eq!(r.state, SettingState::Applied);
        assert_eq!(r.detail.as_deref(), Some("removed 1 person's own copy"));
        let ran = sys.ran();
        assert_eq!(ran.len(), 1);
        assert!(ran[0].contains(&format!("SecurityIdentifier '{ANNA}'")));
        assert!(ran[0].contains(&format!("/x {OLD} /qn /norestart")));
        assert!(ran[0].contains("-RunLevel Limited"));
        assert!(!ran[0].contains(NEW), "the copy for everyone stays");
    }

    #[test]
    fn a_failed_removal_waits_a_day_and_the_app_stays_compliant() {
        let sys = FakeSys::new(Platform::Windows);
        everyone(&sys, NEW, "0.23.2");
        person(&sys, ANNA, OLD, "0.22.0");
        signed_in(&sys, ANNA);
        sys.answer("powershell.exe", 0, "exit:1603");
        let r = apply(&sys, &policy(true), None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(r.detail.as_deref().unwrap().contains("exited 1603"));
        let n = sys.ran().len();
        let mut rec = r.record.unwrap();
        let r = apply(&sys, &policy(true), Some(&rec));
        assert!(r.detail.unwrap().contains("exited 1603"));
        assert_eq!(sys.ran().len(), n, "not tried again at once");
        for (_, v) in rec["user_copies_tried"].as_object_mut().unwrap() {
            v["at"] = json!(v["at"].as_i64().unwrap() - RETRY_SECS - 1);
        }
        apply(&sys, &policy(true), Some(&rec));
        assert!(sys.ran().len() > n, "tried again after a day");
    }

    #[test]
    fn a_newer_copy_and_other_apps_stay() {
        let sys = FakeSys::new(Platform::Windows);
        everyone(&sys, NEW, "0.23.2");
        person(&sys, ANNA, OLD, "0.24.0");
        signed_in(&sys, ANNA);
        // Another app of that person, with an upgrade code of its own.
        let other = packed("{118A51A6-22A4-44B8-B816-2332FF760D3B}").unwrap();
        set(
            &sys,
            &format!(r"{INSTALLER}\UpgradeCodes\23F0669DA0D2EBA47BD371EB521F45C2"),
            &other,
            "",
        );
        set(
            &sys,
            &format!(r"{INSTALLER}\UserData\{ANNA}\Products\{other}\InstallProperties"),
            "DisplayVersion",
            "0.1",
        );
        let r = apply(&sys, &policy(true), None);
        assert_eq!(
            r.detail.as_deref(),
            Some("1 person's own copy is newer and stays")
        );
        assert!(sys.ran().is_empty());
    }

    /// DeckCraft, 25 Dec 2026: reported as installed, in a profile nobody can open.
    #[test]
    fn the_system_accounts_copy_is_replaced_by_one_for_everyone() {
        let sys = FakeSys::new(Platform::Windows);
        listed(&sys, NEW, "0.23.2");
        let p = packed(NEW).unwrap();
        let own = format!(r"HKU\{SYSTEM}\Software\Microsoft\Installer\Products\{p}");
        set(&sys, &own, "ProductName", "PdfCraft");
        assert_eq!(reported(&sys, NEW), Some("system"));
        sys.on("msiexec.exe /i", move |s| {
            set(
                s,
                &format!(r"{FOR_EVERYONE}\{p}"),
                "ProductName",
                "PdfCraft",
            )
        });
        let r = apply(&sys, &policy(false), None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        let ran: Vec<String> = sys
            .ran()
            .into_iter()
            .filter(|c| c.starts_with("msiexec"))
            .collect();
        assert!(
            ran[0].starts_with(&format!("msiexec.exe /x {NEW}")),
            "{ran:?}"
        );
        assert!(ran[1].ends_with("ALLUSERS=1"), "{ran:?}");
    }

    /// Policies published before the fix don't say "for everyone": the agent notices the result.
    #[test]
    fn an_msi_that_landed_with_the_system_account_is_installed_again_for_everyone() {
        let own = |c: &str| format!(r"HKU\{SYSTEM}\Software\Microsoft\Installer\Products\{c}");
        let windows = || {
            let sys = FakeSys::new(Platform::Windows);
            let p = packed(NEW).unwrap();
            sys.on("msiexec.exe /i", move |s| {
                listed(s, NEW, "0.23.2");
                let key = if s.ran().last().unwrap().contains("ALLUSERS=1") {
                    format!(r"{FOR_EVERYONE}\{p}")
                } else {
                    own(&p)
                };
                set(s, &key, "ProductName", "PdfCraft");
            });
            sys.on("msiexec.exe /x", move |s| {
                let key = own(&packed(NEW).unwrap()).to_ascii_uppercase();
                s.registry.lock().unwrap().retain(|(k, _), _| *k != key);
            });
            sys
        };
        for scope in [Value::Null, json!("package")] {
            let mut v = policy(false);
            v["install_scope"] = scope;
            let sys = windows();
            let r = apply(&sys, &v, None);
            assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
            let ran = sys.ran();
            let ran: Vec<&String> = ran.iter().filter(|c| c.starts_with("msiexec")).collect();
            assert_eq!(ran.len(), 3, "{ran:?}");
            assert!(ran[1].contains("/x") && ran[2].ends_with("ALLUSERS=1"));
            // And that is that: the next round changes nothing.
            let n = sys.ran().len();
            assert_eq!(
                apply(&sys, &v, r.record.as_ref()).state,
                SettingState::Compliant
            );
            assert!(!sys.ran()[n..].iter().any(|c| c.starts_with("msiexec")));
        }
        // The admin's own ALLUSERS is a choice.
        let mut v = policy(false);
        v["msi_properties"] = json!(["ALLUSERS=2", "MSIINSTALLPERUSER=1"]);
        let sys = windows();
        assert_eq!(apply(&sys, &v, None).state, SettingState::Applied);
        assert!(!sys.ran().iter().any(|c| c.starts_with("msiexec.exe /x")));
    }

    #[test]
    fn an_upgrade_leaves_one_copy() {
        let sys = FakeSys::new(Platform::Windows);
        everyone(&sys, NEW, "0.23.2");
        person(&sys, ANNA, OLD, "0.22.0");
        signed_in(&sys, ANNA);
        let mut v = policy(true);
        v.as_object_mut().unwrap().remove("action");
        v["detect"] = json!({"display_names": ["PdfCraft"]});
        sys.answer(
            "powershell.exe",
            0,
            "found:0.23.2\r\nfound:0.22.0\r\nexit:0",
        );
        let r = AppUpgrade.apply(&sys, "pdf", &v, None);
        assert_eq!(r.state, SettingState::Applied);
        assert_eq!(r.detail.as_deref(), Some("removed 1 person's own copy"));
        // Where the app isn't there at all, there is nothing to tidy.
        let sys = FakeSys::new(Platform::Windows);
        let r = AppUpgrade.apply(&sys, "pdf", &v, None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(r.detail.unwrap().contains("nothing to upgrade"));
    }

    /// The same product for one person isn't the app for everyone.
    #[test]
    fn a_persons_copy_of_the_same_product_doesnt_count_for_everyone() {
        let sys = FakeSys::new(Platform::Windows);
        person(&sys, ANNA, NEW, "0.23.2");
        apply(&sys, &policy(false), None);
        assert!(sys.ran().iter().any(|c| c.starts_with("msiexec.exe /i")));
        assert!(!sys.ran().iter().any(|c| c.starts_with("msiexec.exe /x")));
        // As the package is built: whatever is listed counts, as before.
        let sys = FakeSys::new(Platform::Windows);
        person(&sys, ANNA, NEW, "0.23.2");
        let mut v = policy(false);
        v["install_scope"] = json!("package");
        assert_eq!(apply(&sys, &v, None).state, SettingState::Compliant);
        assert!(sys.ran().is_empty());
    }

    #[test]
    fn a_persons_other_version_or_edition_is_no_copy() {
        let sys = FakeSys::new(Platform::Windows);
        let base = format!(r"HKU\{ANNA}\Software\Microsoft\Windows\CurrentVersion\Uninstall");
        for (k, name) in [
            ("P", "Python 3.14.11 (64-bit)"),
            ("Q", "Python 3.14 (64-bit)"),
        ] {
            set(&sys, &format!(r"{base}\{k}"), "DisplayName", name);
            set(&sys, &format!(r"{base}\{k}"), "DisplayVersion", k);
        }
        let a = super::super::probe("exe", None, None, Some("Python 3.14".into()), true);
        let found: Vec<_> = exe_copies(&sys, &a)
            .into_iter()
            .map(|c| c.version)
            .collect();
        assert_eq!(found, [Some("Q".to_string())]);
    }

    #[test]
    fn exe_copies_need_the_name_and_a_quiet_uninstaller() {
        let sys = FakeSys::new(Platform::Windows);
        let base = format!(r"HKU\{ANNA}\Software\Microsoft\Windows\CurrentVersion\Uninstall");
        for (k, name) in [("N", "Notepad++ (64-bit x64)"), ("O", "Notepad++Extra")] {
            set(&sys, &format!(r"{base}\{k}"), "DisplayName", name);
            set(&sys, &format!(r"{base}\{k}"), "DisplayVersion", "8.0");
        }
        let v = json!({"name": "Notepad++", "action": "install", "format": "exe", "version": "8.9",
            "display_name": "Notepad++", "display_name_match": "prefix", "remove_user_copies": true,
            "mdm": {"sha256": "a".repeat(64)}});
        sys.answer("powershell.exe", 0, "found:8.9\r\nexit:0");
        let r = apply(&sys, &v, None);
        assert!(r.detail.unwrap().contains("no silent uninstaller"));
        set(
            &sys,
            &format!(r"{base}\N"),
            "QuietUninstallString",
            r#""C:\it's\u.exe" /S"#,
        );
        let n = sys.ran().len();
        let r = apply(&sys, &v, None);
        assert_eq!(r.detail.as_deref(), Some("removed 1 person's own copy"));
        let ran = sys.ran()[n..].join("\n");
        assert!(ran.contains(r#"/d /s /c ""C:\it''s\u.exe" /S""#), "{ran}");
    }
}
