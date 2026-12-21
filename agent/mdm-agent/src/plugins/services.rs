// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.service@1`: one Windows service per setting (contract §26.1; PLAN.md, Windows service
//! hardening). Applies only what drifted, in the order permissions, service SID, recovery, start
//! type, state; keeps what the service had before the agent first changed it, and puts that back
//! when the setting goes (or no longer applies to this PC).
//!
//! Report states use the existing `SettingState`s, with the §26 state as the first word of the
//! detail, so older servers count them correctly: `pending` + `pending_reboot: …`, `compliant` +
//! `not_applicable: …` or `absent: …`, `failed` + `rolled_back: …`, `protected: …`,
//! `dependents_running: …`, `refused_critical: …`, `access_denied: …`.
//!
//! **Safe apply:** a round that changed a service's start type or state while the server was
//! reachable notes when. If every sync fails for `safe_apply_minutes` after that, the next
//! offline round puts the start type and state back and holds that value of the setting
//! (`rolled_back`) until a different value arrives.

use super::{Applied, Plugin};
use crate::sys::{RegValue, SvcChange, SvcInfo, Sys};
use mdm_core::policy::SettingState;
use mdm_core::services::{self, sddl, OsFacts, Recovery, ServiceSetting};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Mutex;

pub struct Services;

/// What the round knows that a plugin can't see: was the server reached, when did that round
/// start, and how long safe apply waits.
#[derive(Debug, Clone, Copy)]
pub struct Context {
    pub online: bool,
    /// Unix seconds when this round started (online) or when the last successful sync started.
    pub last_ok: Option<i64>,
    pub now: i64,
    /// 0 = safe apply off.
    pub safe_apply_minutes: u64,
}

impl Default for Context {
    fn default() -> Self {
        Context {
            online: true,
            last_ok: None,
            now: chrono::Utc::now().timestamp(),
            safe_apply_minutes: DEFAULT_SAFE_APPLY_MINUTES,
        }
    }
}

pub const DEFAULT_SAFE_APPLY_MINUTES: u64 = 30;

static CONTEXT: Mutex<Option<Context>> = Mutex::new(None);

/// Set by the round before the plugins run.
pub fn set_context(c: Context) {
    *CONTEXT.lock().unwrap() = Some(c);
}

pub(super) fn context() -> Context {
    CONTEXT.lock().unwrap().unwrap_or_default()
}

/// What the service had before the agent first changed it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Before {
    startup: String,
    state: String,
    #[serde(default)]
    sid_type: Option<String>,
    #[serde(default)]
    recovery: Option<Recovery>,
    #[serde(default)]
    dacl: Option<String>,
    /// The `Start` registry value, when the start type had to go through the registry.
    #[serde(default)]
    registry_start: Option<u32>,
    /// The `DelayedAutostart` value then (`None`: there was none). Automatic start types also
    /// write it: Security Center and others default to delayed start, so `Start` alone leaves
    /// them delayed (found on the Windows 11 lab VM, 5 Dec 2026).
    #[serde(default)]
    registry_delayed: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Record {
    name: String,
    before: Before,
    /// Fields the agent changed at least once: `dacl`, `sid_type`, `recovery`, `startup`,
    /// `startup_registry`, `state`.
    #[serde(default)]
    changed: Vec<String>,
    /// The DACL asked for and what Windows reported right after setting it (Windows may
    /// rewrite the SDDL), so the next round compares against what Windows says.
    #[serde(default)]
    dacl_set: Option<(String, String)>,
    /// Safe apply: when start type or state last changed, and whether the server was reachable.
    #[serde(default)]
    changed_at: Option<i64>,
    #[serde(default)]
    changed_online: bool,
    /// The setting value that was rolled back by safe apply, held until another value arrives.
    #[serde(default)]
    rolled_back: Option<Value>,
}

impl Record {
    fn mark(&mut self, field: &str) {
        if !self.changed.iter().any(|c| c == field) {
            self.changed.push(field.into());
        }
    }
    fn has(&self, field: &str) -> bool {
        self.changed.iter().any(|c| c == field)
    }
}

const NT: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const PRODUCT: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions";

fn service_key(name: &str) -> String {
    format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{name}")
}

fn reg_text(sys: &dyn Sys, key: &str, name: &str) -> String {
    match sys.reg_get(key, name) {
        Ok(Some(RegValue::String(s) | RegValue::ExpandString(s))) => s,
        Ok(Some(RegValue::Dword(d))) => d.to_string(),
        _ => String::new(),
    }
}

/// Build, edition and role of this Windows, from the registry.
pub fn os_facts(sys: &dyn Sys) -> OsFacts {
    let build = reg_text(sys, NT, "CurrentBuildNumber")
        .trim()
        .parse()
        .unwrap_or(0);
    let edition_id = reg_text(sys, NT, "EditionID").to_ascii_lowercase();
    let role = match reg_text(sys, PRODUCT, "ProductType").as_str() {
        "LanmanNT" => "domain_controller",
        "ServerNT" => "server",
        _ => "workstation",
    };
    let edition = if edition_id.starts_with("server") || role != "workstation" {
        "server"
    } else if edition_id.starts_with("professional") {
        "pro"
    } else if edition_id.starts_with("enterprise") {
        "enterprise"
    } else if edition_id.starts_with("education") {
        "education"
    } else if edition_id.starts_with("core") || edition_id.starts_with("home") {
        "home"
    } else if edition_id.starts_with("ultimate") {
        "ultimate"
    } else {
        edition_id.as_str()
    };
    OsFacts {
        build,
        edition: edition.to_string(),
        role: role.into(),
    }
}

fn start_value(startup: &str) -> Option<u32> {
    Some(match startup {
        "boot" => 0,
        "system" => 1,
        "automatic" | "automatic_delayed" => 2,
        "manual" => 3,
        "disabled" => 4,
        _ => return None,
    })
}

/// Same failure actions as far as the setting can say (the restart delay only matters when an
/// action restarts the service).
fn same_recovery(have: Option<&Recovery>, want: &Recovery) -> bool {
    let Some(h) = have else {
        return false;
    };
    let restarts = [&want.first, &want.second, &want.subsequent]
        .iter()
        .any(|a| a.as_str() == "restart");
    h.first == want.first
        && h.second == want.second
        && h.subsequent == want.subsequent
        && h.reset_days == want.reset_days
        && h.on_non_crash_exit == want.on_non_crash_exit
        && (!restarts || h.restart_delay_secs == want.restart_delay_secs)
}

/// ACEs as a sorted list, so two SDDL strings that differ only in order compare equal.
fn same_dacl(a: &str, b: &str) -> bool {
    let norm = |s: &str| {
        sddl::parse_dacl(s).ok().map(|mut v| {
            v.sort_by(|x, y| (x.allow, x.mask, &x.sid).cmp(&(y.allow, y.mask, &y.sid)));
            v
        })
    };
    a == b || (norm(a).is_some() && norm(a) == norm(b))
}

fn io_reason(e: &std::io::Error) -> &'static str {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => "access_denied",
        _ => "error",
    }
}

fn restore(sys: &dyn Sys, r: &Record, info: Option<&SvcInfo>) -> Result<(), String> {
    let name = &r.name;
    let Some(info) = info else {
        return Ok(()); // the service is gone: nothing to put back
    };
    let b = &r.before;
    let mut errors = vec![];
    if r.has("dacl") {
        if let Some(d) = &b.dacl {
            if !same_dacl(info.dacl.as_deref().unwrap_or_default(), d) {
                if let Err(e) = sys.svc_change(name, &SvcChange::Dacl(d.clone())) {
                    errors.push(format!("permissions: {e}"));
                }
            }
        }
    }
    if r.has("sid_type") {
        if let Some(t) = &b.sid_type {
            if info.sid_type.as_ref() != Some(t) {
                if let Err(e) = sys.svc_change(name, &SvcChange::SidType(t.clone())) {
                    errors.push(format!("service SID: {e}"));
                }
            }
        }
    }
    if r.has("recovery") {
        let want = b.recovery.clone().unwrap_or_default();
        if !same_recovery(info.recovery.as_ref(), &want) {
            if let Err(e) = sys.svc_change(name, &SvcChange::Recovery(want)) {
                errors.push(format!("recovery: {e}"));
            }
        }
    }
    if r.has("startup") && info.startup != b.startup {
        if let Err(e) = sys.svc_change(name, &SvcChange::Startup(b.startup.clone())) {
            errors.push(format!("start type: {e}"));
        }
    }
    if r.has("startup_registry") {
        if let Some(v) = b.registry_start {
            if let Err(e) = sys.reg_set(&service_key(name), "Start", &RegValue::Dword(v)) {
                errors.push(format!("start type (registry): {e}"));
            }
        }
        let key = service_key(name);
        let res = match b.registry_delayed {
            Some(d) => sys.reg_set(&key, "DelayedAutostart", &RegValue::Dword(d)),
            None => sys.reg_delete(&key, "DelayedAutostart"),
        };
        if let Err(e) = res {
            errors.push(format!("delayed start (registry): {e}"));
        }
    }
    if r.has("state") {
        let now = info.state.as_str();
        let res = match (b.state.as_str(), now) {
            ("running", "stopped") => sys.svc_change(name, &SvcChange::Start),
            ("stopped", "running") => sys.svc_change(name, &SvcChange::Stop { dependents: false }),
            _ => Ok(()),
        };
        if let Err(e) = res {
            errors.push(format!("state: {e}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("{name}: {}", errors.join("; ")))
    }
}

fn result(state: SettingState, detail: String, record: Option<&Record>) -> Applied {
    Applied {
        state,
        detail: Some(detail),
        record: record.map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
    }
}

impl Plugin for Services {
    fn name(&self) -> &'static str {
        services::SETTING_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let prev: Option<Record> = prev.and_then(|p| serde_json::from_value(p.clone()).ok());
        let s = match ServiceSetting::parse(value) {
            Ok(s) => s,
            Err(e) => {
                return Applied::failed(
                    format!("invalid setting: {e}"),
                    prev.map(|r| serde_json::to_value(r).unwrap()),
                )
            }
        };
        let ctx = context();
        let info = match sys.svc_query(&s.name) {
            Ok(i) => i,
            Err(e) => {
                return result(
                    SettingState::Failed,
                    format!("{}: {}: {e}", io_reason(&e), s.name),
                    prev.as_ref(),
                )
            }
        };
        // Not for this Windows: put back what an earlier value changed.
        if let Some(f) = &s.os {
            if !f.applies(&os_facts(sys)) {
                if let Some(r) = &prev {
                    if let Err(e) = restore(sys, r, info.as_ref()) {
                        return result(SettingState::Failed, format!("error: {e}"), prev.as_ref());
                    }
                }
                return result(
                    SettingState::Compliant,
                    "not_applicable: not for this Windows version, edition or role".into(),
                    None,
                );
            }
        }
        let Some(info) = info else {
            return if s.absent_ok() {
                result(
                    SettingState::Compliant,
                    format!("absent: {} is not installed", s.name),
                    None,
                )
            } else {
                result(
                    SettingState::Failed,
                    format!("absent: {} is not installed", s.name),
                    None,
                )
            };
        };
        if let Some(why) = services::agent_refusal(&s, &info.kind) {
            return result(
                SettingState::Failed,
                format!("refused_critical: {why}"),
                prev.as_ref(),
            );
        }
        let mut rec = prev.clone().unwrap_or_else(|| Record {
            name: info.name.clone(),
            before: Before {
                startup: info.startup.clone(),
                state: info.state.clone(),
                sid_type: info.sid_type.clone(),
                recovery: info.recovery.clone(),
                dacl: info.dacl.clone(),
                registry_start: None,
                registry_delayed: None,
            },
            ..Default::default()
        });

        // Held after a safe-apply rollback until another value arrives.
        if rec.rolled_back.as_ref() == Some(value) {
            return result(
                SettingState::Failed,
                format!(
                    "rolled_back: {} was put back because the PC lost contact with the server after it changed; a new version of the setting applies again",
                    s.name
                ),
                Some(&rec),
            );
        }
        rec.rolled_back = None;

        // Safe apply.
        if let Some(at) = rec.changed_at {
            if ctx.online && ctx.last_ok.is_some_and(|ok| ok > at) {
                rec.changed_at = None; // a later sync worked: the change is safe
            } else if !ctx.online
                && rec.changed_online
                && s.safe_apply()
                && ctx.safe_apply_minutes > 0
                && ctx.last_ok.is_none_or(|ok| ok <= at)
                && ctx.now - at >= (ctx.safe_apply_minutes * 60) as i64
            {
                let mut undo = rec.clone();
                undo.changed
                    .retain(|c| c == "startup" || c == "startup_registry" || c == "state");
                let detail = match restore(sys, &undo, Some(&info)) {
                    Ok(()) => format!(
                        "rolled_back: {} was put back because the PC lost contact with the server for {} minutes after it changed",
                        s.name, ctx.safe_apply_minutes
                    ),
                    Err(e) => format!("rolled_back: putting {} back failed: {e}", s.name),
                };
                rec.changed_at = None;
                rec.rolled_back = Some(value.clone());
                return result(SettingState::Failed, detail, Some(&rec));
            }
        }

        let name = info.name.clone();
        let mut changed = false;
        let mut lifecycle_changed = false;
        let mut errors: Vec<String> = vec![];
        let mut pending: Option<String> = None;

        // 1. Permissions.
        if let Some(want) = s.permissions.as_ref().and_then(|p| p.dacl()) {
            let have = info.dacl.clone().unwrap_or_default();
            let ok = match &rec.dacl_set {
                Some((asked, got)) if *asked == want => same_dacl(&have, got),
                _ => same_dacl(&have, &want),
            };
            if !ok {
                match sys.svc_change(&name, &SvcChange::Dacl(want.clone())) {
                    Ok(()) => {
                        changed = true;
                        rec.mark("dacl");
                        let got = sys
                            .svc_query(&name)
                            .ok()
                            .flatten()
                            .and_then(|i| i.dacl)
                            .unwrap_or_else(|| want.clone());
                        rec.dacl_set = Some((want, got));
                    }
                    Err(e) => errors.push(format!("{}: permissions: {e}", io_reason(&e))),
                }
            }
        }
        // 2. Service SID.
        if let Some(want) = &s.sid_type {
            if info.sid_type.as_ref() != Some(want) {
                match sys.svc_change(&name, &SvcChange::SidType(want.clone())) {
                    Ok(()) => {
                        changed = true;
                        rec.mark("sid_type");
                    }
                    Err(e) => errors.push(format!("{}: service SID: {e}", io_reason(&e))),
                }
            }
        }
        // 3. Recovery.
        if let Some(want) = &s.recovery {
            if !same_recovery(info.recovery.as_ref(), want) {
                match sys.svc_change(&name, &SvcChange::Recovery(want.clone())) {
                    Ok(()) => {
                        changed = true;
                        rec.mark("recovery");
                    }
                    Err(e) => errors.push(format!("{}: recovery: {e}", io_reason(&e))),
                }
            }
        }
        // 4. Start type; protected services through the registry (takes effect after a restart).
        if let Some(want) = &s.startup {
            if info.startup != *want {
                let key = service_key(&name);
                let wanted = start_value(want).unwrap_or(3);
                // Automatic start types also say whether the start is delayed.
                let want_delayed = matches!(want.as_str(), "automatic" | "automatic_delayed")
                    .then_some(u32::from(want == "automatic_delayed"));
                let delayed_now = match sys.reg_get(&key, "DelayedAutostart") {
                    Ok(Some(RegValue::Dword(v))) => Some(v),
                    _ => None,
                };
                let registry_has = matches!(sys.reg_get(&key, "Start"), Ok(Some(RegValue::Dword(v))) if v == wanted)
                    && want_delayed.is_none_or(|d| delayed_now.unwrap_or(0) == d);
                if rec.has("startup_registry") && registry_has {
                    pending = Some(format!(
                        "pending_reboot: {name} is a protected service; its new start type takes effect after a restart"
                    ));
                } else {
                    match sys.svc_change(&name, &SvcChange::Startup(want.clone())) {
                        Ok(()) => {
                            changed = true;
                            lifecycle_changed = true;
                            rec.mark("startup");
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                            if rec.before.registry_start.is_none() {
                                rec.before.registry_start = match sys.reg_get(&key, "Start") {
                                    Ok(Some(RegValue::Dword(v))) => Some(v),
                                    _ => start_value(&info.startup),
                                };
                                rec.before.registry_delayed = delayed_now;
                            }
                            let set = sys
                                .reg_set(&key, "Start", &RegValue::Dword(wanted))
                                .and_then(|()| match want_delayed {
                                    Some(d) => {
                                        sys.reg_set(&key, "DelayedAutostart", &RegValue::Dword(d))
                                    }
                                    None => Ok(()),
                                });
                            match set {
                                Ok(()) => {
                                    changed = true;
                                    lifecycle_changed = true;
                                    rec.mark("startup_registry");
                                    pending = Some(format!(
                                        "pending_reboot: {name} is a protected service; its new start type takes effect after a restart"
                                    ));
                                }
                                Err(e2) => errors.push(format!(
                                    "protected: Windows refuses to change {name} ({e}; registry: {e2})"
                                )),
                            }
                        }
                        Err(e) => errors.push(format!("{}: start type: {e}", io_reason(&e))),
                    }
                }
            }
        }
        // 5. State.
        if let Some(want) = &s.state {
            let now = info.state.as_str();
            let res = match (want.as_str(), now) {
                ("stopped", "running" | "start_pending" | "paused") => Some(sys.svc_change(
                    &name,
                    &SvcChange::Stop {
                        dependents: s.stop_dependents,
                    },
                )),
                ("running", "stopped") => Some(sys.svc_change(&name, &SvcChange::Start)),
                _ => None,
            };
            match res {
                Some(Ok(())) => {
                    changed = true;
                    lifecycle_changed = true;
                    rec.mark("state");
                }
                Some(Err(e)) if !info.running_dependents.is_empty() && want == "stopped" => errors
                    .push(format!(
                        "dependents_running: {name} was not stopped because {} depend on it ({e})",
                        info.running_dependents.join(", ")
                    )),
                Some(Err(e)) => errors.push(format!("{}: state: {e}", io_reason(&e))),
                None => {}
            }
        }

        if lifecycle_changed && s.safe_apply() {
            rec.changed_at = Some(ctx.now);
            rec.changed_online = ctx.online;
        }
        if !errors.is_empty() {
            return result(SettingState::Failed, errors.join("; "), Some(&rec));
        }
        if let Some(p) = pending {
            return result(SettingState::Pending, p, Some(&rec));
        }
        Applied::ok(
            changed,
            Some(serde_json::to_value(&rec).unwrap_or(Value::Null)),
        )
    }

    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let r: Record = serde_json::from_value(record.clone()).map_err(|e| e.to_string())?;
        let info = sys.svc_query(&r.name).map_err(|e| e.to_string())?;
        restore(sys, &r, info.as_ref())
    }
}

/// The inventory section `services` (Windows; `None` elsewhere or when the SCM can't be read).
pub fn inventory(sys: &dyn Sys) -> Option<services::ServicesSection> {
    if sys.platform() != Platform::Windows {
        return None;
    }
    let list = sys.svc_list().ok()?;
    let mut items: Vec<services::ServiceItem> = list
        .into_iter()
        .take(services::MAX_ITEMS)
        .map(|i| {
            let mut findings = vec![];
            if i.binary_path
                .as_deref()
                .is_some_and(services::unquoted_path)
            {
                findings.push("unquoted_path".to_string());
            }
            services::ServiceItem {
                name: i.name,
                display_name: i.display_name,
                kind: i.kind,
                startup: i.startup,
                state: i.state,
                account: i.account,
                binary_path: i.binary_path,
                signer: None,
                sid_type: i.sid_type,
                findings,
            }
        })
        .collect();
    writable_findings(sys, &mut items);
    items.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    Some(services::ServicesSection { items })
}

/// The executable of a service's image path (quoted or not; up to `.exe`).
pub fn executable(path: &str) -> Option<String> {
    let p = path.trim();
    if let Some(rest) = p.strip_prefix('"') {
        return rest.split('"').next().map(String::from);
    }
    let lower = p.to_ascii_lowercase();
    let end = lower.find(".exe")? + 4;
    Some(p[..end].to_string())
}

/// Services whose program, or the folder it is in, ordinary users may write: one PowerShell
/// call for every program outside `%SystemRoot%` (Windows' own are TrustedInstaller's). Reads
/// ACLs by SID, so it works in every language and on Windows 7's PowerShell 2.0.
fn writable_findings(sys: &dyn Sys, items: &mut [services::ServiceItem]) {
    let root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".into())
        .to_ascii_lowercase();
    let mut paths: Vec<String> = items
        .iter()
        .filter(|i| matches!(i.kind.as_str(), "own_process" | "share_process"))
        .filter_map(|i| i.binary_path.as_deref().and_then(executable))
        .filter(|e| {
            !e.to_ascii_lowercase().starts_with(&root)
                && !e.to_ascii_lowercase().starts_with("%systemroot%")
        })
        .collect();
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return;
    }
    // Users, Authenticated Users, Everyone, Interactive; rights that allow writing or replacing.
    let script = r#"$ErrorActionPreference = 'SilentlyContinue'
$bad = @('S-1-5-32-545','S-1-5-11','S-1-1-0','S-1-5-4')
$w = [System.Security.AccessControl.FileSystemRights]'Write, Modify, FullControl, ChangePermissions, TakeOwnership'
function Test-W($p) {
  $acl = Get-Acl -LiteralPath $p
  if (-not $acl) { return $false }
  foreach ($a in $acl.Access) {
    if ($a.AccessControlType -ne 'Allow') { continue }
    try { $sid = $a.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { continue }
    if ($bad -contains $sid -and (($a.FileSystemRights -band $w) -ne 0)) { return $true }
  }
  return $false
}
foreach ($line in [Console]::In.ReadToEnd().Split("`n")) {
  $p = $line.Trim()
  if (-not $p) { continue }
  if (Test-Path -LiteralPath $p) {
    if (Test-W $p) { "writable_binary`t$p" }
    $d = Split-Path -Parent $p
    if ($d -and (Test-W $d)) { "writable_folder`t$p" }
  }
}"#;
    let input = paths.join(
        "
",
    );
    let Ok(o) = sys.run_input(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        input.as_bytes(),
    ) else {
        return;
    };
    for line in o.stdout.lines() {
        let Some((finding, path)) = line.trim().split_once('\t') else {
            continue;
        };
        for i in items.iter_mut() {
            if i.binary_path
                .as_deref()
                .and_then(executable)
                .is_some_and(|e| e.eq_ignore_ascii_case(path))
                && !i.findings.iter().any(|f| f == finding)
            {
                i.findings.push(finding.to_string());
            }
        }
    }
}

/// Each test sets the context it needs; tests run in parallel, so they hold this lock
/// (`systemd_units.rs` too).
#[cfg(test)]
pub(super) static SERIAL: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use serde_json::json;

    fn win() -> FakeSys {
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(NT, "CurrentBuildNumber", &RegValue::String("26100".into()))
            .unwrap();
        sys.reg_set(NT, "EditionID", &RegValue::String("Professional".into()))
            .unwrap();
        sys.reg_set(PRODUCT, "ProductType", &RegValue::String("WinNT".into()))
            .unwrap();
        sys
    }

    fn info(sys: &FakeSys, name: &str) -> SvcInfo {
        sys.svc_query(name).unwrap().unwrap()
    }

    fn online(now: i64) {
        set_context(Context {
            online: true,
            last_ok: Some(now),
            now,
            safe_apply_minutes: 30,
        });
    }

    #[test]
    fn turns_a_service_off_puts_it_back_and_restores_it() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        online(1_000);
        let sys = win();
        sys.service("Spooler", "automatic", "running");
        let v = json!({"name": "Spooler", "startup": "disabled", "state": "stopped"});
        let a = Services.apply(&sys, "spooler", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert_eq!(info(&sys, "spooler").startup, "disabled");
        assert_eq!(info(&sys, "spooler").state, "stopped");
        let rec = a.record.unwrap();

        // Compliant next round; a later sync confirms the change.
        online(2_000);
        let a = Services.apply(&sys, "spooler", &v, Some(&rec));
        assert_eq!(a.state, SettingState::Compliant);
        let rec = a.record.unwrap();
        assert!(rec["changed_at"].is_null());

        // Started by hand: stopped again (drift).
        sys.services
            .lock()
            .unwrap()
            .get_mut("spooler")
            .unwrap()
            .state = "running".into();
        sys.services
            .lock()
            .unwrap()
            .get_mut("spooler")
            .unwrap()
            .startup = "manual".into();
        let a = Services.apply(&sys, "spooler", &v, Some(&rec));
        assert_eq!(a.state, SettingState::Applied);
        assert_eq!(info(&sys, "spooler").state, "stopped");

        // Dropped: back as it was before the agent first changed it.
        Services.remove(&sys, &a.record.unwrap()).unwrap();
        assert_eq!(info(&sys, "spooler").startup, "automatic");
        assert_eq!(info(&sys, "spooler").state, "running");
    }

    #[test]
    fn absent_critical_and_not_applicable() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        online(1_000);
        let sys = win();
        let a = Services.apply(
            &sys,
            "fax",
            &json!({"name": "Fax", "startup": "disabled"}),
            None,
        );
        assert_eq!(a.state, SettingState::Compliant);
        assert!(a.detail.unwrap().starts_with("absent:"));
        let a = Services.apply(
            &sys,
            "fax",
            &json!({"name": "Fax", "startup": "disabled", "absent": "report"}),
            None,
        );
        assert_eq!(a.state, SettingState::Failed);

        sys.service("Dnscache", "automatic", "running");
        let a = Services.apply(
            &sys,
            "dnscache",
            &json!({"name": "Dnscache", "startup": "disabled"}),
            None,
        );
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().starts_with("refused_critical:"));
        assert_eq!(info(&sys, "dnscache").startup, "automatic");

        // Windows 7 only: not on this Windows 11, and nothing changes.
        sys.service("HomeGroupListener", "manual", "stopped");
        let a = Services.apply(
            &sys,
            "homegrouplistener",
            &json!({"name": "HomeGroupListener", "startup": "disabled", "os": {"max_build": 9600}}),
            None,
        );
        assert_eq!(a.state, SettingState::Compliant);
        assert!(a.detail.unwrap().starts_with("not_applicable:"));
        assert_eq!(info(&sys, "homegrouplistener").startup, "manual");
    }

    #[test]
    fn drivers_only_from_the_list() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        online(1_000);
        let sys = win();
        sys.service("somedrv", "system", "running");
        sys.services
            .lock()
            .unwrap()
            .get_mut("somedrv")
            .unwrap()
            .kind = "driver".into();
        let a = Services.apply(
            &sys,
            "somedrv",
            &json!({"name": "somedrv", "startup": "disabled"}),
            None,
        );
        assert_eq!(a.state, SettingState::Failed);
        sys.service("mrxsmb10", "system", "running");
        sys.services
            .lock()
            .unwrap()
            .get_mut("mrxsmb10")
            .unwrap()
            .kind = "driver".into();
        let a = Services.apply(
            &sys,
            "mrxsmb10",
            &json!({"name": "mrxsmb10", "startup": "disabled"}),
            None,
        );
        assert_eq!(a.state, SettingState::Applied);
        Services.remove(&sys, &a.record.unwrap()).unwrap();
        assert_eq!(info(&sys, "mrxsmb10").startup, "system");
    }

    #[test]
    fn protected_service_goes_through_the_registry() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        online(1_000);
        let sys = win();
        sys.service("AppIDSvc", "manual", "stopped");
        sys.protected_services
            .lock()
            .unwrap()
            .push("AppIDSvc".into());
        let key = service_key("AppIDSvc");
        sys.reg_set(&key, "Start", &RegValue::Dword(3)).unwrap();
        let v = json!({"name": "AppIDSvc", "startup": "automatic"});
        let a = Services.apply(&sys, "appidsvc", &v, None);
        assert_eq!(a.state, SettingState::Pending);
        assert!(a.detail.as_deref().unwrap().starts_with("pending_reboot:"));
        assert_eq!(
            sys.reg_get(&key, "Start").unwrap(),
            Some(RegValue::Dword(2))
        );
        // Still pending until a restart shows it; nothing written again.
        let a2 = Services.apply(&sys, "appidsvc", &v, a.record.as_ref());
        assert_eq!(a2.state, SettingState::Pending);
        // After the restart the SCM shows it: compliant.
        sys.services
            .lock()
            .unwrap()
            .get_mut("appidsvc")
            .unwrap()
            .startup = "automatic".into();
        let a3 = Services.apply(&sys, "appidsvc", &v, a2.record.as_ref());
        assert_eq!(a3.state, SettingState::Compliant);
        Services.remove(&sys, &a3.record.unwrap()).unwrap();
        assert_eq!(
            sys.reg_get(&key, "Start").unwrap(),
            Some(RegValue::Dword(3))
        );

        // A protected service that defaults to delayed start (Security Center): plain automatic
        // also clears DelayedAutostart, and removing the setting puts it back.
        sys.service("wscsvc", "automatic_delayed", "running");
        sys.protected_services.lock().unwrap().push("wscsvc".into());
        let key = service_key("wscsvc");
        sys.reg_set(&key, "Start", &RegValue::Dword(2)).unwrap();
        sys.reg_set(&key, "DelayedAutostart", &RegValue::Dword(1))
            .unwrap();
        let v = json!({"name": "wscsvc", "startup": "automatic"});
        let a = Services.apply(&sys, "wscsvc", &v, None);
        assert_eq!(a.state, SettingState::Pending, "{:?}", a.detail);
        assert_eq!(
            sys.reg_get(&key, "DelayedAutostart").unwrap(),
            Some(RegValue::Dword(0))
        );
        let a = Services.apply(&sys, "wscsvc", &v, a.record.as_ref());
        assert_eq!(a.state, SettingState::Pending);
        sys.services
            .lock()
            .unwrap()
            .get_mut("wscsvc")
            .unwrap()
            .startup = "automatic".into();
        let a = Services.apply(&sys, "wscsvc", &v, a.record.as_ref());
        assert_eq!(a.state, SettingState::Compliant);
        Services.remove(&sys, &a.record.unwrap()).unwrap();
        assert_eq!(
            sys.reg_get(&key, "DelayedAutostart").unwrap(),
            Some(RegValue::Dword(1))
        );
    }

    #[test]
    fn dependents_permissions_sid_and_recovery() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        online(1_000);
        let sys = win();
        sys.service("LanmanServer", "automatic", "running");
        sys.services
            .lock()
            .unwrap()
            .get_mut("lanmanserver")
            .unwrap()
            .running_dependents = vec!["Browser".into()];
        let v = json!({"name": "LanmanServer", "state": "stopped"});
        let a = Services.apply(&sys, "lanmanserver", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().starts_with("dependents_running:"));
        let v = json!({"name": "LanmanServer", "state": "stopped", "stop_dependents": true});
        assert_eq!(
            Services.apply(&sys, "lanmanserver", &v, None).state,
            SettingState::Applied
        );

        sys.service("WSearch", "automatic", "running");
        let v = json!({"name": "WSearch", "sid_type": "restricted", "permissions": {"preset": "locked"},
            "recovery": {"first": "restart", "second": "restart", "subsequent": "none", "reset_days": 1}});
        let a = Services.apply(&sys, "wsearch", &v, None);
        assert_eq!(a.state, SettingState::Applied);
        let i = info(&sys, "wsearch");
        assert_eq!(i.sid_type.as_deref(), Some("restricted"));
        assert_eq!(i.dacl.as_deref(), Some(services::LOCKED_DACL));
        assert_eq!(i.recovery.unwrap().first, "restart");
        let a = Services.apply(&sys, "wsearch", &v, a.record.as_ref());
        assert_eq!(a.state, SettingState::Compliant);
        Services.remove(&sys, &a.record.unwrap()).unwrap();
        let i = info(&sys, "wsearch");
        assert_eq!(i.sid_type.as_deref(), Some("none"));
        assert_eq!(i.dacl.as_deref(), Some(services::DEFAULT_DACL));
    }

    #[test]
    fn safe_apply_rolls_back_after_losing_contact() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let sys = win();
        sys.service("TestNet", "automatic", "running");
        let v = json!({"name": "TestNet", "startup": "disabled", "state": "stopped"});
        // Changed in an online round at t=1000 (that round's sync started at 990).
        set_context(Context {
            online: true,
            last_ok: Some(990),
            now: 1_000,
            safe_apply_minutes: 30,
        });
        let a = Services.apply(&sys, "testnet", &v, None);
        assert_eq!(a.state, SettingState::Applied);
        // Offline 10 minutes later: still held.
        set_context(Context {
            online: false,
            last_ok: Some(990),
            now: 1_600,
            safe_apply_minutes: 30,
        });
        let a = Services.apply(&sys, "testnet", &v, a.record.as_ref());
        assert_eq!(a.state, SettingState::Compliant);
        // Offline 30 minutes later: put back and held.
        set_context(Context {
            online: false,
            last_ok: Some(990),
            now: 2_900,
            safe_apply_minutes: 30,
        });
        let a = Services.apply(&sys, "testnet", &v, a.record.as_ref());
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.as_deref().unwrap().starts_with("rolled_back:"));
        assert_eq!(info(&sys, "testnet").startup, "automatic");
        assert_eq!(info(&sys, "testnet").state, "running");
        // Back online with the same value: still held, nothing changes.
        set_context(Context {
            online: true,
            last_ok: Some(3_000),
            now: 3_000,
            safe_apply_minutes: 30,
        });
        let a = Services.apply(&sys, "testnet", &v, a.record.as_ref());
        assert_eq!(a.state, SettingState::Failed);
        assert_eq!(info(&sys, "testnet").startup, "automatic");
        // A new value applies again.
        let v2 = json!({"name": "TestNet", "startup": "manual"});
        let a = Services.apply(&sys, "testnet", &v2, a.record.as_ref());
        assert_eq!(a.state, SettingState::Applied);
        assert_eq!(info(&sys, "testnet").startup, "manual");

        // A change confirmed by a later successful sync is never rolled back.
        sys.service("Other", "automatic", "running");
        let v = json!({"name": "Other", "startup": "disabled"});
        set_context(Context {
            online: true,
            last_ok: Some(990),
            now: 1_000,
            safe_apply_minutes: 30,
        });
        let a = Services.apply(&sys, "other", &v, None);
        set_context(Context {
            online: true,
            last_ok: Some(1_300),
            now: 1_300,
            safe_apply_minutes: 30,
        });
        let a = Services.apply(&sys, "other", &v, a.record.as_ref());
        set_context(Context {
            online: false,
            last_ok: Some(1_300),
            now: 9_000,
            safe_apply_minutes: 30,
        });
        let a = Services.apply(&sys, "other", &v, a.record.as_ref());
        assert_eq!(a.state, SettingState::Compliant);
        assert_eq!(info(&sys, "other").startup, "disabled");
    }

    #[test]
    fn inventory_with_findings() {
        let sys = win();
        sys.service("Spooler", "automatic", "running");
        sys.service("VendorSvc", "automatic", "running");
        sys.services
            .lock()
            .unwrap()
            .get_mut("vendorsvc")
            .unwrap()
            .binary_path = Some(r"C:\Program Files\Vendor App\svc.exe -k".into());
        sys.answer(
            "powershell.exe",
            0,
            "writable_folder\tC:\\Program Files\\Vendor App\\svc.exe\n",
        );
        let s = inventory(&sys).unwrap();
        let v = s.items.iter().find(|i| i.name == "VendorSvc").unwrap();
        assert_eq!(v.findings, vec!["unquoted_path", "writable_folder"]);
        assert!(s
            .items
            .iter()
            .find(|i| i.name == "Spooler")
            .unwrap()
            .findings
            .is_empty());
        assert_eq!(
            executable(r#""C:\a b\x.exe" -k"#).as_deref(),
            Some(r"C:\a b\x.exe")
        );
    }

    #[test]
    fn os_facts_from_the_registry() {
        let sys = win();
        let f = os_facts(&sys);
        assert_eq!(
            (f.build, f.edition.as_str(), f.role.as_str()),
            (26100, "pro", "workstation")
        );
        sys.reg_set(PRODUCT, "ProductType", &RegValue::String("LanmanNT".into()))
            .unwrap();
        assert_eq!(os_facts(&sys).role, "domain_controller");
    }
}
