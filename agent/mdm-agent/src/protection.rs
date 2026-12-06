// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Protecting MyDM's own Windows service (contract §26.2; PLAN.md, Windows service hardening, part
//! B). Two parts:
//!
//! - **Always on** ([`baseline`], every round while the agent runs as the `MyDMAgent` service):
//!   failure recovery (restart after 60 s, three times, counter reset after a day, also on an
//!   exit with an error), the service SID `NT SERVICE\MyDMAgent`, and the state folder's ACL
//!   (SYSTEM, the service SID and Administrators only; Administrators read-only while the
//!   service lock is on, so `mydm-agent enroll --reenroll` by an administrator keeps working
//!   otherwise).
//! - **`mdm.agent_protection@1`** ([`AgentProtectionPlugin`]): `service_lock` (a service DACL
//!   that leaves administrators query and start only) and `watchdog` (a SYSTEM scheduled task
//!   that starts the service again), `report_only`.
//!
//! What each protection looks like is kept in memory for the inventory section
//! `agent_protection`; a protection that was on and is found changed becomes `last_tamper`.
//! A local administrator can still take the service apart; this raises the bar and reports it.

use crate::plugins::{Applied, Plugin};
use crate::service::SERVICE_NAME;
use crate::sys::{SvcChange, Sys};
use mdm_core::policy::SettingState;
use mdm_core::services::{self, AgentProtection, ProtectionReport, Recovery, Tamper};
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// The watchdog task's name.
pub const TASK: &str = r"\MyDM\Agent watchdog";

static AS_SERVICE: AtomicBool = AtomicBool::new(false);
static REPORT: Mutex<Option<ProtectionReport>> = Mutex::new(None);
/// What the state folder's ACL looked like right after the agent set it.
static ACL_SEEN: Mutex<Option<String>> = Mutex::new(None);

/// Called by the service entry point: only the real `MyDMAgent` service protects itself, so a
/// second agent copy in a lab run never touches the VM's own agent.
pub fn set_running_as_service() {
    AS_SERVICE.store(true, Ordering::SeqCst);
}

fn active(sys: &dyn Sys) -> bool {
    sys.platform() == Platform::Windows && AS_SERVICE.load(Ordering::SeqCst)
}

/// The inventory section `agent_protection` (`None` off Windows or when not a service).
pub fn report() -> Option<ProtectionReport> {
    REPORT.lock().unwrap().clone()
}

fn update(f: impl FnOnce(&mut ProtectionReport)) {
    let mut r = REPORT.lock().unwrap();
    let rep = r.get_or_insert_with(|| ProtectionReport {
        recovery: "off".into(),
        service_sid: "off".into(),
        folder_acls: "off".into(),
        service_lock: "off".into(),
        watchdog: "off".into(),
        last_tamper: None,
    });
    f(rep);
}

/// Set one protection's state; a protection found changed after it was on is tampering.
fn set(field: &str, state: &str, drifted: bool, now: i64) {
    update(|r| {
        let slot = match field {
            "recovery" => &mut r.recovery,
            "service_sid" => &mut r.service_sid,
            "folder_acls" => &mut r.folder_acls,
            "service_lock" => &mut r.service_lock,
            _ => &mut r.watchdog,
        };
        if drifted && slot.as_str() == "on" {
            r.last_tamper = Some(Tamper {
                at: now.max(0) as u64,
                what: format!("{field} was changed on the PC"),
            });
        }
        *slot = state.into();
    });
}

pub fn agent_recovery() -> Recovery {
    Recovery {
        first: "restart".into(),
        second: "restart".into(),
        subsequent: "restart".into(),
        reset_days: 1,
        restart_delay_secs: 60,
        on_non_crash_exit: true,
    }
}

/// The always-on protections. `lock`: the service lock is on (Administrators read-only on the
/// state folder). `report_only`: only report.
pub fn baseline(sys: &dyn Sys, dir: &Path, lock: bool, report_only: bool, now: i64) -> Vec<String> {
    if !active(sys) {
        return vec![];
    }
    let mut problems = vec![];
    let Ok(Some(info)) = sys.svc_query(SERVICE_NAME) else {
        return vec![format!(
            "agent protection: the {SERVICE_NAME} service was not found"
        )];
    };
    let want = agent_recovery();
    let ok = info.recovery.as_ref().is_some_and(|r| {
        r.first == want.first
            && r.second == want.second
            && r.subsequent == want.subsequent
            && r.reset_days == want.reset_days
            && r.on_non_crash_exit
    });
    if ok {
        set("recovery", "on", false, now);
    } else if report_only {
        set("recovery", "drifted", true, now);
    } else {
        match sys.svc_change(SERVICE_NAME, &SvcChange::Recovery(want)) {
            Ok(()) => set("recovery", "on", true, now),
            Err(e) => {
                set("recovery", "drifted", true, now);
                problems.push(format!("agent protection: recovery: {e}"));
            }
        }
    }
    if info.sid_type.as_deref() == Some("unrestricted") {
        set("service_sid", "on", false, now);
    } else if report_only {
        set("service_sid", "drifted", true, now);
    } else {
        match sys.svc_change(SERVICE_NAME, &SvcChange::SidType("unrestricted".into())) {
            Ok(()) => set("service_sid", "on", true, now),
            Err(e) => {
                set("service_sid", "drifted", true, now);
                problems.push(format!("agent protection: service SID: {e}"));
            }
        }
    }
    match folder_acl(sys, dir, lock, report_only) {
        Ok(None) => set("folder_acls", "unsupported", false, now),
        Ok(Some(changed)) => set(
            "folder_acls",
            if report_only && changed {
                "drifted"
            } else {
                "on"
            },
            changed,
            now,
        ),
        Err(e) => {
            set("folder_acls", "drifted", true, now);
            problems.push(format!("agent protection: folder permissions: {e}"));
        }
    }
    problems
}

/// `Ok(None)`: the state folder isn't the service's own (a developer or lab run).
fn folder_acl(
    sys: &dyn Sys,
    dir: &Path,
    lock: bool,
    report_only: bool,
) -> Result<Option<bool>, String> {
    let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let d = dir.to_string_lossy().to_string();
    if !d
        .to_ascii_lowercase()
        .starts_with(&program_data.to_ascii_lowercase())
    {
        return Ok(None);
    }
    let read = |sys: &dyn Sys| -> Result<String, String> {
        let o = sys.run("icacls.exe", &[&d]).map_err(|e| e.to_string())?;
        if !o.ok() {
            return Err(o.text());
        }
        Ok(o.stdout)
    };
    let now = read(sys)?;
    let admins = if lock {
        "*S-1-5-32-544:(OI)(CI)RX"
    } else {
        "*S-1-5-32-544:(OI)(CI)F"
    };
    let seen = ACL_SEEN.lock().unwrap().clone();
    // Applied once per process (and whenever the lock changes or someone edits the ACL).
    let key = format!("{lock}\n{now}");
    if seen.as_deref() == Some(key.as_str()) {
        return Ok(Some(false));
    }
    if report_only && seen.is_some() {
        return Ok(Some(true));
    }
    let service_sid = format!("NT SERVICE\\{SERVICE_NAME}:(OI)(CI)F");
    let o = sys
        .run(
            "icacls.exe",
            &[
                &d,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                &service_sid,
                admins,
            ],
        )
        .map_err(|e| e.to_string())?;
    if !o.ok() {
        return Err(o.text());
    }
    // Everyone else out: Users, Authenticated Users, Everyone.
    let _ = sys.run(
        "icacls.exe",
        &[&d, "/remove:g", "*S-1-5-32-545", "*S-1-5-11", "*S-1-1-0"],
    );
    let after = read(sys)?;
    let drifted = seen.is_some();
    *ACL_SEEN.lock().unwrap() = Some(format!("{lock}\n{after}"));
    Ok(Some(drifted))
}

/// The watchdog task: at startup and every 15 minutes, start the service again with an automatic
/// start type. Written as task XML (schtasks can't give one task two triggers otherwise).
fn task_xml() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Starts the MyDM agent again if it was stopped (mdm.agent_protection@1).</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled><Repetition><Interval>PT15M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger>
  </Triggers>
  <Principals><Principal id="System"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="System">
    <Exec><Command>%SystemRoot%\System32\cmd.exe</Command><Arguments>/c sc.exe config {SERVICE_NAME} start= auto &amp; sc.exe start {SERVICE_NAME}</Arguments></Exec>
  </Actions>
</Task>
"#
    )
}

fn task_exists(sys: &dyn Sys) -> bool {
    sys.run("schtasks.exe", &["/Query", "/TN", TASK])
        .is_ok_and(|o| o.ok())
}

fn create_task(sys: &dyn Sys) -> Result<(), String> {
    let path = std::env::temp_dir().join("mydm-agent-watchdog.xml");
    // Task Scheduler wants UTF-16 for an XML declaring it.
    let mut bytes = vec![0xFF, 0xFE];
    for u in task_xml().encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    sys.write(&path, &bytes, 0o600).map_err(|e| e.to_string())?;
    let p = path.to_string_lossy().to_string();
    let o = sys
        .run("schtasks.exe", &["/Create", "/TN", TASK, "/XML", &p, "/F"])
        .map_err(|e| e.to_string());
    let _ = sys.remove(&path);
    let o = o?;
    if o.ok() {
        Ok(())
    } else {
        Err(o.text())
    }
}

fn delete_task(sys: &dyn Sys) -> Result<(), String> {
    let o = sys
        .run("schtasks.exe", &["/Delete", "/TN", TASK, "/F"])
        .map_err(|e| e.to_string())?;
    if o.ok() || !task_exists(sys) {
        Ok(())
    } else {
        Err(o.text())
    }
}

/// `mdm.agent_protection@1`.
pub struct AgentProtectionPlugin;

impl Plugin for AgentProtectionPlugin {
    fn name(&self) -> &'static str {
        services::PROTECTION_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let p: AgentProtection = match serde_json::from_value(value.clone()) {
            Ok(p) => p,
            Err(e) => return Applied::failed(format!("invalid setting: {e}"), prev.cloned()),
        };
        let mut notes = vec![];
        if p.uninstall_code {
            notes.push("uninstall_code is not supported yet".to_string());
        }
        if !active(sys) {
            notes.push(
                "the agent doesn't run as the MyDMAgent service here: nothing to protect".into(),
            );
            return Applied {
                state: SettingState::Compliant,
                detail: Some(notes.join("; ")),
                record: prev.cloned(),
            };
        }
        let now = chrono::Utc::now().timestamp();
        let mut rec = prev.cloned().unwrap_or_else(|| json!({}));
        let mut changed = false;
        let mut errors = vec![];
        let mut drift = vec![];

        // Service lock.
        match sys.svc_query(SERVICE_NAME) {
            Ok(Some(info)) => {
                let have = info.dacl.clone().unwrap_or_default();
                let locked = same_dacl(&have, services::LOCKED_DACL);
                if p.service_lock && !locked {
                    if p.report_only {
                        drift.push("service lock");
                        set("service_lock", "drifted", true, now);
                    } else {
                        if rec["dacl_before"].is_null() {
                            rec["dacl_before"] = json!(have);
                        }
                        match sys.svc_change(
                            SERVICE_NAME,
                            &SvcChange::Dacl(services::LOCKED_DACL.into()),
                        ) {
                            Ok(()) => {
                                changed = true;
                                set("service_lock", "on", true, now);
                            }
                            Err(e) => {
                                errors.push(format!("service lock: {e}"));
                                set("service_lock", "drifted", true, now);
                            }
                        }
                    }
                } else if p.service_lock {
                    set("service_lock", "on", false, now);
                } else {
                    if let Some(before) = rec["dacl_before"].as_str().map(String::from) {
                        match sys.svc_change(SERVICE_NAME, &SvcChange::Dacl(before)) {
                            Ok(()) => {
                                changed = true;
                                rec["dacl_before"] = Value::Null;
                            }
                            Err(e) => errors.push(format!("removing the service lock: {e}")),
                        }
                    }
                    set("service_lock", "off", false, now);
                }
            }
            Ok(None) => errors.push(format!("the {SERVICE_NAME} service was not found")),
            Err(e) => errors.push(format!("reading the {SERVICE_NAME} service: {e}")),
        }

        // Watchdog task.
        let exists = task_exists(sys);
        if p.watchdog && !exists {
            if p.report_only && rec["task"] == true {
                drift.push("watchdog");
                set("watchdog", "drifted", true, now);
            } else {
                match create_task(sys) {
                    Ok(()) => {
                        changed = true;
                        rec["task"] = json!(true);
                        set("watchdog", "on", rec["task_seen"] == true, now);
                        rec["task_seen"] = json!(true);
                    }
                    Err(e) => errors.push(format!("watchdog task: {e}")),
                }
            }
        } else if p.watchdog {
            rec["task"] = json!(true);
            rec["task_seen"] = json!(true);
            set("watchdog", "on", false, now);
        } else {
            if exists && rec["task"] == true {
                match delete_task(sys) {
                    Ok(()) => changed = true,
                    Err(e) => errors.push(format!("removing the watchdog task: {e}")),
                }
            }
            rec["task"] = json!(false);
            rec["task_seen"] = json!(false);
            set("watchdog", "off", false, now);
        }

        if !errors.is_empty() {
            return Applied::failed(errors.join("; "), Some(rec));
        }
        if !drift.is_empty() {
            notes.insert(
                0,
                format!(
                    "drifted: {} changed on the PC (report only)",
                    drift.join(", ")
                ),
            );
            return Applied {
                state: SettingState::Failed,
                detail: Some(notes.join("; ")),
                record: Some(rec),
            };
        }
        let mut a = Applied::ok(changed, Some(rec));
        if !notes.is_empty() {
            a.detail = Some(notes.join("; "));
        }
        a
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        // Only the MyDMAgent service itself undoes the lock and the task: a `mydm-agent sync`
        // run by hand must keep the record, or the lock would stay with nothing left to lift it.
        if !active(sys) {
            return if record["dacl_before"].is_string() || record["task"] == true {
                Err("left for the MyDMAgent service to undo".into())
            } else {
                Ok(())
            };
        }
        if let Some(before) = record["dacl_before"].as_str() {
            sys.svc_change(SERVICE_NAME, &SvcChange::Dacl(before.to_string()))
                .map_err(|e| format!("removing the service lock: {e}"))?;
        }
        if record["task"] == true && task_exists(sys) {
            delete_task(sys)?;
        }
        let now = chrono::Utc::now().timestamp();
        set("service_lock", "off", false, now);
        set("watchdog", "off", false, now);
        Ok(())
    }
}

fn same_dacl(a: &str, b: &str) -> bool {
    let norm = |s: &str| {
        services::sddl::parse_dacl(s).ok().map(|mut v| {
            v.sort_by(|x, y| (x.allow, x.mask, &x.sid).cmp(&(y.allow, y.mask, &y.sid)));
            v
        })
    };
    a == b || (norm(a).is_some() && norm(a) == norm(b))
}

/// The merged `mdm.agent_protection@1`, if any.
pub fn setting(m: &mdm_core::policy::MergedPolicy) -> AgentProtection {
    m.settings
        .iter()
        .find(|s| s.setting.type_name() == services::PROTECTION_NAME)
        .and_then(|s| serde_json::from_value(s.setting.value.clone()).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn baseline_and_lock() {
        set_running_as_service();
        let sys = FakeSys::new(Platform::Windows);
        sys.service(SERVICE_NAME, "automatic", "running");
        // Not under %ProgramData%: folder ACLs are left alone.
        let p = baseline(&sys, Path::new(r"D:\scratch\mdm"), false, false, 1_000);
        assert!(p.is_empty(), "{p:?}");
        let i = sys.svc_query(SERVICE_NAME).unwrap().unwrap();
        assert_eq!(i.sid_type.as_deref(), Some("unrestricted"));
        assert_eq!(i.recovery.unwrap(), agent_recovery());
        let r = report().unwrap();
        assert_eq!((r.recovery.as_str(), r.service_sid.as_str()), ("on", "on"));

        // Someone takes the recovery actions away: put back and reported.
        sys.services
            .lock()
            .unwrap()
            .get_mut(&SERVICE_NAME.to_ascii_lowercase())
            .unwrap()
            .recovery = None;
        baseline(&sys, Path::new(r"D:\scratch\mdm"), false, false, 2_000);
        let r = report().unwrap();
        assert_eq!(r.recovery, "on");
        assert_eq!(
            r.last_tamper.unwrap().what,
            "recovery was changed on the PC"
        );

        // The lock.
        sys.answer("schtasks.exe /Query", 1, "");
        let a = AgentProtectionPlugin.apply(&sys, "default", &json!({"service_lock": true}), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let i = sys.svc_query(SERVICE_NAME).unwrap().unwrap();
        assert_eq!(i.dacl.as_deref(), Some(services::LOCKED_DACL));
        AgentProtectionPlugin
            .remove(&sys, &a.record.unwrap())
            .unwrap();
        let i = sys.svc_query(SERVICE_NAME).unwrap().unwrap();
        assert_eq!(i.dacl.as_deref(), Some(services::DEFAULT_DACL));
    }

    #[test]
    fn task_xml_is_well_formed() {
        let x = task_xml();
        assert!(x.contains("PT15M") && x.contains("BootTrigger") && x.contains("S-1-5-18"));
        assert!(x.contains("sc.exe start MyDMAgent"));
    }
}
