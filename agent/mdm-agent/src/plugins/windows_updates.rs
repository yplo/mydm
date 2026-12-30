// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.updates@1`: offline update scan against Microsoft's catalog and installs of approved
//! updates **through the Windows Update channel** (PLAN.md, "Windows updates from the WSUS
//! catalog"; README phase 7 spikes "offline scan and install").
//!
//! The catalog (`wsusscn2.cab`) and each approved update's files (fetched from Microsoft on
//! staging, checked against the catalog digests, stored by SHA-256) arrive through the content
//! cache. The Windows Update Agent scans with the catalog as an offline scan package service
//! (`AddScanPackageService`; it needs the agent's SYSTEM context, the API refuses remote
//! sessions). For an approved update the scan reports missing, the agent hands its files to
//! Windows Update (`IUpdate.CopyToCache` on the bundled updates, from a staging folder with the
//! files' original names) and installs it with Windows Update's own installer, so it shows in
//! Windows Update history (client "MyDM Agent") like any update. A scan only reads; results are
//! reused until the catalog or the approvals change or `scan_every_hours` passes.
//!
//! Deferral (docs/contracts/v1.md §17): an approved update waits `defer_days` (default 3, or the
//! item's own `defer_days`) after its `approved_at`, counted on the device's clock so it works
//! offline. A deferred update is not installed and, while deferred, doesn't count as missing.
//! A result taken before the last boot is never reused, so a pending restart clears once done.

use super::{Applied, Plugin};
use crate::sys::Sys;
use chrono::{DateTime, Utc};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub struct WindowsUpdates;

/// Scan, then install the approved missing updates. Input through the environment (never in the
/// script text): `MDM_CATALOG` (path) and `MDM_INSTALL` (JSON: update id → staged file paths).
const SCAN_INSTALL: &str = r#"$ErrorActionPreference = 'Stop'
$install = @{}
if ($env:MDM_INSTALL) { (ConvertFrom-Json $env:MDM_INSTALL).PSObject.Properties | ForEach-Object { $install[$_.Name.ToLower()] = @($_.Value) } }
$sm = New-Object -ComObject Microsoft.Update.ServiceManager
$svc = $sm.AddScanPackageService('MyDM offline catalog', $env:MDM_CATALOG, 1)
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = 'MyDM Agent'
  $s = $session.CreateUpdateSearcher()
  $s.ServerSelection = 3
  $s.ServiceID = $svc.ServiceID
  $r = $s.Search("IsInstalled=0 and Type='Software'")
  $missing = @(); $installed = @()
  $coll = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $r.Updates) {
    $id = $u.Identity.UpdateID.ToLower()
    $missing += [ordered]@{ kb = (@($u.KBArticleIDs) -join ','); title = $u.Title; severity = $u.MsrcSeverity; id = $id
      security = [bool](@($u.Categories | Where-Object { $_.Type -eq 'UpdateClassification' -and ($_.Name -match 'Security|Critical') }).Count) }
    if ($install.ContainsKey($id)) {
      if (-not $u.EulaAccepted) { $u.AcceptEula() }
      foreach ($b in $u.BundledUpdates) {
        $sc = New-Object -ComObject Microsoft.Update.StringColl
        foreach ($f in $install[$id]) { [void]$sc.Add($f) }
        $b.CopyToCache($sc)
      }
      [void]$coll.Add($u)
    }
  }
  if ($coll.Count -gt 0) {
    $inst = $session.CreateUpdateInstaller()
    $inst.Updates = $coll
    $res = $inst.Install()
    for ($i = 0; $i -lt $coll.Count; $i++) {
      $ur = $res.GetUpdateResult($i)
      $installed += [ordered]@{ id = $coll.Item($i).Identity.UpdateID.ToLower(); kb = (@($coll.Item($i).KBArticleIDs) -join ',')
        result = $ur.ResultCode; hresult = $ur.HResult; reboot = [bool]$ur.RebootRequired }
    }
  }
  ConvertTo-Json -Compress -Depth 4 @{ missing = $missing; installed = $installed }
} finally { $sm.RemoveService($svc.ServiceID) }
"#;

/// An approved update: its id and (file name, local path) of each file.
type Approved = (String, Vec<(String, String)>);

/// An approved update still in its deferral: id, KB, until when.
type Deferred = (String, String, DateTime<Utc>);

/// When an approved update may install: `approved_at` + its deferral. `None` (install now) for
/// items without `approved_at`, written before deferral existed.
fn release_at(value: &Value, item: &Value) -> Option<DateTime<Utc>> {
    let at = item["approved_at"]
        .as_str()?
        .parse::<DateTime<Utc>>()
        .ok()?;
    let days = item["defer_days"]
        .as_i64()
        .or_else(|| value["defer_days"].as_i64())
        .unwrap_or(3)
        .clamp(0, 365);
    Some(at + chrono::Duration::days(days))
}

/// Approved updates: (update id, local paths of its files), only those whose files are all cached
/// and whose deferral has passed; the ones still waiting for files; the deferred ones.
fn approved(value: &Value, now: DateTime<Utc>) -> (Vec<Approved>, Vec<String>, Vec<Deferred>) {
    let mut ready = vec![];
    let mut waiting = vec![];
    let mut deferred = vec![];
    for a in value["install"].as_array().into_iter().flatten() {
        let Some(id) = a["update_id"].as_str().map(str::to_ascii_lowercase) else {
            continue;
        };
        if let Some(until) = release_at(value, a).filter(|t| *t > now) {
            deferred.push((id, a["kb"].as_str().unwrap_or_default().to_string(), until));
            continue;
        }
        let files: Vec<(String, String, Option<String>)> = a["files"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| {
                (
                    f["name"].as_str().unwrap_or_default().to_string(),
                    f["sha256"].as_str().unwrap_or_default().to_string(),
                    f["local_path"].as_str().map(String::from),
                )
            })
            .collect();
        if files.is_empty() || files.iter().any(|(_, _, p)| p.is_none()) {
            waiting.push(id);
            continue;
        }
        ready.push((
            id,
            files
                .into_iter()
                .map(|(n, _, p)| (n, p.unwrap_or_default()))
                .collect(),
        ));
    }
    (ready, waiting, deferred)
}

/// The approved updates past their deferral that the last scan found missing and that weren't
/// installed since: `None` without any, also before the first scan.
pub(super) fn due(value: &Value, prev: Option<&Value>, now: DateTime<Utc>) -> Option<String> {
    let prev = prev?;
    let missing = as_list(&prev["missing"]);
    let installed = as_list(&prev["installed"]);
    let (ready, waiting, _) = approved(value, now);
    let mut ids: Vec<String> = ready.into_iter().map(|(id, _)| id).chain(waiting).collect();
    ids.retain(|id| {
        let is = |x: &Value| x["id"].as_str() == Some(id.as_str());
        missing.iter().any(is)
            && !installed
                .iter()
                .any(|x| is(x) && matches!(x["result"].as_i64(), Some(2 | 3)))
    });
    ids.sort();
    (!ids.is_empty()).then(|| ids.join(","))
}

/// `<content cache's parent>\update-stage` from the catalog's cached path, with the separator
/// that path uses. Built from the string rather than `Path::parent`, which doesn't split on `\`
/// off Windows, so the Windows-path tests behave the same on Linux CI.
fn stage_base(local: &str) -> Option<(String, char)> {
    let sep = if local.contains('\\') { '\\' } else { '/' };
    let dir = &local[..local.rfind(sep)?];
    let parent = &dir[..dir.rfind(sep)?];
    Some((format!("{parent}{sep}update-stage"), sep))
}

/// File names as the catalog gives them: plain names only (they become paths in a staging folder).
fn safe_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 200
        && !n.starts_with('.')
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Business hours and activity (`mdm.update_schedule@1`, crate::schedule): takes the approved
/// updates the schedule holds out of `ready` and returns them as (id, KB, why). Only updates the
/// last scan found missing (or all, before a first scan) ask the schedule, so an update that is
/// already installed never starts a hold. Security: the scan says so, or the update was approved
/// without deferral (an urgent fix).
fn hold_back(ready: &mut Vec<Approved>, value: &Value, prev: Option<&Value>) -> Vec<Held> {
    let missing = prev.map(|p| as_list(&p["missing"]));
    let mut held = vec![];
    ready.retain(|(id, _)| {
        let scanned = missing
            .as_ref()
            .map(|m| m.iter().find(|x| x["id"].as_str() == Some(id.as_str())));
        if matches!(scanned, Some(None)) {
            return true;
        }
        let item = value["install"].as_array().into_iter().flatten().find(|a| {
            a["update_id"]
                .as_str()
                .map(str::to_ascii_lowercase)
                .as_deref()
                == Some(id)
        });
        let security = scanned.flatten().is_some_and(|m| m["security"] == true)
            || item.is_some_and(|a| a["defer_days"].as_i64() == Some(0));
        let d = crate::schedule::check(mdm_core::update_schedule::Kind::Os, id, security);
        // Install plans (contract §38): an update the server holds waits like a scheduled one.
        let plan = crate::install_plan::held(mdm_core::install_plan::Kind::OsUpdate, id);
        if d.goes() && plan.is_none() {
            return true;
        }
        let kb = item
            .and_then(|a| a["kb"].as_str())
            .unwrap_or_default()
            .to_string();
        held.push((id.clone(), kb, plan.or(d.detail()).unwrap_or_default()));
        false
    });
    held
}

/// An approved update the update schedule holds back: id, KB, why.
type Held = (String, String, String);

fn summary(
    missing: &[Value],
    installed: &[Value],
    only_security: bool,
    deferred: &[Deferred],
    held: &[Held],
) -> (SettingState, Option<String>) {
    let restart: Vec<String> = installed
        .iter()
        .filter(|i| i["reboot"] == true && matches!(i["result"].as_i64(), Some(2 | 3)))
        .map(|i| format!("KB{}", i["kb"].as_str().unwrap_or("?")))
        .collect();
    let done: Vec<&str> = installed
        .iter()
        .filter(|i| matches!(i["result"].as_i64(), Some(2 | 3)))
        .filter_map(|i| i["id"].as_str())
        .collect();
    let failed: Vec<String> = installed
        .iter()
        .filter(|i| !matches!(i["result"].as_i64(), Some(2 | 3)))
        .map(|i| {
            format!(
                "KB{} (result {}, {:#x})",
                i["kb"].as_str().unwrap_or("?"),
                i["result"],
                i["hresult"].as_i64().unwrap_or(0)
            )
        })
        .collect();
    let relevant: Vec<&Value> = missing
        .iter()
        .filter(|m| !only_security || m["security"] == true)
        .filter(|m| !m["id"].as_str().is_some_and(|id| done.contains(&id)))
        .filter(|m| {
            !m["id"].as_str().is_some_and(|id| {
                deferred.iter().any(|d| d.0 == id) || held.iter().any(|h| h.0 == id)
            })
        })
        .collect();
    let mut notes = vec![];
    for (id, kb, why) in held {
        let name = if kb.is_empty() {
            id.clone()
        } else {
            format!("KB{kb}")
        };
        notes.push(format!("{name} {why}"));
    }
    // Only those the scan found missing: an installed update needs no deferral note.
    let waiting: Vec<String> = deferred
        .iter()
        .filter(|d| {
            missing
                .iter()
                .any(|m| m["id"].as_str() == Some(d.0.as_str()))
        })
        .map(|(id, kb, until)| {
            let name = if kb.is_empty() {
                id.clone()
            } else {
                format!("KB{kb}")
            };
            format!("{name} until {}", until.format("%Y-%m-%d %H:%M UTC"))
        })
        .collect();
    if !waiting.is_empty() {
        notes.push(format!("deferred: {}", waiting.join(", ")));
    }
    if !restart.is_empty() {
        notes.push(format!(
            "installed through Windows Update, restart pending: {}",
            restart.join(", ")
        ));
    }
    if !failed.is_empty() {
        notes.push(format!("install failed: {}", failed.join(", ")));
    }
    let waits = held.iter().any(|h| {
        missing
            .iter()
            .any(|m| m["id"].as_str() == Some(h.0.as_str()))
    });
    if relevant.is_empty() && failed.is_empty() {
        let state = if waits {
            SettingState::Pending
        } else if done.is_empty() {
            SettingState::Compliant
        } else {
            SettingState::Applied
        };
        return (state, (!notes.is_empty()).then(|| notes.join("; ")));
    }
    let list: Vec<String> = relevant
        .iter()
        .take(8)
        .map(|m| {
            let kb = m["kb"]
                .as_str()
                .filter(|k| !k.is_empty())
                .map(|k| format!("KB{k}"));
            let sev = m["severity"].as_str().filter(|s| !s.is_empty());
            match (kb, sev) {
                (Some(k), Some(s)) => format!("{k} ({s})"),
                (Some(k), None) => k,
                _ => m["title"]
                    .as_str()
                    .unwrap_or("?")
                    .chars()
                    .take(60)
                    .collect(),
            }
        })
        .collect();
    if !relevant.is_empty() {
        notes.insert(
            0,
            format!(
                "{} {}update(s) missing: {}{}",
                relevant.len(),
                if only_security { "security " } else { "" },
                list.join(", "),
                if relevant.len() > 8 { ", …" } else { "" }
            ),
        );
    }
    (SettingState::Failed, Some(notes.join("; ")))
}

fn as_list(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        Value::Object(_) => vec![v.clone()],
        _ => vec![],
    }
}

impl Plugin for WindowsUpdates {
    fn name(&self) -> &'static str {
        "windows.updates"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let sha = value
            .pointer("/mdm/sha256")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let only_security = value["compliant_when"].as_str() != Some("no_missing");
        let every = value["scan_every_hours"]
            .as_i64()
            .unwrap_or(24)
            .clamp(1, 720);
        let (mut ready, waiting, deferred) = approved(value, Utc::now());
        let held = hold_back(&mut ready, value, prev);
        let approvals: Vec<&str> = ready.iter().map(|(id, _)| id.as_str()).collect();
        // Reuse the last result unless the catalog or the approvals changed, an approved update
        // was missing last time, or the interval passed.
        let fresh = prev.filter(|p| {
            p["catalog"] == json!(sha)
                && p["approved"] == json!(approvals)
                && !as_list(&p["missing"]).iter().any(|m| {
                    m["id"].as_str().is_some_and(|id| approvals.contains(&id))
                        && !as_list(&p["installed"]).iter().any(|i| i["id"] == m["id"])
                })
                // Boot time is derived from uptime and can drift by a second or two.
                && p["boot"]
                    .as_u64()
                    .zip(sys.boot_time())
                    .is_some_and(|(a, b)| a.abs_diff(b) < 120)
                && p["scanned_at"]
                    .as_str()
                    .and_then(|t| t.parse::<DateTime<Utc>>().ok())
                    .is_some_and(|t| (Utc::now() - t).num_hours() < every)
        });
        if let Some(p) = fresh {
            let (state, detail) = summary(
                &as_list(&p["missing"]),
                &as_list(&p["installed"]),
                only_security,
                &deferred,
                &held,
            );
            return Applied {
                state,
                detail,
                record: Some(p.clone()),
            };
        }
        let Some(path) = value.pointer("/mdm/local_path").and_then(Value::as_str) else {
            return Applied::failed("waiting for the catalog to download", prev.cloned());
        };
        // Stage approved files under their catalog names (Windows Update matches them by name).
        let base = stage_base(path);
        let mut install = serde_json::Map::new();
        for (id, files) in &ready {
            let Some((base, sep)) = &base else { break };
            let dir = format!("{base}{sep}{id}");
            let mut paths = vec![];
            for (name, src) in files {
                if !safe_name(name) {
                    return Applied::failed(
                        format!("unsafe file name {name:?} for {id}"),
                        prev.cloned(),
                    );
                }
                let dst = PathBuf::from(format!("{dir}{sep}{name}"));
                if !sys.exists(&dst) {
                    match sys.read(Path::new(src)) {
                        Ok(Some(b)) => {
                            if let Err(e) = sys.write(&dst, &b, 0o600) {
                                return Applied::failed(
                                    format!("staging {name}: {e}"),
                                    prev.cloned(),
                                );
                            }
                        }
                        _ => {
                            return Applied::failed(
                                format!("cached file for {name} is gone"),
                                prev.cloned(),
                            )
                        }
                    }
                }
                paths.push(Value::String(dst.to_string_lossy().into_owned()));
            }
            install.insert(id.clone(), Value::Array(paths));
        }
        // The App Store says that they are being installed.
        let _installing = crate::store_updates::installing(install.keys());
        if !install.is_empty() {
            crate::progress::started();
        }
        let script = format!(
            "$env:MDM_CATALOG = '{}'\n$env:MDM_INSTALL = '{}'\n{SCAN_INSTALL}",
            path.replace('\'', "''"),
            Value::Object(install).to_string().replace('\'', "''")
        );
        let out = match sys.run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        ) {
            Ok(o) if o.ok() => o.stdout,
            Ok(o) => {
                return Applied::failed(format!("Windows Update: {}", o.text()), prev.cloned())
            }
            Err(e) => return Applied::failed(format!("Windows Update: {e}"), prev.cloned()),
        };
        if let Some((base, sep)) = &base {
            for (id, files) in &ready {
                for (name, _) in files {
                    let _ = sys.remove(Path::new(&format!("{base}{sep}{id}{sep}{name}")));
                }
            }
        }
        let parsed: Value = match serde_json::from_str(out.trim()) {
            Ok(v) => v,
            Err(e) => return Applied::failed(format!("Windows Update output: {e}"), prev.cloned()),
        };
        let (missing, installed) = (as_list(&parsed["missing"]), as_list(&parsed["installed"]));
        let (state, mut detail) = summary(&missing, &installed, only_security, &deferred, &held);
        if !waiting.is_empty() {
            let w = format!(
                "waiting for the files of {} approved update(s)",
                waiting.len()
            );
            detail = Some(match detail {
                Some(d) => format!("{d}; {w}"),
                None => w,
            });
        }
        Applied {
            state,
            detail,
            record: Some(
                json!({"catalog": sha, "approved": approvals, "scanned_at": Utc::now().to_rfc3339(), "boot": sys.boot_time(),
                                "missing": missing, "installed": installed}),
            ),
        }
    }
    fn remove(&self, _sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const ID: &str = "70ac95c1-9e68-467d-9f66-16b186dfb8b2";

    fn v() -> Value {
        json!({"mdm": {"sha256": "c".repeat(64), "local_path": r"C:\ProgramData\MDM\content\cccc"}})
    }

    #[test]
    fn scans_then_reuses_the_result() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe",
            0,
            r#"{"missing":[{"kb":"5132061","title":"2026-11 Cumulative Update","severity":"Critical","security":true,"id":"a"},{"kb":"890830","title":"MSRT","severity":"","security":false,"id":"b"}],"installed":[]}"#,
        );
        let r = WindowsUpdates.apply(&sys, "default", &v(), None);
        assert_eq!(r.state, SettingState::Failed);
        assert_eq!(
            r.detail.as_deref(),
            Some("1 security update(s) missing: KB5132061 (Critical)")
        );
        let n = sys.ran().len();
        assert_eq!(
            WindowsUpdates
                .apply(&sys, "default", &v(), r.record.as_ref())
                .state,
            SettingState::Failed
        );
        assert_eq!(sys.ran().len(), n, "fresh result reused, no scan");
        *sys.boot.lock().unwrap() = Some(2_000);
        WindowsUpdates.apply(&sys, "default", &v(), r.record.as_ref());
        assert_eq!(
            sys.ran().len(),
            n + 1,
            "rebooted since the scan: scanned again"
        );
        let n = n + 1;
        *sys.boot.lock().unwrap() = Some(1_000);
        let mut newer = v();
        newer["mdm"]["sha256"] = json!("d".repeat(64));
        WindowsUpdates.apply(&sys, "default", &newer, r.record.as_ref());
        assert_eq!(sys.ran().len(), n + 1, "a new catalog is scanned");
    }

    #[test]
    fn business_hours_hold_approved_updates_until_the_deadline() {
        use mdm_core::update_schedule::{Activity, Schedule};
        use std::sync::Arc;
        let sys = FakeSys::new(Platform::Windows);
        sys.put(r"C:\ProgramData\MDM\content\aaaa.cab", "payload");
        let mut val = v();
        val["install"] = json!([{"update_id": ID, "kb": "5127690", "files": [
            {"name": "kb5127690.cab", "sha256": "a".repeat(64),
             "local_path": r"C:\ProgramData\MDM\content\aaaa.cab"}]}]);
        sys.answer(
            "powershell.exe",
            0,
            &format!(r#"{{"missing":[{{"kb":"5127690","title":"CU","severity":"Important","security":false,"id":"{ID}"}}],"installed":[]}}"#),
        );
        let always = Schedule::from_value(
            &json!({"business_hours": [{"days": ["mon","tue","wed","thu","fri","sat","sun"], "start": "00:00", "end": "00:00"}]}),
        );
        let now = Utc::now();
        let gate = Arc::new(crate::schedule::Gate::with(
            Some(always),
            Activity::default(),
            now,
            0,
        ));
        let r = {
            let _g = crate::schedule::enter(gate.clone());
            WindowsUpdates.apply(&sys, "default", &val, None)
        };
        // First round: no scan yet, so it asks the schedule and holds it; the scan still runs.
        assert_eq!(r.state, SettingState::Pending, "{:?}", r.detail);
        assert!(
            r.detail
                .as_deref()
                .unwrap()
                .starts_with("KB5127690 held: business hours"),
            "{:?}",
            r.detail
        );
        let script = sys.ran().last().unwrap().clone();
        assert!(script.contains("$env:MDM_INSTALL = '{}'"), "{script}");
        // 73 hours later the deferral limit wins and the update installs.
        let moved = Arc::new(gate.advanced(chrono::Duration::hours(73)));
        let r2 = {
            let _g = crate::schedule::enter(moved);
            WindowsUpdates.apply(&sys, "default", &val, r.record.as_ref())
        };
        let script = sys.ran().last().unwrap().clone();
        assert!(
            script.contains(&format!(r#"$env:MDM_INSTALL = '{{"{ID}":["#)),
            "{script}: {:?}",
            r2.detail
        );
    }

    #[test]
    fn installs_approved_updates_through_windows_update() {
        let sys = FakeSys::new(Platform::Windows);
        sys.put(r"C:\ProgramData\MDM\content\aaaa.cab", "payload");
        let mut val = v();
        val["install"] = json!([{"update_id": ID.to_uppercase(), "kb": "5127690", "files": [
            {"name": "windows11.0-kb5127690-x64-ndp481_0da8.cab", "sha256": "a".repeat(64),
             "local_path": r"C:\ProgramData\MDM\content\aaaa.cab"}]}]);
        sys.answer(
            "powershell.exe",
            0,
            &format!(r#"{{"missing":[{{"kb":"5127690","title":".NET CU","severity":"Critical","security":true,"id":"{ID}"}}],"installed":[{{"id":"{ID}","kb":"5127690","result":2,"hresult":0,"reboot":true}}]}}"#),
        );
        let r = WindowsUpdates.apply(&sys, "default", &val, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        assert_eq!(
            r.detail.as_deref(),
            Some("installed through Windows Update, restart pending: KB5127690")
        );
        let script = sys.ran().last().unwrap().clone();
        assert!(
            script.contains(r#"$env:MDM_INSTALL = '{"70ac95c1-9e68-467d-9f66-16b186dfb8b2":["#),
            "{script}"
        );
        assert!(script.contains(r"update-stage\\70ac95c1-9e68-467d-9f66-16b186dfb8b2\\windows11.0-kb5127690-x64-ndp481_0da8.cab"));
        assert!(script.contains("CopyToCache") && script.contains("CreateUpdateInstaller"));
        // The staged copy is cleaned up.
        assert!(sys
            .files
            .lock()
            .unwrap()
            .keys()
            .all(|k| !k.to_string_lossy().contains("update-stage")));
    }

    #[test]
    fn approved_updates_wait_for_their_deferral() {
        let sys = FakeSys::new(Platform::Windows);
        sys.put(r"C:\c.cab", "x");
        let recent = (Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        let old = (Utc::now() - chrono::Duration::days(4)).to_rfc3339();
        let file = json!([{"name": "x.cab", "sha256": "a".repeat(64), "local_path": r"C:\c.cab"}]);
        let two = "11111111-2222-3333-4444-555555555555";
        let mut val = v();
        val["install"] = json!([
            {"update_id": ID, "kb": "5127690", "approved_at": recent, "files": file},
            {"update_id": two, "kb": "5000001", "approved_at": old, "files": file}]);
        sys.answer(
            "powershell.exe",
            0,
            &format!(r#"{{"missing":[{{"kb":"5127690","title":"CU","severity":"Critical","security":true,"id":"{ID}"}},{{"kb":"5000001","title":"x","severity":"Critical","security":true,"id":"{two}"}}],"installed":[{{"id":"{two}","kb":"5000001","result":2,"hresult":0,"reboot":false}}]}}"#),
        );
        let r = WindowsUpdates.apply(&sys, "default", &val, None);
        let script = sys.ran().last().unwrap().clone();
        assert!(
            script.contains(two) && !script.contains(ID),
            "default 3 days: only the old one installs"
        );
        assert_eq!(
            r.state,
            SettingState::Applied,
            "a deferred update is not a failure: {:?}",
            r.detail
        );
        assert!(
            r.detail
                .as_deref()
                .unwrap()
                .contains("deferred: KB5127690 until "),
            "{:?}",
            r.detail
        );
        // The item's own deferral wins: 0 installs at once.
        val["install"][0]["defer_days"] = json!(0);
        WindowsUpdates.apply(&sys, "default", &val, r.record.as_ref());
        assert!(
            sys.ran().last().unwrap().contains(ID),
            "approvals changed: rescanned and installed"
        );
        // The policy's deferral applies to every item; items without approved_at install now.
        val["defer_days"] = json!(10);
        val["install"][0]["defer_days"] = Value::Null;
        let (ready, _, deferred) = approved(&val, Utc::now());
        assert!(ready.is_empty() && deferred.len() == 2);
        val["install"][0]
            .as_object_mut()
            .unwrap()
            .remove("approved_at");
        let (ready, _, _) = approved(&val, Utc::now());
        assert_eq!(ready.len(), 1);
    }

    #[test]
    fn waits_for_files_and_refuses_odd_names() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 0, r#"{"missing":[],"installed":[]}"#);
        let mut val = v();
        val["install"] =
            json!([{"update_id": ID, "files": [{"name": "x.cab", "sha256": "a".repeat(64)}]}]);
        let r = WindowsUpdates.apply(&sys, "default", &val, None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(r
            .detail
            .unwrap()
            .contains("waiting for the files of 1 approved update"));
        sys.put(r"C:\c.cab", "x");
        val["install"][0]["files"][0] =
            json!({"name": "..\\evil.cab", "sha256": "a".repeat(64), "local_path": r"C:\c.cab"});
        assert_eq!(
            WindowsUpdates.apply(&sys, "default", &val, None).state,
            SettingState::Failed
        );
    }
}
