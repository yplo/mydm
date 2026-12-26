// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.update_source@1`: point Windows Update at the MDM's built-in WSUS endpoint (PLAN.md,
//! "Distribution through the WSUS channel"; build plan phase 14). It writes the Windows Update
//! policy values Group Policy would write for a WSUS server, through the same undo records as
//! `windows.registry@1`, so removing the setting puts the previous values back.
//!
//! A Windows Update service that is already running keeps the values it read at its start, so after
//! a change the agent restarts it, but never while Windows installs updates: the setting's record
//! then says `restart_service`, and the next rounds try again.

use super::{registry::Registry, Applied, Plugin};
use crate::sys::{RegValue, SvcChange, Sys};
use mdm_core::Platform;
use serde_json::{json, Value};

pub struct UpdateSource;

const WU: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
const AU: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";

fn url_ok(u: &str) -> bool {
    (u.starts_with("https://") || u.starts_with("http://"))
        && u.len() <= 300
        && !u.chars().any(char::is_whitespace)
}

/// The registry values for this setting, as `windows.registry@1` items.
fn values(value: &Value) -> Result<Vec<Value>, String> {
    let server = value["server_url"]
        .as_str()
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| url_ok(s))
        .ok_or("server_url must be an http:// or https:// address")?;
    let content = match value["content_url"].as_str().filter(|s| !s.is_empty()) {
        Some(c) if url_ok(c) => c.trim_end_matches('/'),
        Some(_) => return Err("content_url must be an http:// or https:// address".into()),
        None => server,
    };
    let au_options = match value["install"].as_str().unwrap_or("automatic") {
        "automatic" => 4,
        "download_notify" => 3,
        "notify" => 2,
        other => return Err(format!("unknown install mode {other}")),
    };
    let hour = value["install_hour"].as_u64().unwrap_or(3).min(23);
    let block = value["block_internet"].as_bool().unwrap_or(true);
    let s = |key: &str, name: &str, data: &str| json!({"key": key, "name": name, "type": "string", "data": data});
    let d = |key: &str, name: &str, data: u64| json!({"key": key, "name": name, "type": "dword", "data": data});
    Ok(vec![
        s(WU, "WUServer", server),
        s(WU, "WUStatusServer", server),
        s(WU, "UpdateServiceUrlAlternate", content),
        d(
            WU,
            "DoNotConnectToWindowsUpdateInternetLocations",
            u64::from(block),
        ),
        d(AU, "UseWUServer", 1),
        d(AU, "NoAutoUpdate", 0),
        d(AU, "AUOptions", au_options),
        d(AU, "ScheduledInstallDay", 0),
        d(AU, "ScheduledInstallTime", hour),
    ])
}

const SERVICE: &str = "wuauserv";

/// Prints `installing` while Windows Update installs or removes updates, else `idle`.
/// `IsBusy` alone isn't enough: it stayed false while another program installed an update. The
/// System log has each update's start (43) and end (19 done, 20 failed), so an update whose
/// newest entry is a start is being installed. A start without an end counts for 6 hours and
/// only since the PC started. Windows' own work on its files (`TiWorker`) doesn't count: it
/// also cleans up without any update.
const BUSY: &str = "$ErrorActionPreference = 'Stop'; \
    $busy = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateInstaller().IsBusy; \
    $since = (Get-Date).AddMilliseconds(-[Math]::Min(21600000, [Diagnostics.Stopwatch]::GetTimestamp() * 1000.0 / [Diagnostics.Stopwatch]::Frequency)); \
    try { $log = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19, 20, 43; StartTime = $since }) } \
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }; $log = @() }; \
    $seen = @{}; \
    foreach ($e in ($log | Sort-Object RecordId -Descending)) { \
        $id = [string]($e.Properties | Where-Object { $_.Value -is [guid] } | Select-Object -First 1).Value; \
        if (-not $seen.ContainsKey($id)) { $seen[$id] = 1; if ($e.Id -eq 43) { $busy = $true } } \
    }; \
    if ($busy) { 'installing' } else { 'idle' }";

/// What Windows Update reads now, to tell whether a round changed it.
fn current(sys: &dyn Sys) -> Vec<Option<RegValue>> {
    [
        (WU, "WUServer"),
        (WU, "WUStatusServer"),
        (WU, "UpdateServiceUrlAlternate"),
        (WU, "DoNotConnectToWindowsUpdateInternetLocations"),
        (AU, "UseWUServer"),
        (AU, "NoAutoUpdate"),
        (AU, "AUOptions"),
        (AU, "ScheduledInstallDay"),
        (AU, "ScheduledInstallTime"),
    ]
    .iter()
    .map(|(k, n)| sys.reg_get(k, n).ok().flatten())
    .collect()
}

/// Make the Windows Update service read the changed values. `Err` says why it has to wait.
fn restart_service(sys: &dyn Sys) -> Result<(), String> {
    let svc = match sys.svc_query(SERVICE) {
        Ok(Some(s)) => s,
        // Not there: nothing holds old values.
        Ok(None) => return Ok(()),
        Err(e) => return Err(format!("the Windows Update service can't be asked: {e}")),
    };
    // Windows starts it when it is needed, and it reads the new values then.
    if svc.state == "stopped" {
        return Ok(());
    }
    // No clear answer waits too, and says so.
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", BUSY],
        )
        .map_err(|e| format!("asking whether Windows installs updates failed: {e}"))?;
    match (o.ok(), o.stdout.trim()) {
        (true, "idle") => {}
        (true, "installing") => return Err("Windows is installing updates".into()),
        _ => {
            let why: String = o.stderr.split_whitespace().collect::<Vec<_>>().join(" ");
            let why: String = why.chars().take(200).collect();
            return Err(format!(
                "asking whether Windows installs updates failed: {why}"
            ));
        }
    }
    sys.svc_change(SERVICE, &SvcChange::Stop { dependents: false })
        .map_err(|e| format!("the Windows Update service didn't stop: {e}"))?;
    // Stopped is enough for the new values. Windows 7 doesn't start it again by itself, though.
    if svc.startup != "disabled" {
        if let Err(e) = sys.svc_change(SERVICE, &SvcChange::Start) {
            tracing::warn!(error = %e, "starting the Windows Update service again");
        }
    }
    Ok(())
}

impl Plugin for UpdateSource {
    fn name(&self) -> &'static str {
        "windows.update_source"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let v = match values(value) {
            Ok(v) => v,
            // Keep what was set before, so a fixed setting or removal can still undo it.
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let before = current(sys);
        let mut a = Registry.apply(sys, id, &json!({"values": v}), prev);
        let waiting = prev.is_some_and(|p| p["restart_service"] == true);
        if waiting || current(sys) != before {
            if let Err(why) = restart_service(sys) {
                if let Some(r) = a.record.as_mut() {
                    r["restart_service"] = json!(true);
                }
                let note = format!(
                    "Windows Update uses the new settings once its service restarts ({why})"
                );
                a.detail = Some(match a.detail.take() {
                    Some(d) => format!("{d}; {note}"),
                    None => note,
                });
            }
        }
        a
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let before = current(sys);
        Registry.remove(sys, record)?;
        // The record goes with the setting, so there is no later round to try again: a service
        // that is busy now reads the old values at its next start.
        if record["restart_service"] == true || current(sys) != before {
            if let Err(why) = restart_service(sys) {
                tracing::info!(%why, "Windows Update keeps the removed settings until it restarts");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;

    #[test]
    fn points_windows_update_at_the_mdm_and_puts_it_back() {
        let sys = FakeSys::new(Platform::Windows);
        // A WSUS server set by hand before enrollment comes back afterwards.
        sys.reg_set(
            WU,
            "WUServer",
            &RegValue::String("http://old-wsus:8530".into()),
        )
        .unwrap();
        let v = json!({"server_url": "https://mdm.example:8443/", "install_hour": 2});
        let a = UpdateSource.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let get = |k: &str, n: &str| sys.reg_get(k, n).unwrap();
        assert_eq!(
            get(WU, "WUServer"),
            Some(RegValue::String("https://mdm.example:8443".into()))
        );
        assert_eq!(
            get(WU, "UpdateServiceUrlAlternate"),
            Some(RegValue::String("https://mdm.example:8443".into()))
        );
        assert_eq!(
            get(WU, "DoNotConnectToWindowsUpdateInternetLocations"),
            Some(RegValue::Dword(1))
        );
        assert_eq!(get(AU, "UseWUServer"), Some(RegValue::Dword(1)));
        assert_eq!(get(AU, "AUOptions"), Some(RegValue::Dword(4)));
        assert_eq!(get(AU, "ScheduledInstallTime"), Some(RegValue::Dword(2)));
        let rec = a.record.unwrap();
        assert_eq!(
            UpdateSource.apply(&sys, "default", &v, Some(&rec)).state,
            SettingState::Compliant
        );

        UpdateSource.remove(&sys, &rec).unwrap();
        assert_eq!(
            get(WU, "WUServer"),
            Some(RegValue::String("http://old-wsus:8530".into()))
        );
        assert_eq!(get(AU, "UseWUServer"), None);
        assert_eq!(
            get(WU, "DoNotConnectToWindowsUpdateInternetLocations"),
            None
        );
    }

    fn restarts(sys: &FakeSys) -> usize {
        let ran = sys.ran();
        let count = |what: &str| ran.iter().filter(|c| c.starts_with(what)).count();
        assert_eq!(count("svc wuauserv Stop"), count("svc wuauserv Start"));
        count("svc wuauserv Stop")
    }

    #[test]
    fn a_running_service_is_restarted_once_when_the_address_changes() {
        let sys = FakeSys::new(Platform::Windows);
        sys.service("wuauserv", "manual", "running");
        sys.answer("powershell.exe", 0, "idle\r\n");
        let old = json!({"server_url": "https://mydm-device.mdm.example"});
        let new = json!({"server_url": "https://mdm.example"});
        let rec = UpdateSource.apply(&sys, "default", &old, None).record;
        assert_eq!(restarts(&sys), 1);
        let a = UpdateSource.apply(&sys, "default", &old, rec.as_ref());
        assert_eq!((a.state, restarts(&sys)), (SettingState::Compliant, 1));
        let a = UpdateSource.apply(&sys, "default", &new, a.record.as_ref());
        assert_eq!((a.state, restarts(&sys)), (SettingState::Applied, 2));
        assert_eq!(a.detail, None);
        assert_eq!(a.record.as_ref().unwrap()["restart_service"], Value::Null);
        UpdateSource.remove(&sys, &a.record.unwrap()).unwrap();
        assert_eq!(restarts(&sys), 3);
    }

    #[test]
    fn an_install_in_progress_is_never_interrupted() {
        let sys = FakeSys::new(Platform::Windows);
        sys.service("wuauserv", "manual", "running");
        let v = json!({"server_url": "https://mdm.example"});
        let mut rec = None;
        // Busy, and answers that say nothing, wait; the wait survives a changed setting.
        for (code, out) in [(0, "installing"), (1, ""), (0, "")] {
            sys.answer("powershell.exe", code, out);
            let a = UpdateSource.apply(&sys, "default", &v, rec.as_ref());
            assert_ne!(a.state, SettingState::Failed);
            assert!(a.detail.unwrap().contains("once its service restarts"));
            assert_eq!(a.record.as_ref().unwrap()["restart_service"], true);
            rec = a.record;
        }
        assert_eq!(restarts(&sys), 0);
        sys.answer("powershell.exe", 0, "idle");
        let a = UpdateSource.apply(&sys, "default", &v, rec.as_ref());
        assert_eq!((a.state, restarts(&sys)), (SettingState::Compliant, 1));
        assert_eq!(a.record.unwrap()["restart_service"], Value::Null);
    }

    #[test]
    fn a_stopped_service_is_left_alone() {
        let sys = FakeSys::new(Platform::Windows);
        sys.service("wuauserv", "manual", "stopped");
        let v = json!({"server_url": "https://mdm.example"});
        let a = UpdateSource.apply(&sys, "default", &v, None);
        assert_eq!((a.detail, sys.ran().len()), (None, 0));
        // One that is turned off but still runs is stopped and stays off.
        sys.service("wuauserv", "disabled", "running");
        sys.answer("powershell.exe", 0, "idle");
        let v = json!({"server_url": "https://other.example"});
        let a = UpdateSource.apply(&sys, "default", &v, a.record.as_ref());
        assert_eq!(a.detail, None);
        assert!(!sys
            .ran()
            .iter()
            .any(|c| c.starts_with("svc wuauserv Start")));
    }

    #[test]
    fn refuses_bad_addresses_without_losing_the_undo_record() {
        let sys = FakeSys::new(Platform::Windows);
        let ok = UpdateSource.apply(
            &sys,
            "default",
            &json!({"server_url": "http://mdm:8081", "install": "notify", "block_internet": false}),
            None,
        );
        assert_eq!(
            sys.reg_get(AU, "AUOptions").unwrap(),
            Some(RegValue::Dword(2))
        );
        assert_eq!(
            sys.reg_get(WU, "DoNotConnectToWindowsUpdateInternetLocations")
                .unwrap(),
            Some(RegValue::Dword(0))
        );
        let rec = ok.record.unwrap();
        let bad = UpdateSource.apply(
            &sys,
            "default",
            &json!({"server_url": "ftp://x"}),
            Some(&rec),
        );
        assert_eq!(bad.state, SettingState::Failed);
        assert_eq!(bad.record.as_ref(), Some(&rec));
    }
}
