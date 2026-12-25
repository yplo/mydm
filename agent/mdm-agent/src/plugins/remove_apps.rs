// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.remove_apps@1`: removes preinstalled or unwanted apps (PLAN.md, "Apps"; policy
//! templates "Remove preinstalled apps" and "Remove OneDrive, Office and Copilot").
//!
//! - Store apps (Appx/MSIX) are removed for every user and deprovisioned from the image, so new
//!   users don't get them. Frameworks, non-removable and system-signed packages and a short list
//!   of apps Windows needs (Store, App Installer, Windows Security…) are never touched.
//! - Desktop programs are found by display name in the machine's and every signed-in user's
//!   uninstall entries and removed with a silent uninstaller: Windows Installer (`msiexec /x`),
//!   Office Click-to-Run (`DisplayLevel=False`), OneDrive (`/uninstall`, `/allusers` for a machine
//!   install) or the entry's `QuietUninstallString`. Per-user installs run as that user through a
//!   one-time scheduled task, so they are removed while the user is signed in.
//! - `onedrive_for_new_users: false` removes the `OneDriveSetup` Run value from the default user
//!   profile; that one change is undone when the setting is dropped.
//!
//! Every sync is also the drift check: an app put back by a feature update is removed again.
//! Removed apps are not reinstalled when the setting is dropped (stated in the schema's x-impact).
//! All work happens in one PowerShell 5.1 script passed as `-EncodedCommand`; the names come from
//! a validated policy and are checked again here (no quotes can reach the script).

use super::{Applied, Plugin};
use crate::sys::Sys;
use base64::Engine;
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};

pub struct RemoveApps;

/// Packages never removed even when a pattern matches them.
const KEEP: &[&str] = &[
    "Microsoft.WindowsStore",
    "Microsoft.StorePurchaseApp",
    "Microsoft.DesktopAppInstaller",
    "Microsoft.SecHealthUI",
    "Microsoft.VCLibs*",
    "Microsoft.UI.Xaml*",
    "Microsoft.NET.*",
    "Microsoft.WindowsAppRuntime*",
    "Microsoft.Services.Store.Engagement",
    "Microsoft.AAD.BrokerPlugin",
    "Microsoft.AccountsControl",
    "Microsoft.LockApp",
    "Microsoft.Windows.ShellExperienceHost",
    "Microsoft.Windows.StartMenuExperienceHost",
    "Microsoft.Windows.CloudExperienceHost",
    "Microsoft.WindowsTerminal",
    "windows.immersivecontrolpanel",
];

const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$apps = @(__APPS__)
$programs = @(__PROGRAMS__)
$keep = @(__KEEP__)
$runOp = '__RUNOP__'
$runValue = '__RUNVALUE__'
function Test-Like([string]$n, $pats) { foreach ($p in $pats) { if ($n -like $p) { return $true } }; return $false }
$res = [ordered]@{ apps = @(); programs = @(); run = $null }

if ($apps.Count -gt 0) {
  function Find-Appx {
    @(Get-AppxPackage -AllUsers -PackageTypeFilter Bundle,Main | Where-Object {
      -not $_.IsFramework -and -not $_.NonRemovable -and [string]$_.SignatureKind -ne 'System' -and
      (Test-Like $_.Name $apps) -and -not (Test-Like $_.Name $keep) })
  }
  function Find-Provisioned {
    @(Get-AppxProvisionedPackage -Online | Where-Object { (Test-Like $_.DisplayName $apps) -and -not (Test-Like $_.DisplayName $keep) })
  }
  $installed = Find-Appx
  $prov = Find-Provisioned
  $names = @(@($installed | ForEach-Object { $_.Name }) + @($prov | ForEach-Object { $_.DisplayName }) | Sort-Object -Unique)
  foreach ($n in $names) {
    $err = @()
    foreach ($p in @($prov | Where-Object { $_.DisplayName -eq $n })) {
      try { Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName -AllUsers -ErrorAction Stop | Out-Null } catch { $err += $_.Exception.Message }
    }
    # A package that belongs to a bundle can only be removed through the bundle: bundles first.
    foreach ($p in @($installed | Where-Object { $_.Name -eq $n } | Sort-Object { if ($_.IsBundle) { 0 } else { 1 } })) {
      try { Remove-AppxPackage -Package $p.PackageFullName -AllUsers -ErrorAction Stop } catch { $err += $_.Exception.Message }
    }
    $left = @(Find-Appx | Where-Object { $_.Name -eq $n }) + @(Find-Provisioned | Where-Object { $_.DisplayName -eq $n })
    if ($left.Count -eq 0) { $res.apps += [ordered]@{ name = $n; result = 'removed' } }
    else { $res.apps += [ordered]@{ name = $n; result = 'failed'; error = (($err | Select-Object -Unique) -join ' ') } }
  }
}

if ($programs.Count -gt 0) {
  function Find-Programs {
    $roots = @(
      @{ path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; sid = $null },
      @{ path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; sid = $null })
    foreach ($s in @(Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[0-9-]+$' })) {
      $roots += @{ path = 'Registry::HKEY_USERS\' + $s.PSChildName + '\Software\Microsoft\Windows\CurrentVersion\Uninstall'; sid = $s.PSChildName }
    }
    foreach ($r in $roots) {
      foreach ($k in @(Get-ChildItem -Path $r.path -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -Path $k.PSPath
        # MyDM's own programs are never removed: unenrolling does that.
        if ($p.DisplayName -and $p.SystemComponent -ne 1 -and $p.DisplayName -notlike 'MyDM *' -and (Test-Like $p.DisplayName $programs)) {
          [pscustomobject]@{ name = [string]$p.DisplayName; key = $k.PSChildName; sid = $r.sid; msi = ($p.WindowsInstaller -eq 1);
            quiet = [string]$p.QuietUninstallString; uninstall = [string]$p.UninstallString }
        }
      }
    }
  }
  function Get-Line($e) {
    if ($e.msi -and $e.key -match '^\{[0-9A-Fa-f-]{36}\}$') { return 'msiexec.exe /x ' + $e.key + ' /qn /norestart' }
    if ($e.uninstall -match 'OfficeClickToRun\.exe') { return $e.uninstall + ' DisplayLevel=False' }
    if ($e.uninstall -match 'OneDriveSetup\.exe') {
      if (-not $e.sid -and $e.uninstall -notmatch '/allusers') { return $e.uninstall + ' /allusers' }
      return $e.uninstall
    }
    if ($e.quiet) { return $e.quiet }
    return $null
  }
  function Invoke-Line([string]$line, $sid) {
    $arg = '/d /s /c "' + $line + '"'
    if (-not $sid) {
      $p = Start-Process -FilePath $env:ComSpec -ArgumentList $arg -WindowStyle Hidden -PassThru
      if (-not $p.WaitForExit(1800000)) { try { $p.Kill() } catch {}; return 'the uninstaller ran for more than 30 minutes' }
      if (@(0, 1605, 1614, 1641, 3010) -contains $p.ExitCode) { return $null }
      return 'the uninstaller exited with ' + $p.ExitCode
    }
    # A per-user install: run its uninstaller as that user (only while they are signed in).
    $user = (New-Object System.Security.Principal.SecurityIdentifier $sid).Translate([System.Security.Principal.NTAccount]).Value
    $task = 'MyDM remove app ' + [guid]::NewGuid().ToString('N')
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    Register-ScheduledTask -TaskName $task -Action (New-ScheduledTaskAction -Execute $env:ComSpec -Argument $arg) `
      -Principal (New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive) -Settings $set | Out-Null
    try {
      Start-ScheduledTask -TaskName $task
      $deadline = (Get-Date).AddMinutes(10)
      do { Start-Sleep -Seconds 2; $t = Get-ScheduledTask -TaskName $task } while ($t.State -eq 'Running' -and (Get-Date) -lt $deadline)
      if ($t.State -eq 'Running') { return 'the uninstaller ran for more than 10 minutes' }
      $rc = (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
      if ($rc -eq 267011) { return 'waiting for ' + $user + ' to sign in' }
      if (@(0, 1605, 1614, 1641, 3010) -notcontains $rc) { return 'the uninstaller exited with ' + $rc }
    } finally { Unregister-ScheduledTask -TaskName $task -Confirm:$false }
    return $null
  }
  $found = @(Find-Programs)
  $errs = @{}
  foreach ($e in $found) {
    $line = Get-Line $e
    if (-not $line) { $errs[$e.name] = 'no silent uninstaller'; continue }
    try { $m = Invoke-Line $line $e.sid; if ($m) { $errs[$e.name] = $m } } catch { $errs[$e.name] = $_.Exception.Message }
  }
  if ($found.Count -gt 0) { Start-Sleep -Seconds 5 }
  $left = @(Find-Programs | ForEach-Object { $_.name })
  foreach ($n in @($found | ForEach-Object { $_.name } | Sort-Object -Unique)) {
    if ($left -notcontains $n) { $res.programs += [ordered]@{ name = $n; result = 'removed' } }
    else {
      $m = $errs[$n]; if (-not $m) { $m = 'still installed after the uninstaller ran' }
      $res.programs += [ordered]@{ name = $n; result = 'failed'; error = $m }
    }
  }
}

if ($runOp -ne 'none') {
  $hive = 'HKU\MyDM_DefaultUser'
  & reg.exe load $hive ($env:SystemDrive + '\Users\Default\NTUSER.DAT') | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'cannot load the default user profile' }
  try {
    $k = 'Registry::HKEY_USERS\MyDM_DefaultUser\Software\Microsoft\Windows\CurrentVersion\Run'
    $cur = $null
    if (Test-Path $k) { $cur = (Get-ItemProperty -Path $k).OneDriveSetup }
    if ($runOp -eq 'remove') {
      if ($cur) { Remove-ItemProperty -Path $k -Name OneDriveSetup; $res.run = [ordered]@{ before = [string]$cur; removed = $true } }
      else { $res.run = [ordered]@{ before = $null; removed = $false } }
    } elseif ($runOp -eq 'restore' -and -not $cur) {
      if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
      New-ItemProperty -Path $k -Name OneDriveSetup -Value $runValue -PropertyType String | Out-Null
      $res.run = [ordered]@{ before = $null; removed = $false }
    }
  } finally {
    $k = $null; [gc]::Collect(); [gc]::WaitForPendingFinalizers()
    & reg.exe unload $hive | Out-Null
  }
}
ConvertTo-Json -Compress -Depth 5 -InputObject $res
"#;

fn ok_app(s: &str) -> bool {
    s.len() >= 3
        && s.len() <= 128
        && s.chars()
            .take(3)
            .all(|c| c.is_ascii_alphanumeric() || "_-".contains(c))
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._*-".contains(c))
}

fn ok_program(s: &str) -> bool {
    s.len() >= 3
        && s.len() <= 200
        && s.chars()
            .take(3)
            .all(|c| c.is_ascii_alphanumeric() || "()_+,&-".contains(c))
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " ().,_+&*-".contains(c))
}

/// The PowerShell list literal: `'a','b'` (callers have checked that no quote can occur).
fn ps_list(items: &[String]) -> String {
    items
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(",")
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(String::from))
        .collect()
}

/// Build the script for these lists and default-profile operation (`none`, `remove`, `restore`).
pub fn script(apps: &[String], programs: &[String], run_op: &str, run_value: &str) -> String {
    let keep: Vec<String> = KEEP.iter().map(|s| s.to_string()).collect();
    SCRIPT
        .replace("__APPS__", &ps_list(apps))
        .replace("__PROGRAMS__", &ps_list(programs))
        .replace("__KEEP__", &ps_list(&keep))
        .replace("__RUNOP__", run_op)
        // Single quotes are doubled inside a PowerShell single-quoted string.
        .replace("__RUNVALUE__", &run_value.replace('\'', "''"))
}

fn run_script(sys: &dyn Sys, script: &str) -> Result<Value, String> {
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    let o = sys
        .run(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                &encoded,
            ],
        )
        .map_err(|e| e.to_string())?;
    if !o.ok() {
        return Err(format!("removing apps failed: {}", o.text().trim()));
    }
    // PowerShell may print progress or warnings before the JSON: take the last line.
    let line = o.stdout.lines().rev().find(|l| !l.trim().is_empty());
    serde_json::from_str(line.unwrap_or("{}").trim())
        .map_err(|e| format!("unexpected output from the removal script: {e}"))
}

/// A list PowerShell may have flattened to a single object.
fn list(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        Value::Null => vec![],
        o => vec![o.clone()],
    }
}

impl Plugin for RemoveApps {
    fn name(&self) -> &'static str {
        "windows.remove_apps"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        crate::winver::needs_windows_10(sys)
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let apps = strings(&value["store_apps"]);
        let programs = strings(&value["programs"]);
        // What the default profile held before we first changed it, kept across runs.
        let held_before = prev
            .and_then(|p| p["run_before"].as_str())
            .map(String::from);
        if let Some(bad) = apps.iter().find(|s| !ok_app(s)) {
            return Applied::failed(format!("invalid Store app name {bad:?}"), prev.cloned());
        }
        if let Some(bad) = programs.iter().find(|s| !ok_program(s)) {
            return Applied::failed(format!("invalid program name {bad:?}"), prev.cloned());
        }
        let no_onedrive = value["onedrive_for_new_users"].as_bool() == Some(false);
        let (op, run_value) = match (no_onedrive, &held_before) {
            (true, _) => ("remove", String::new()),
            // Turned back on: put the entry we removed back.
            (false, Some(v)) => ("restore", v.clone()),
            (false, None) => ("none", String::new()),
        };
        if apps.is_empty() && programs.is_empty() && op == "none" {
            return Applied::ok(false, None);
        }
        let out = match run_script(sys, &script(&apps, &programs, op, &run_value)) {
            Ok(v) => v,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let mut changed = false;
        let mut errors = vec![];
        let mut removed = vec![];
        for item in list(&out["apps"])
            .iter()
            .chain(list(&out["programs"]).iter())
        {
            let name = item["name"].as_str().unwrap_or("?");
            match item["result"].as_str() {
                Some("removed") => {
                    changed = true;
                    removed.push(name.to_string());
                }
                _ => errors.push(format!(
                    "{name}: {}",
                    item["error"]
                        .as_str()
                        .filter(|e| !e.is_empty())
                        .unwrap_or("not removed")
                )),
            }
        }
        let run_before = match op {
            "remove" => {
                if out["run"]["removed"].as_bool() == Some(true) {
                    changed = true;
                }
                held_before.or_else(|| out["run"]["before"].as_str().map(String::from))
            }
            "restore" => {
                changed = true;
                None
            }
            _ => None,
        };
        let mut record = json!({});
        if let Some(b) = &run_before {
            record["run_before"] = json!(b);
        }
        if !removed.is_empty() {
            // For the audit trail on the device; removed apps are not put back.
            record["last_removed"] = json!(removed);
        }
        let record = (record != json!({})).then_some(record);
        if errors.is_empty() {
            return Applied::ok(changed, record);
        }
        let waiting = errors.iter().all(|e| e.contains("to sign in"));
        Applied {
            state: if waiting {
                SettingState::Pending
            } else {
                SettingState::Failed
            },
            detail: Some(errors.join("; ")),
            record,
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        // Apps are not reinstalled; only the default profile's OneDrive setup entry comes back.
        if let Some(v) = record["run_before"].as_str() {
            run_script(sys, &script(&[], &[], "restore", v))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const PS: &str =
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand";

    fn decoded(line: &str) -> String {
        let b64 = line.rsplit(' ').next().unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let u16s: Vec<u16> = bytes
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&u16s).unwrap()
    }

    #[test]
    fn removes_and_reports() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            PS,
            0,
            r#"{"apps":[{"name":"Microsoft.GamingApp","result":"removed"}],"programs":{"name":"Microsoft OneDrive","result":"removed"},"run":{"before":"C:\\Windows\\System32\\OneDriveSetup.exe /thfirstsetup","removed":true}}"#,
        );
        let v = json!({"store_apps": ["Microsoft.Xbox*", "Microsoft.GamingApp"], "programs": ["Microsoft OneDrive"], "onedrive_for_new_users": false});
        let a = RemoveApps.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let rec = a.record.unwrap();
        assert_eq!(
            rec["run_before"],
            r"C:\Windows\System32\OneDriveSetup.exe /thfirstsetup"
        );
        let s = decoded(&sys.ran()[0]);
        assert!(s.contains("$apps = @('Microsoft.Xbox*','Microsoft.GamingApp')"));
        assert!(s.contains("$programs = @('Microsoft OneDrive')"));
        assert!(s.contains("'Microsoft.WindowsStore'"));
        assert!(s.contains("$runOp = 'remove'"));
        assert!(s.contains("$p.DisplayName -notlike 'MyDM *'"));

        // Nothing left to do: compliant, and the first "before" is kept.
        sys.answer(
            PS,
            0,
            r#"{"apps":[],"programs":[],"run":{"before":null,"removed":false}}"#,
        );
        let b = RemoveApps.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(b.state, SettingState::Compliant);
        assert_eq!(b.record.as_ref().unwrap()["run_before"], rec["run_before"]);

        // Dropping the setting puts the OneDrive entry back in the default profile.
        RemoveApps.remove(&sys, b.record.as_ref().unwrap()).unwrap();
        let s = decoded(sys.ran().last().unwrap());
        assert!(s.contains("$runOp = 'restore'"));
        assert!(s.contains(r"$runValue = 'C:\Windows\System32\OneDriveSetup.exe /thfirstsetup'"));
    }

    #[test]
    fn failures_and_waiting_users() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            PS,
            0,
            r#"{"apps":[],"programs":[{"name":"Microsoft OneDrive","result":"failed","error":"waiting for PC\\lab to sign in"}],"run":null}"#,
        );
        let v = json!({"programs": ["Microsoft OneDrive"]});
        assert_eq!(
            RemoveApps.apply(&sys, "default", &v, None).state,
            SettingState::Pending
        );
        sys.answer(
            PS,
            0,
            r#"{"apps":[{"name":"Microsoft.BingNews","result":"failed","error":"0x80073CFA"}],"programs":[],"run":null}"#,
        );
        let a = RemoveApps.apply(
            &sys,
            "default",
            &json!({"store_apps": ["Microsoft.BingNews"]}),
            None,
        );
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("0x80073CFA"));
        sys.answer(PS, 1, "Get-AppxPackage: access denied");
        assert_eq!(
            RemoveApps
                .apply(
                    &sys,
                    "default",
                    &json!({"store_apps": ["Microsoft.BingNews"]}),
                    None
                )
                .state,
            SettingState::Failed
        );
    }

    #[test]
    fn rejects_names_that_could_break_out_of_the_script() {
        let sys = FakeSys::new(Platform::Windows);
        for v in [
            json!({"store_apps": ["Microsoft.X'; Remove-Item C:\\ -Recurse; '"]}),
            json!({"store_apps": ["*"]}),
            json!({"programs": ["Microsoft \"OneDrive\""]}),
        ] {
            assert_eq!(
                RemoveApps.apply(&sys, "default", &v, None).state,
                SettingState::Failed
            );
        }
        assert!(sys.ran().is_empty());
    }

    #[test]
    fn nothing_to_do_runs_nothing() {
        let sys = FakeSys::new(Platform::Windows);
        let a = RemoveApps.apply(&sys, "default", &json!({}), None);
        assert_eq!(a.state, SettingState::Compliant);
        assert!(sys.ran().is_empty());
    }
}
