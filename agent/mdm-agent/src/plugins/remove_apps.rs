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
//!   one-time scheduled task, so they are removed while the user is signed in. A quiet command of
//!   the whole PC runs only when ordinary users can't change its program or entry
//!   (`crate::uninstall_guard`).
//! - `silent_uninstall` gives the switches for programs whose uninstaller asks questions: the
//!   agent then starts that uninstaller itself, with the same check, and tries a failed one again
//!   after a day (docs/design/remove-installed-apps.md).
//! - `removal_tools`: for a program that can't be removed silently, its maker's removal tool is put
//!   where people can open it but not change it, once Windows finds the maker's signature on it.
//!   The tray opens it with Windows' administrator prompt; the agent never starts it.
//! - `ask_person`: for a program that can't be removed silently, the tray opens the uninstaller it
//!   registered, the same way, after the same check of who can change it.
//! - `onedrive_for_new_users: false` removes the `OneDriveSetup` Run value from the default user
//!   profile; that one change is undone when the setting is dropped.
//!
//! Every sync is also the drift check: an app put back by a feature update is removed again.
//! Removed apps are not reinstalled when the setting is dropped (stated in the schema's x-impact).
//! All work happens in one PowerShell 5.1 script passed as `-EncodedCommand`; the names come from
//! a validated policy and are checked again here (no quotes can reach the script).

use super::{Applied, Plugin};
use crate::sys::{RegValue, Sys};
use base64::Engine;
use mdm_core::policy::SettingState;
use mdm_core::removal_tools::{self, Tool, Waiting};
use mdm_core::uninstall;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::collections::BTreeMap;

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
$safe = @(__SAFE__)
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
      @{ path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; sid = $null; view = '64:' },
      @{ path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; sid = $null; view = '32:' })
    foreach ($s in @(Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[0-9-]+$' })) {
      $roots += @{ path = 'Registry::HKEY_USERS\' + $s.PSChildName + '\Software\Microsoft\Windows\CurrentVersion\Uninstall'; sid = $s.PSChildName }
    }
    foreach ($r in $roots) {
      foreach ($k in @(Get-ChildItem -Path $r.path -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -Path $k.PSPath
        # MyDM's own programs are never removed: unenrolling does that.
        if ($p.DisplayName -and $p.SystemComponent -ne 1 -and $p.DisplayName -notlike 'MyDM *' -and (Test-Like $p.DisplayName $programs)) {
          [pscustomobject]@{ name = [string]$p.DisplayName; key = $k.PSChildName; sid = $r.sid; id = $r.view + $k.PSChildName; msi = ($p.WindowsInstaller -eq 1);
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
    if ($line -eq $e.quiet -and -not $e.sid -and $safe -notcontains $e.id) { $errs[$e.name] = 'unchecked'; continue }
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
/// `safe`: the entries whose quiet command may run ([`quiet_checks`]).
pub fn script(
    apps: &[String],
    programs: &[String],
    safe: &[String],
    run_op: &str,
    run_value: &str,
) -> String {
    let keep: Vec<String> = KEEP.iter().map(|s| s.to_string()).collect();
    SCRIPT
        .replace("__APPS__", &ps_list(apps))
        .replace("__PROGRAMS__", &ps_list(programs))
        .replace("__KEEP__", &ps_list(&keep))
        .replace("__SAFE__", &ps_list(safe))
        .replace("__RUNOP__", run_op)
        // Single quotes are doubled inside a PowerShell single-quoted string.
        .replace("__RUNVALUE__", &run_value.replace('\'', "''"))
}

/// The uninstall entries of the whole PC, as the script's `view` names them.
const ENTRIES: [(&str, &str); 2] = [
    (
        "64:",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "32:",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
];

/// How long a failed uninstaller with switches rests before it is tried again.
const RETRY_SECS: i64 = 24 * 3600;

/// How the detail of a program somebody has to remove starts.
const ATTENDED: &str = "somebody at the PC has to finish";

struct Entry {
    /// `64:<key>` or `32:<key>`.
    id: String,
    /// `HKLM\…\<key>`.
    key: String,
    name: String,
    msi: bool,
    quiet: String,
    uninstall: String,
}

fn text(sys: &dyn Sys, key: &str, name: &str) -> Option<String> {
    match sys.reg_get(key, name) {
        Ok(Some(RegValue::String(s) | RegValue::ExpandString(s))) => Some(s),
        _ => None,
    }
}

/// The entries of the whole PC that these patterns name; never MyDM's own.
fn entries(sys: &dyn Sys, programs: &[String]) -> Vec<Entry> {
    let mut out = vec![];
    for (view, root) in ENTRIES {
        for k in sys.reg_subkeys(root).unwrap_or_default() {
            let key = format!("{root}\\{k}");
            let one = |n: &str| matches!(sys.reg_get(&key, n), Ok(Some(RegValue::Dword(1))));
            let Some(name) = text(sys, &key, "DisplayName") else {
                continue;
            };
            if one("SystemComponent")
                || uninstall::like(&name, "MyDM *")
                || !programs.iter().any(|p| uninstall::like(&name, p))
            {
                continue;
            }
            out.push(Entry {
                id: format!("{view}{k}"),
                msi: one("WindowsInstaller") && k.len() == 38 && k.starts_with('{'),
                quiet: text(sys, &key, "QuietUninstallString").unwrap_or_default(),
                uninstall: text(sys, &key, "UninstallString").unwrap_or_default(),
                name,
                key,
            });
        }
    }
    out
}

/// Which quiet commands may run as SYSTEM, and why the others may not (by program name). A key
/// that could break out of the script's list never counts as safe.
fn quiet_checks(sys: &dyn Sys, found: &[Entry]) -> (Vec<String>, BTreeMap<String, String>) {
    let (mut safe, mut refused) = (vec![], BTreeMap::new());
    for e in found.iter().filter(|e| !e.msi && !e.quiet.is_empty()) {
        let program = uninstall::split(&e.quiet).map(|c| c.program);
        let r = match program {
            _ if e
                .id
                .contains(['\'', '\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}'])
                || e.id.chars().any(char::is_control) =>
            {
                Err("its uninstall entry has an unusual name".to_string())
            }
            // Windows' own, wherever the command line finds it.
            Some(p)
                if p.eq_ignore_ascii_case("msiexec.exe") || p.eq_ignore_ascii_case("msiexec") =>
            {
                Ok(())
            }
            Some(p) if uninstall::full_path(&p) => sys.admins_only(&p, &e.key),
            _ => Err("its quiet uninstaller isn't a program with a full path".to_string()),
        };
        match r {
            Ok(()) => safe.push(e.id.clone()),
            Err(why) => {
                refused.insert(e.name.clone(), why);
            }
        }
    }
    (safe, refused)
}

/// The admin's switches for a program, if the policy has any.
fn switches(value: &Value, name: &str) -> Option<Vec<String>> {
    value["silent_uninstall"]
        .as_array()?
        .iter()
        .find(|s| {
            s["program"]
                .as_str()
                .is_some_and(|p| ok_program(p) && uninstall::like(name, p))
        })
        .map(|s| strings(&s["args"]))
}

/// Uninstall one program whose own uninstaller asks questions, with the admin's switches.
fn uninstall_with(sys: &dyn Sys, e: &Entry, switches: &[String]) -> Result<(), String> {
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let c = uninstall::with_switches(&e.uninstall, switches, &windows)?;
    sys.admins_only(&c.program, &e.key)?;
    let gone = || text(sys, &e.key, "DisplayName").is_none();
    tracing::info!(program = %e.name, uninstaller = %c.program, args = ?c.args, "uninstalling with the policy's switches");
    let r = sys
        .run_uninstaller(&c.program, &c.args, &gone)
        .map_err(|err| format!("its uninstaller could not be started: {err}"))?;
    if gone() {
        return Ok(());
    }
    Err(if r.timed_out {
        "its uninstaller ran for more than 30 minutes and was stopped".into()
    } else {
        format!(
            "still installed after its uninstaller ran with {} (exit code {})",
            switches.join(" "),
            r.code
        )
    })
}

/// Where people may open a tool and only administrators may change it.
fn tool_path(t: &Tool) -> String {
    let programs = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    format!(r"{programs}\MyDM\RemovalTools\{}", t.file)
}

/// What the person at the PC can open to remove a program, if the policy asks for that, or why
/// not: its maker's tool, else its own uninstaller.
fn offer(
    sys: &dyn Sys,
    value: &Value,
    name: &str,
    found: &[Entry],
) -> Option<Result<Waiting, String>> {
    if let Some((t, e)) = removal_tools::for_program(name).and_then(|t| {
        let l = value["removal_tools"].as_array()?;
        Some((t, l.iter().find(|e| e["tool"] == t.id)?))
    }) {
        return Some(put_tool(sys, t, &e["files"][0]).map(|path| Waiting {
            program: name.to_string(),
            maker: t.maker.to_string(),
            path,
            args: vec![],
        }));
    }
    if !strings(&value["ask_person"])
        .iter()
        .any(|p| ok_program(p) && uninstall::like(name, p))
    {
        return None;
    }
    let e = found.iter().find(|e| e.name == name)?;
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let own = uninstall::attended(&e.uninstall, &windows)
        .map_err(String::from)
        .and_then(|c| {
            sys.admins_only(&c.program, &e.key)?;
            Ok(Waiting {
                program: name.to_string(),
                maker: String::new(),
                path: c.program,
                args: c.args,
            })
        });
    Some(own)
}

fn put_tool(sys: &dyn Sys, t: &Tool, file: &Value) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let sha = |b: &[u8]| hex::encode(Sha256::digest(b));
    let want = file["sha256"].as_str().unwrap_or_default();
    let path = tool_path(t);
    let at = std::path::Path::new(&path);
    let read = |p: &std::path::Path| sys.read(p).ok().flatten();
    if read(at).is_none_or(|b| sha(&b) != want) {
        let data = file["local_path"]
            .as_str()
            .and_then(|p| read(std::path::Path::new(p)))
            .filter(|b| sha(b) == want)
            .ok_or_else(|| format!("{}'s removal tool isn't downloaded yet", t.maker))?;
        sys.write(at, &data, 0o644)
            .map_err(|e| format!("{}'s removal tool can't be saved: {e}", t.maker))?;
    }
    // Fixed words only: the path holds the tool's own file name, the signer is from the list.
    let r = run_script(
        sys,
        &format!(
            "$s = Get-AuthenticodeSignature -LiteralPath '{}'\n\
             $n = if ($s.SignerCertificate) {{ $s.SignerCertificate.Subject }} else {{ '' }}\n\
             ConvertTo-Json -Compress @{{ status = [string]$s.Status; subject = $n }}",
            path.replace('\'', "''")
        ),
    )?;
    let subject = r["subject"].as_str().unwrap_or_default();
    if r["status"] == "Valid" && organization(subject).as_deref() == Some(t.signer) {
        return Ok(path);
    }
    let _ = sys.remove(at);
    Err(format!("the removal tool isn't signed by {}", t.signer))
}

/// The organization in a certificate's subject, `O=` as Windows writes it.
fn organization(subject: &str) -> Option<String> {
    let (mut quoted, mut parts) = (false, vec![String::new()]);
    for c in subject.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => parts.push(String::new()),
            c => parts.last_mut()?.push(c),
        }
    }
    parts
        .iter()
        .find_map(|p| p.trim().strip_prefix("O="))
        .map(|o| o.trim().to_string())
}

/// The programs a setting's record says somebody has to remove with their maker's tool.
pub fn waiting(record: &Value) -> Vec<Waiting> {
    serde_json::from_value(record["tools"].clone()).unwrap_or_default()
}

/// Delete the tools no program needs any more.
fn clear_tools(sys: &dyn Sys, before: &[Waiting], now: &[Waiting]) {
    for t in removal_tools::TOOLS {
        let path = tool_path(t);
        if before.iter().any(|w| w.path == path) && !now.iter().any(|w| w.path == path) {
            let _ = sys.remove(std::path::Path::new(&path));
        }
    }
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
        let found = if programs.is_empty() {
            vec![]
        } else {
            entries(sys, &programs)
        };
        let (safe, refused) = quiet_checks(sys, &found);
        let out = match run_script(sys, &script(&apps, &programs, &safe, op, &run_value)) {
            Ok(v) => v,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let mut changed = false;
        let mut errors = vec![];
        let mut removed = vec![];
        let now = chrono::Utc::now().timestamp();
        let mut tried = json!({});
        let mut tools: Vec<Waiting> = vec![];
        // In the policy's order: a suite before the part its uninstaller still needs.
        let mut ended = list(&out["programs"]);
        ended.sort_by_key(|i| {
            let name = i["name"].as_str().unwrap_or("?");
            programs.iter().position(|p| uninstall::like(name, p))
        });
        for item in list(&out["apps"]).iter().chain(ended.iter()) {
            let name = item["name"].as_str().unwrap_or("?");
            match item["result"].as_str() {
                Some("removed") => {
                    changed = true;
                    removed.push(name.to_string());
                }
                _ => {
                    let error = item["error"]
                        .as_str()
                        .filter(|e| !e.is_empty())
                        .unwrap_or("not removed");
                    let error = match (error, switches(value, name)) {
                        ("unchecked", _) => refused
                            .get(name)
                            .cloned()
                            .unwrap_or_else(|| "its quiet uninstaller could not be checked".into()),
                        ("no silent uninstaller", Some(s)) => {
                            let before = prev
                                .map(|p| &p["tried"][name])
                                .filter(|t| t["args"] == json!(s))
                                .filter(|t| {
                                    t["at"]
                                        .as_i64()
                                        .is_some_and(|at| (0..RETRY_SECS).contains(&(now - at)))
                                });
                            let mine: Vec<&Entry> =
                                found.iter().filter(|e| e.name == name && !e.msi).collect();
                            let r = if let Some(t) = before {
                                Err((
                                    t["error"].as_str().unwrap_or("not removed").to_string(),
                                    t["at"].as_i64().unwrap_or(now),
                                ))
                            } else if mine.is_empty() {
                                Err((
                                    "installed for one person only, so its own uninstaller isn't run"
                                        .to_string(),
                                    now,
                                ))
                            } else {
                                mine.iter()
                                    .try_for_each(|e| uninstall_with(sys, e, &s))
                                    .map_err(|e| (e, now))
                            };
                            match r {
                                Ok(()) => {
                                    changed = true;
                                    removed.push(name.to_string());
                                    continue;
                                }
                                Err((e, at)) => {
                                    tried[name] = json!({"at": at, "args": s, "error": e});
                                    format!("{e}; tried again after a day")
                                }
                            }
                        }
                        (e, _) => e.to_string(),
                    };
                    let error = match offer(sys, value, name, &found) {
                        None => error,
                        Some(Ok(w)) => {
                            let m = if w.maker.is_empty() {
                                format!("{ATTENDED} its uninstaller")
                            } else {
                                format!("{ATTENDED} {}'s removal tool", w.maker)
                            };
                            tools.push(w);
                            m
                        }
                        Some(Err(e)) => format!("{error}; {e}"),
                    };
                    errors.push(format!("{name}: {error}"));
                }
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
        if tried != json!({}) {
            record["tried"] = tried;
        }
        if !tools.is_empty() {
            record["tools"] = json!(tools);
        }
        clear_tools(sys, &prev.map(waiting).unwrap_or_default(), &tools);
        let record = (record != json!({})).then_some(record);
        if errors.is_empty() {
            return Applied::ok(changed, record);
        }
        let waiting = errors
            .iter()
            .all(|e| e.contains("to sign in") || e.contains(ATTENDED));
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
        clear_tools(sys, &waiting(record), &[]);
        // Apps are not reinstalled; only the default profile's OneDrive setup entry comes back.
        if let Some(v) = record["run_before"].as_str() {
            run_script(sys, &script(&[], &[], &[], "restore", v))?;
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

    const UN: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const VLC: &str = r"C:\Program Files\VideoLAN\VLC\uninstall.exe";

    fn with_vlc() -> FakeSys {
        let sys = FakeSys::new(Platform::Windows);
        let set = |n: &str, v: &str| {
            sys.reg_set(&format!("{UN}\\VLC"), n, &RegValue::String(v.into()))
                .unwrap()
        };
        set("DisplayName", "VLC media player");
        set("UninstallString", &format!("\"{VLC}\""));
        sys.answer(
            PS,
            0,
            r#"{"apps":[],"programs":[{"name":"VLC media player","result":"failed","error":"no silent uninstaller"}],"run":null}"#,
        );
        sys
    }
    fn vlc(args: Value) -> Value {
        json!({"programs": ["VLC media player"], "silent_uninstall": [{"program": "VLC media player", "args": args}]})
    }
    fn started(sys: &FakeSys) -> Vec<String> {
        let ran = sys.ran();
        ran.into_iter().filter(|c| !c.starts_with(PS)).collect()
    }

    #[test]
    fn the_admins_switches_reach_the_uninstaller() {
        let sys = with_vlc();
        sys.on(VLC, |s| {
            s.reg_delete(&format!("{UN}\\VLC"), "DisplayName").unwrap()
        });
        let a = RemoveApps.apply(&sys, "x", &vlc(json!(["/S"])), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert_eq!(started(&sys), [format!("{VLC} /S")]);
        // Without switches it stays, as before.
        let sys = with_vlc();
        let v = json!({"programs": ["VLC media player"]});
        let a = RemoveApps.apply(&sys, "x", &v, None);
        assert!(a.detail.unwrap().ends_with("no silent uninstaller"));
        assert!(started(&sys).is_empty());
    }

    #[test]
    fn the_policys_order_counts() {
        let sys = FakeSys::new(Platform::Windows);
        for n in ["Suite Agent", "Suite Total"] {
            let (key, exe) = (
                format!("{UN}\\{n}"),
                format!("C:\\Program Files\\{n}\\u.exe"),
            );
            let set = |k: &str, v: &str| sys.reg_set(&key, k, &RegValue::String(v.into())).unwrap();
            set("DisplayName", n);
            set("UninstallString", &format!("\"{exe}\""));
            let key = key.clone();
            sys.on(&exe, move |s| s.reg_delete(&key, "DisplayName").unwrap());
        }
        sys.answer(
            PS,
            0,
            r#"{"apps":[],"programs":[{"name":"Suite Agent","result":"failed","error":"no silent uninstaller"},{"name":"Suite Total","result":"failed","error":"no silent uninstaller"}],"run":null}"#,
        );
        let v = json!({"programs": ["Suite Total*", "Suite Agent*"], "silent_uninstall": [{"program": "Suite*", "args": ["/silent"]}]});
        let a = RemoveApps.apply(&sys, "x", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let ran = started(&sys);
        assert!(
            ran.len() == 2 && ran[0].contains("Total") && ran[1].contains("Agent"),
            "{ran:?}"
        );
    }

    #[test]
    fn one_that_ignores_them_rests_for_a_day() {
        let sys = with_vlc();
        let v = vlc(json!(["/S"]));
        let a = RemoveApps.apply(&sys, "x", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("still installed"));
        let rec = a.record.unwrap();
        let b = RemoveApps.apply(&sys, "x", &v, Some(&rec));
        assert_eq!((b.state, started(&sys).len()), (SettingState::Failed, 1));
        assert_eq!(b.record.as_ref().unwrap()["tried"], rec["tried"]);
        // Other switches are tried at once, and the same ones after a day.
        RemoveApps.apply(&sys, "x", &vlc(json!(["/quiet"])), Some(&rec));
        assert_eq!(started(&sys).len(), 2);
        let mut old = rec.clone();
        old["tried"]["VLC media player"]["at"] = json!(chrono::Utc::now().timestamp() - 90_000);
        RemoveApps.apply(&sys, "x", &v, Some(&old));
        assert_eq!(started(&sys).len(), 3);
    }

    #[test]
    fn never_what_ordinary_users_can_change() {
        let sys = with_vlc();
        sys.changeable.lock().unwrap().push(VLC.into());
        let a = RemoveApps.apply(&sys, "x", &vlc(json!(["/S"])), None);
        assert!(a.detail.unwrap().contains("ordinary users can change"));
        // Nor switches that aren't allowed, nor a program of one person.
        let a = RemoveApps.apply(&with_vlc(), "x", &vlc(json!(["/S & calc"])), None);
        assert!(a.detail.unwrap().contains("aren't allowed"));
        assert!(started(&sys).is_empty());
        let sys = with_vlc();
        sys.reg_delete(&format!("{UN}\\VLC"), "DisplayName")
            .unwrap();
        let a = RemoveApps.apply(&sys, "x", &vlc(json!(["/S"])), None);
        assert!(a.detail.unwrap().contains("one person only"));
        assert!(started(&sys).is_empty());
    }

    #[test]
    fn quiet_commands_are_checked_first() {
        let sys = with_vlc();
        let quiet = |v: &str| {
            sys.reg_set(
                &format!("{UN}\\VLC"),
                "QuietUninstallString",
                &RegValue::String(v.into()),
            )
            .unwrap()
        };
        let v = json!({"programs": ["VLC*"]});
        let safe = |sys: &FakeSys| {
            RemoveApps.apply(sys, "x", &v, None);
            decoded(sys.ran().last().unwrap()).contains("$safe = @('64:VLC')")
        };
        quiet(&format!("\"{VLC}\" /S"));
        assert!(safe(&sys));
        quiet("MsiExec.exe /X{1} /qn");
        assert!(safe(&sys));
        quiet("uninstall.exe /S");
        assert!(!safe(&sys));
        quiet(&format!("\"{VLC}\" /S"));
        sys.changeable.lock().unwrap().push(VLC.into());
        assert!(!safe(&sys));
        sys.answer(
            PS,
            0,
            r#"{"apps":[],"programs":[{"name":"VLC media player","result":"failed","error":"unchecked"}],"run":null}"#,
        );
        let a = RemoveApps.apply(&sys, "x", &v, None);
        assert!(a.detail.unwrap().contains("ordinary users can change"));
    }

    #[test]
    fn nothing_to_do_runs_nothing() {
        let sys = FakeSys::new(Platform::Windows);
        let a = RemoveApps.apply(&sys, "default", &json!({}), None);
        assert_eq!(a.state, SettingState::Compliant);
        assert!(sys.ran().is_empty());
    }

    #[test]
    fn the_person_gets_the_programs_own_uninstaller() {
        let sys = FakeSys::new(Platform::Windows);
        let exe = r"C:\Program Files\Norton\icarus.exe";
        let k = format!(r"{}\Norton 360", ENTRIES[0].1);
        let set = |n: &str, v: &str| sys.reg_set(&k, n, &RegValue::String(v.into())).unwrap();
        set("DisplayName", "Norton 360");
        set(
            "UninstallString",
            &format!("\"{exe}\" /uninstall:norton-suite"),
        );
        sys.answer(
            PS,
            0,
            r#"{"programs":[{"name":"Norton 360","result":"failed","error":"no silent uninstaller"}]}"#,
        );
        let mut v = json!({"programs": ["Norton *"]});
        let a = RemoveApps.apply(&sys, "x", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        v["ask_person"] = json!(["Norton *"]);
        let a = RemoveApps.apply(&sys, "x", &v, None);
        assert_eq!(a.state, SettingState::Pending, "{:?}", a.detail);
        assert!(a.detail.unwrap().contains("its uninstaller"));
        let w = waiting(&a.record.unwrap());
        assert_eq!((w[0].path.as_str(), w[0].maker.as_str()), (exe, ""));
        assert_eq!(w[0].args, ["/uninstall:norton-suite"]);
        assert!(
            !sys.ran().iter().any(|c| c.contains("icarus")),
            "never started"
        );
        // Ordinary users could swap it: an administrator must not be asked to start it.
        sys.changeable.lock().unwrap().push(exe.into());
        let a = RemoveApps.apply(&sys, "x", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("ordinary users can change"));
        assert!(a.record.is_none());
    }

    #[test]
    fn the_makers_tool_is_offered_never_started() {
        use sha2::{Digest, Sha256};
        assert_eq!(
            organization("CN=\"McAfee, LLC\", OU=x, O=\"McAfee, LLC\", C=US").as_deref(),
            Some("McAfee, LLC")
        );
        assert_eq!(organization("CN=O=McAfee, C=US"), None);
        let sys = FakeSys::new(Platform::Windows);
        let sha = hex::encode(Sha256::digest(b"tool"));
        let mut v = json!({"programs": ["McAfee*"], "removal_tools":
            [{"tool": "mcafee", "files": [{"sha256": sha, "name": "MCPR.exe", "size": 4}]}]});
        let answer = |status: &str, subject: &str| {
            // One answer for both scripts: each reads its own fields.
            sys.answer(
                PS,
                0,
                &json!({"programs": [{"name": "McAfee LiveSafe", "result": "failed", "error": "no silent uninstaller"}],
                        "status": status, "subject": subject})
                .to_string(),
            )
        };
        answer("Valid", "CN=\"McAfee, LLC\", O=\"McAfee, LLC\"");
        let a = RemoveApps.apply(&sys, "x", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("isn't downloaded yet"));

        sys.put(r"C:\c\tool.exe", "tool");
        v["removal_tools"][0]["files"][0]["local_path"] = json!(r"C:\c\tool.exe");
        let a = RemoveApps.apply(&sys, "x", &v, None);
        assert_eq!(a.state, SettingState::Pending, "{:?}", a.detail);
        assert!(a.detail.unwrap().contains("McAfee's removal tool"));
        let rec = a.record.unwrap();
        let w = waiting(&rec);
        assert_eq!((w.len(), w[0].program.as_str()), (1, "McAfee LiveSafe"));
        assert_eq!(sys.file(&w[0].path).as_deref(), Some("tool"));
        assert!(
            !sys.ran().iter().any(|c| c.contains("MCPR")),
            "never started"
        );

        // Another signer: not offered, and not left there.
        answer("Valid", "O=Somebody Else");
        let b = RemoveApps.apply(&sys, "x", &v, Some(&rec));
        assert_eq!(b.state, SettingState::Failed);
        assert!(b.record.is_none() && sys.file(&w[0].path).is_none());

        // Gone: the tool goes too.
        answer("Valid", "O=\"McAfee, LLC\"");
        let rec = RemoveApps.apply(&sys, "x", &v, None).record.unwrap();
        sys.answer(PS, 0, r#"{"apps":[],"programs":[],"run":null}"#);
        let c = RemoveApps.apply(&sys, "x", &v, Some(&rec));
        assert_eq!(c.state, SettingState::Compliant);
        assert!(sys.file(&w[0].path).is_none());
    }
}
