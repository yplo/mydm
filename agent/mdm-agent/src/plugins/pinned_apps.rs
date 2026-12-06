// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.pinned_apps@1`: the apps pinned to the taskbar (policy template "Remove preinstalled
//! apps", so removed apps don't stay pinned there).
//!
//! Windows lets no program unpin a single taskbar item, so this sets the whole taskbar pin list
//! through Windows' own policy, which Windows applies at sign-in to every user: a taskbar layout
//! file (`CustomTaskbarLayoutCollection`, `PinListPlacement="Replace"`) named by the Start Layout
//! policy (`Software\Policies\Microsoft\Windows\Explorer` `StartLayoutFile`, `LockedStartLayout`).
//! Users can still pin and unpin afterwards.
//!
//! Start: Windows drops a removed app's Start pin by itself, but not the promoted placeholders
//! (LinkedIn, WhatsApp, Get Started…). Windows' policy for Start pins (`ConfigureStartPins`) only
//! works through a real MDM enrollment (ignored in the policy store on the VM; the MDM bridge WMI
//! provider on Windows 11 25H2 has no such property). So `clear_start` writes an empty Start layout
//! (`start2.bin`, from Win11Debloat, MIT: `assets/NOTICE-start2.txt`) into
//! `…\Packages\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\LocalState` of every user
//! profile (SID `S-1-5-21-…`) and of the Default profile, then restarts Start so signed-in users
//! see it. Each user profile is cleared **once** (the record lists them), so users can pin again
//! afterwards; the Default profile is put back whenever it differs, so every new user starts empty.
//! Dropping the setting restores the Default profile's previous file; users keep their Start.
//!
//! Every value written keeps what was there before (through `windows.registry@1`'s record), so
//! dropping the setting restores the old policy and deletes the layout file.

use super::registry::Registry;
use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::PathBuf;

pub struct PinnedApps;

const EXPLORER: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer";

fn layout_path() -> PathBuf {
    let dir = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    PathBuf::from(dir)
        .join("MyDM")
        .join("layout")
        .join("taskbar.xml")
}

#[derive(Debug, PartialEq)]
enum Pin<'a> {
    /// A Store app's AppUserModelID, e.g. `Microsoft.WindowsStore_8wekyb3d8bbwe!App`.
    Packaged(&'a str),
    /// A shortcut, e.g. `%APPDATA%\Microsoft\Windows\Start Menu\Programs\File Explorer.lnk`.
    Link(&'a str),
    /// A desktop app ID, e.g. `MSEdge` or `Microsoft.Windows.Explorer`.
    Desktop(&'a str),
}

fn pin(s: &str) -> Option<Pin<'_>> {
    // Checked again here (the schema has the same rule): nothing that could break out of the
    // XML attribute.
    if s.len() < 2
        || s.len() > 260
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || r"%:\ ._!()-".contains(c))
    {
        return None;
    }
    Some(if s.contains('!') {
        Pin::Packaged(s)
    } else if s.to_ascii_lowercase().ends_with(".lnk") {
        Pin::Link(s)
    } else {
        Pin::Desktop(s)
    })
}

fn pins(v: &Value) -> Result<Option<Vec<Pin<'_>>>, String> {
    let Some(a) = v.as_array() else {
        return Ok(None);
    };
    a.iter()
        .map(|p| p.as_str().and_then(pin).ok_or(format!("invalid pin {p}")))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn taskbar_xml(list: &[Pin]) -> String {
    let mut x = String::from(concat!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n",
        "<LayoutModificationTemplate xmlns=\"http://schemas.microsoft.com/Start/2014/LayoutModification\"",
        " xmlns:defaultlayout=\"http://schemas.microsoft.com/Start/2014/FullDefaultLayout\"",
        " xmlns:start=\"http://schemas.microsoft.com/Start/2014/StartLayout\"",
        " xmlns:taskbar=\"http://schemas.microsoft.com/Start/2014/TaskbarLayout\" Version=\"1\">\r\n",
        "  <CustomTaskbarLayoutCollection PinListPlacement=\"Replace\">\r\n",
        "    <defaultlayout:TaskbarLayout>\r\n",
        "      <taskbar:TaskbarPinList>\r\n"
    ));
    for p in list {
        x.push_str(&match p {
            Pin::Packaged(id) => format!("        <taskbar:UWA AppUserModelID=\"{id}\" />\r\n"),
            Pin::Link(l) => {
                format!("        <taskbar:DesktopApp DesktopApplicationLinkPath=\"{l}\" />\r\n")
            }
            Pin::Desktop(id) => {
                format!("        <taskbar:DesktopApp DesktopApplicationID=\"{id}\" />\r\n")
            }
        });
    }
    x.push_str(concat!(
        "      </taskbar:TaskbarPinList>\r\n",
        "    </defaultlayout:TaskbarLayout>\r\n",
        "  </CustomTaskbarLayoutCollection>\r\n",
        "</LayoutModificationTemplate>\r\n"
    ));
    x
}

/// An empty Start layout (no pins). Its hash is checked by a test.
const EMPTY_START: &[u8] = include_bytes!("../../assets/start2-empty.bin");

/// Clears Start in the profiles not in `done` (and the Default profile when it differs) and
/// prints one JSON line: `cleared` (user profiles written now), `default_written`, `default_prev`
/// (base64 of the Default profile's file before the first write, or null).
const START_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$b = [Convert]::FromBase64String('__BIN__')
$done = @(__DONE__)
$rel = 'AppData\Local\Packages\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\LocalState'
$pl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
function Put($p) { $d = Join-Path $p $rel; New-Item -ItemType Directory -Force -Path $d | Out-Null; [IO.File]::WriteAllBytes((Join-Path $d 'start2.bin'), $b) }
$cleared = @()
foreach ($k in Get-ChildItem $pl) {
  if ($k.PSChildName -notlike 'S-1-5-21-*') { continue }
  $p = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue('ProfileImagePath'))
  if (-not $p -or -not (Test-Path $p) -or ($done -contains $p)) { continue }
  Put $p; $cleared += $p
}
$def = [Environment]::ExpandEnvironmentVariables([string](Get-ItemProperty $pl).Default)
$f = Join-Path (Join-Path $def $rel) 'start2.bin'
$prev = $null; $wrote = $false
$cur = if (Test-Path $f) { [IO.File]::ReadAllBytes($f) } else { $null }
if (-not $cur -or [Convert]::ToBase64String($cur) -ne [Convert]::ToBase64String($b)) {
  if ($cur) { $prev = [Convert]::ToBase64String($cur) }
  Put $def; $wrote = $true
}
if ($cleared.Count -gt 0) { Get-Process StartMenuExperienceHost -ErrorAction SilentlyContinue | Stop-Process -Force }
ConvertTo-Json -Compress @{ cleared = @($cleared); default_written = $wrote; default_prev = $prev }
"#;

/// Puts the Default profile's Start layout back as it was (`prev` base64, or none: delete it).
const RESTORE_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$pl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
$def = [Environment]::ExpandEnvironmentVariables([string](Get-ItemProperty $pl).Default)
$f = Join-Path $def 'AppData\Local\Packages\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\LocalState\start2.bin'
$prev = '__PREV__'
if ($prev) { [IO.File]::WriteAllBytes($f, [Convert]::FromBase64String($prev)) } elseif (Test-Path $f) { Remove-Item -Force $f }
'{}'
"#;

fn powershell(sys: &dyn Sys, script: &str) -> Result<Value, String> {
    use base64::Engine;
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let enc = base64::engine::general_purpose::STANDARD.encode(utf16);
    let o = sys
        .run(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                &enc,
            ],
        )
        .map_err(|e| e.to_string())?;
    if !o.ok() {
        return Err(o.text());
    }
    let line = o.stdout.lines().rev().find(|l| !l.trim().is_empty());
    serde_json::from_str(line.unwrap_or("{}").trim())
        .map_err(|e| format!("unexpected output from the Start script: {e}"))
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Clears Start where it hasn't been yet. Returns the new start record and whether anything changed.
fn clear_start(sys: &dyn Sys, prev: &Value) -> Result<(Value, bool), String> {
    use base64::Engine;
    let mut done: Vec<String> = prev["cleared"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let script = START_SCRIPT
        .replace(
            "__BIN__",
            &base64::engine::general_purpose::STANDARD.encode(EMPTY_START),
        )
        .replace(
            "__DONE__",
            &done
                .iter()
                .map(|d| ps_quote(d))
                .collect::<Vec<_>>()
                .join(","),
        );
    let out = powershell(sys, &script).map_err(|e| format!("clearing Start: {e}"))?;
    let cleared: Vec<String> = match &out["cleared"] {
        Value::Array(a) => a
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        Value::String(s) => vec![s.clone()],
        _ => vec![],
    };
    let wrote = out["default_written"].as_bool() == Some(true);
    let changed = wrote || !cleared.is_empty();
    done.extend(cleared);
    // Keep the Default profile's original file from the first write only.
    let default_prev = if prev["default_saved"].as_bool() == Some(true) {
        prev["default_prev"].clone()
    } else {
        out["default_prev"].clone()
    };
    let saved = prev["default_saved"].as_bool() == Some(true) || wrote;
    Ok((
        json!({"cleared": done, "default_saved": saved, "default_prev": default_prev}),
        changed,
    ))
}

fn restore_start(sys: &dyn Sys, rec: &Value) -> Result<(), String> {
    if rec["default_saved"].as_bool() != Some(true) {
        return Ok(());
    }
    let prev = rec["default_prev"].as_str().unwrap_or("");
    if !prev
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
    {
        return Err("bad saved Start layout".into());
    }
    powershell(sys, &RESTORE_SCRIPT.replace("__PREV__", prev))
        .map(|_| ())
        .map_err(|e| format!("restoring the Default profile's Start: {e}"))
}

impl Plugin for PinnedApps {
    fn name(&self) -> &'static str {
        "windows.pinned_apps"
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
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let taskbar = match pins(&value["taskbar"]) {
            Ok(t) => t,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let mut values = vec![];
        let mut changed = false;
        let path = layout_path();
        let mut file = prev.and_then(|p| p["file"].as_str()).map(String::from);
        if let Some(t) = &taskbar {
            let xml = taskbar_xml(t);
            let cur = sys.read_string(&path).ok().flatten();
            if cur.as_deref() != Some(xml.as_str()) {
                if let Err(e) = sys.write(&path, xml.as_bytes(), 0o644) {
                    return Applied::failed(format!("{}: {e}", path.display()), prev.cloned());
                }
                changed = true;
            }
            file = Some(path.to_string_lossy().into_owned());
            values.push(json!({"key": EXPLORER, "name": "StartLayoutFile", "type": "expand_string", "data": path.to_string_lossy()}));
            values.push(
                json!({"key": EXPLORER, "name": "LockedStartLayout", "type": "dword", "data": 1}),
            );
        } else if let Some(f) = file.take() {
            let _ = sys.remove(std::path::Path::new(&f));
            changed = true;
        }
        let reg = Registry.apply(
            sys,
            id,
            &json!({ "values": values }),
            prev.map(|p| &p["registry"]),
        );
        let prev_start = prev.map(|p| p["start"].clone()).unwrap_or(Value::Null);
        let mut start = Value::Null;
        let mut start_err = None;
        if value["clear_start"].as_bool() == Some(true) {
            match clear_start(sys, &prev_start) {
                Ok((s, c)) => {
                    start = s;
                    changed |= c;
                }
                Err(e) => {
                    start = prev_start;
                    start_err = Some(e);
                }
            }
        } else if !prev_start.is_null() {
            match restore_start(sys, &prev_start) {
                Ok(()) => changed = true,
                Err(e) => {
                    start = prev_start;
                    start_err = Some(e);
                }
            }
        }
        let record = Some(
            json!({"registry": reg.record.unwrap_or(Value::Null), "file": file, "start": start}),
        );
        if let Some(e) = start_err {
            return Applied::failed(e, record);
        }
        match reg.state {
            mdm_core::policy::SettingState::Failed => {
                Applied::failed(reg.detail.unwrap_or_default(), record)
            }
            mdm_core::policy::SettingState::Applied => Applied::ok(true, record),
            _ => Applied::ok(changed, record),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        Registry.remove(sys, &record["registry"])?;
        if !record["start"].is_null() {
            restore_start(sys, &record["start"])?;
        }
        if let Some(f) = record["file"].as_str() {
            sys.remove(std::path::Path::new(f))
                .map_err(|e| format!("{f}: {e}"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{FakeSys, RegValue};
    use mdm_core::policy::SettingState;

    fn value() -> Value {
        json!({"taskbar": ["Microsoft.Windows.Explorer", "MSEdge", "Microsoft.WindowsStore_8wekyb3d8bbwe!App",
                           r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Tool.lnk"]})
    }

    #[test]
    fn kinds() {
        assert_eq!(pin("MSEdge"), Some(Pin::Desktop("MSEdge")));
        assert_eq!(pin("A_x!App"), Some(Pin::Packaged("A_x!App")));
        assert_eq!(
            pin(r"%APPDATA%\x\File Explorer.lnk"),
            Some(Pin::Link(r"%APPDATA%\x\File Explorer.lnk"))
        );
        assert_eq!(pin("a\"/><x"), None);
        assert_eq!(pin("x"), None);
    }

    #[test]
    fn sets_the_taskbar_layout_and_restores() {
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(EXPLORER, "LockedStartLayout", &RegValue::Dword(0))
            .unwrap();
        let a = PinnedApps.apply(&sys, "default", &value(), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let xml = sys.file(&layout_path().to_string_lossy()).unwrap();
        assert!(xml.contains("PinListPlacement=\"Replace\""));
        assert!(xml.contains("<taskbar:DesktopApp DesktopApplicationID=\"MSEdge\" />"));
        assert!(xml.contains(
            "<taskbar:UWA AppUserModelID=\"Microsoft.WindowsStore_8wekyb3d8bbwe!App\" />"
        ));
        assert!(xml.contains("DesktopApplicationLinkPath=\"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Tool.lnk\""));
        assert_eq!(
            sys.reg_get(EXPLORER, "LockedStartLayout").unwrap(),
            Some(RegValue::Dword(1))
        );
        let rec = a.record.unwrap();
        assert_eq!(
            PinnedApps
                .apply(&sys, "default", &value(), Some(&rec))
                .state,
            SettingState::Compliant
        );

        // Leaving the list out puts the policy back and deletes the file.
        let a2 = PinnedApps.apply(&sys, "default", &json!({}), Some(&rec));
        assert_eq!(a2.state, SettingState::Applied);
        assert!(sys.file(&layout_path().to_string_lossy()).is_none());
        assert_eq!(
            sys.reg_get(EXPLORER, "LockedStartLayout").unwrap(),
            Some(RegValue::Dword(0))
        );
        assert_eq!(sys.reg_get(EXPLORER, "StartLayoutFile").unwrap(), None);
    }

    #[test]
    fn remove_restores() {
        let sys = FakeSys::new(Platform::Windows);
        let a = PinnedApps.apply(&sys, "default", &value(), None);
        PinnedApps.remove(&sys, &a.record.unwrap()).unwrap();
        assert!(sys.file(&layout_path().to_string_lossy()).is_none());
        assert_eq!(sys.reg_get(EXPLORER, "StartLayoutFile").unwrap(), None);
        assert_eq!(sys.reg_get(EXPLORER, "LockedStartLayout").unwrap(), None);
    }

    fn decoded(line: &str) -> String {
        use base64::Engine;
        let b64 = line.rsplit(' ').next().unwrap();
        let b = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let u: Vec<u16> = b
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&u).unwrap()
    }

    #[test]
    fn empty_start_layout_is_the_reviewed_file() {
        use sha2::Digest;
        assert_eq!(
            hex::encode(sha2::Sha256::digest(EMPTY_START)),
            "2378a237691508b6bfe78aae3b8c54d626f230d00bfc888213868c02ec81ee65"
        );
    }

    #[test]
    fn clears_start_once_per_profile_and_restores_default() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe",
            0,
            r#"{"cleared":["C:\\Users\\lab"],"default_written":true,"default_prev":"QUJD"}"#,
        );
        let v = json!({"clear_start": true});
        let a = PinnedApps.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let rec = a.record.unwrap();
        assert_eq!(rec["start"]["cleared"], json!([r"C:\Users\lab"]));
        assert_eq!(rec["start"]["default_prev"], "QUJD");
        let s = decoded(&sys.ran()[0]);
        assert!(s.contains("$done = @()"));
        assert!(s.contains("Stop-Process"));

        // Next round: the profile already cleared is passed as done, nothing changes.
        sys.answer(
            "powershell.exe",
            0,
            r#"{"cleared":[],"default_written":false,"default_prev":null}"#,
        );
        let a2 = PinnedApps.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(a2.state, SettingState::Compliant, "{:?}", a2.detail);
        assert!(decoded(sys.ran().last().unwrap()).contains(r"$done = @('C:\Users\lab')"));
        let rec2 = a2.record.unwrap();
        // The original Default layout is still the one from the first write.
        assert_eq!(rec2["start"]["default_prev"], "QUJD");

        // Dropping clear_start puts the Default profile's file back.
        sys.answer("powershell.exe", 0, "{}");
        let a3 = PinnedApps.apply(&sys, "default", &json!({}), Some(&rec2));
        assert_eq!(a3.state, SettingState::Applied, "{:?}", a3.detail);
        assert!(decoded(sys.ran().last().unwrap()).contains("$prev = 'QUJD'"));
        assert!(a3.record.unwrap()["start"].is_null());
    }

    #[test]
    fn start_script_failure_is_reported() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 1, "access denied");
        let a = PinnedApps.apply(&sys, "default", &json!({"clear_start": true}), None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("clearing Start"));
    }

    #[test]
    fn rejects_bad_pins() {
        let sys = FakeSys::new(Platform::Windows);
        let a = PinnedApps.apply(&sys, "default", &json!({"taskbar": ["<x>"]}), None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(sys.file(&layout_path().to_string_lossy()).is_none());
    }
}
