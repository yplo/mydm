// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Hardware for driver updates (PLAN.md, "Driver updates from Windows Update"): present Plug and
//! Play devices on Windows with their hardware and compatible IDs and the driver each uses,
//! reported as the inventory section `pnp_devices`. Read-only (CIM through PowerShell); nothing
//! is sent to Microsoft.
//!
//! Only devices worth a driver lookup are listed ([`mdm_core::drivers::is_lookup_id`]: no
//! software, root-enumerated or volume devices), so the section stays small and its hash only
//! changes when hardware or a driver changes.
//!
//! Left out of the enrollment request and dropped when a server refuses it (`NEWER_SECTIONS`), so
//! a new agent still works with an older server. Linux and FreeBSD read their PCI and USB
//! devices through [`crate::drivers_unix`] (docs/design/driver-updates-on-every-platform.md).

use crate::sys::Sys;
use mdm_core::drivers::{
    is_lookup_id, origin_of, DriverInUse, PnpDevice, PnpDevices, MAX_DEVICES, MAX_IDS,
};
use mdm_core::Platform;
use serde_json::Value;

pub use mdm_core::drivers::SECTION;

/// The devices read last in this process (inventory or the driver plugin), for the content cache
/// to fetch only drivers that fit this PC.
static LAST: std::sync::Mutex<Option<PnpDevices>> = std::sync::Mutex::new(None);

pub fn last_read() -> Option<PnpDevices> {
    LAST.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Read the hardware when the policy has driver updates and this process hasn't read it yet
/// (`mdm-agent sync` is a process of its own; the service keeps what it read).
pub fn ensure_read(sys: &dyn Sys, merged: &mdm_core::policy::MergedPolicy) {
    let wants = merged.settings.iter().any(|m| {
        let t = m.setting.type_name();
        t == crate::plugins::driver_updates::NAME || t == crate::plugins::driver_packages::NAME
    });
    if wants && last_read().is_none() {
        let _ = collect(sys);
    }
}

/// Tests that read or set the devices read last hold this, so they don't race.
#[cfg(test)]
pub static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub fn set_last_read(d: Option<PnpDevices>) {
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = d;
}

/// The section on Windows; `None` elsewhere or when PowerShell gave nothing usable (then the
/// section is left out rather than reported empty, so a passing error never clears it).
pub fn collect(sys: &dyn Sys) -> Option<PnpDevices> {
    let d = read(sys)?;
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(d.clone());
    Some(d)
}

fn read(sys: &dyn Sys) -> Option<PnpDevices> {
    if sys.platform() != Platform::Windows {
        return crate::drivers_unix::read(sys);
    }
    let out = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", SCRIPT],
        )
        .ok()
        .filter(|o| o.ok())?;
    let v: Value = serde_json::from_str(out.stdout.trim()).ok()?;
    Some(from_json(&v))
}

/// One CIM round: present devices and their driver's live device properties. (Not
/// `Win32_PnPSignedDriver`: on the Windows 11 lab VM it still showed the old driver after
/// `pnputil` had replaced it, 2 Dec 2026.) Windows keeps a driver's date as midnight UTC and
/// PowerShell hands it over in local time: without the way back, PCs west of UTC would report
/// the day before, and the date decides which driver is newer. `source` is the folder the driver
/// store recorded when the package was imported (`OemPath`); it stays on the PC, since it can hold
/// a person's name: only what it says about the origin is reported. Drivers Windows needs to start
/// are recorded under `SYSTEM`; all others in a hive of their own (`HKLM\DRIVERS`), which Windows
/// loads only while something uses the driver store, so `pnputil` lists the drivers first.
const SCRIPT: &str = "$ErrorActionPreference = 'Stop'; \
$e = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.Present -ne $false -and $_.HardwareID }); \
$k = [string[]]@('DEVPKEY_Device_MatchingDeviceId','DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_DriverProvider','DEVPKEY_Device_DriverVersion','DEVPKEY_Device_DriverDate'); \
$m = @{}; try { $e | Invoke-CimMethod -MethodName GetDeviceProperties -Arguments @{ devicePropertyKeys = $k } -ErrorAction Stop | ForEach-Object { foreach ($p in $_.deviceProperties) { if ($p.Data) { $m[\"$($p.DeviceID)|$($p.KeyName)\"] = $p.Data } } } } catch { }; \
try { & pnputil.exe /enum-drivers | Out-Null } catch { }; $src = @{}; \
$l = @($e | ForEach-Object { $id = $_.DeviceID; $v = { param($n) $m[\"$id|DEVPKEY_Device_$n\"] }; \
  $date = & $v 'DriverDate'; if ($date -is [datetime]) { $date = $date.ToUniversalTime().ToString('yyyy-MM-dd') } elseif ($date) { $date = \"$date\".Substring(0, [Math]::Min(8, \"$date\".Length)); if ($date -match '^\\d{8}$') { $date = $date.Substring(0,4) + '-' + $date.Substring(4,2) + '-' + $date.Substring(6,2) } else { $date = $null } }; \
  $inf = & $v 'DriverInfPath'; \
  if ($inf -like 'oem*' -and -not $src[$inf]) { foreach ($db in 'HKLM:\\DRIVERS\\DriverDatabase', 'HKLM:\\SYSTEM\\DriverDatabase') { try { $a = (Get-Item -LiteralPath \"$db\\DriverInfFiles\\$inf\").GetValue('Active'); if ($a -and -not $src[$inf]) { $src[$inf] = (Get-Item -LiteralPath \"$db\\DriverPackages\\$a\").GetValue('OemPath') } } catch { } } }; \
  [ordered]@{ id = \"$id\"; name = $_.Name; class = $_.PNPClass; hw = @($_.HardwareID); compat = @($_.CompatibleID); \
    problem = [int]$_.ConfigManagerErrorCode; inf = $inf; source = $(if ($inf) { $src[$inf] }); provider = & $v 'DriverProvider'; version = & $v 'DriverVersion'; date = $date; matching = & $v 'MatchingDeviceId' } }); \
ConvertTo-Json -Compress -Depth 3 @{ devices = $l }";

fn s(v: &Value) -> Option<String> {
    v.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn list(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(s).take(MAX_IDS).collect(),
        Value::String(_) => s(v).into_iter().collect(),
        _ => vec![],
    }
}

/// Build the section from the script's JSON.
pub fn from_json(v: &Value) -> PnpDevices {
    let items = match &v["devices"] {
        Value::Array(a) => a.clone(),
        o @ Value::Object(_) => vec![o.clone()],
        _ => vec![],
    };
    let mut devices: Vec<PnpDevice> = items
        .iter()
        .filter_map(|d| {
            let instance_id = s(&d["id"])?;
            let hardware_ids = list(&d["hw"]);
            if !hardware_ids.iter().any(|h| is_lookup_id(h)) {
                return None;
            }
            let driver = DriverInUse {
                origin: origin_of(d["inf"].as_str(), d["source"].as_str()),
                inf: s(&d["inf"]),
                provider: s(&d["provider"]),
                version: s(&d["version"]),
                date: s(&d["date"]),
                signer: s(&d["signer"]),
                matching_id: s(&d["matching"]),
                ..Default::default()
            };
            Some(PnpDevice {
                instance_id,
                bus: None,
                name: s(&d["name"]),
                class: s(&d["class"]),
                hardware_ids,
                compatible_ids: list(&d["compat"]),
                problem: d["problem"].as_u64().map(|p| p as u32),
                driver: (driver != DriverInUse::default()).then_some(driver),
            })
        })
        .collect();
    devices.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
    devices.truncate(MAX_DEVICES);
    PnpDevices { devices }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_hardware_devices_with_their_driver() {
        let v = json!({"devices": [
            {"id": "SWD\\MMDEVAPI\\X", "hw": ["SWD\\MMDEVAPI"], "class": "AudioEndpoint"},
            {"id": "PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086\\3&1&0&FE", "name": "Ethernet", "class": "Net",
             "hw": ["PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086&REV_10", "PCI\\VEN_8086&DEV_15BB"],
             "compat": "PCI\\CC_020000", "problem": 0, "inf": "oem12.inf", "source": "C:\\Users\\someone\\Intel\\PRO1000", "provider": "Intel",
             "version": "12.19.2.66", "date": "2025-11-16", "signer": "Microsoft Windows Hardware Compatibility Publisher"},
            {"id": "ACPI\\VMW0003\\4&1", "hw": "ACPI\\VMW0003", "problem": 28, "inf": null, "version": null},
        ]});
        let d = from_json(&v).devices;
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].instance_id, "ACPI\\VMW0003\\4&1");
        assert_eq!(d[0].problem, Some(28));
        assert!(d[0].driver.is_none());
        let nic = &d[1];
        assert_eq!(nic.compatible_ids, vec!["PCI\\CC_020000"]);
        assert_eq!(
            nic.driver.as_ref().unwrap().inf.as_deref(),
            Some("oem12.inf")
        );
        assert_eq!(
            nic.driver.as_ref().unwrap().version.as_deref(),
            Some("12.19.2.66")
        );
        // The origin is reported, the folder isn't.
        let origin = nic.driver.as_ref().unwrap().origin;
        assert_eq!(origin, Some(mdm_core::drivers::DriverOrigin::Other));
        assert!(!serde_json::to_string(&d).unwrap().contains("someone"));
    }

    #[test]
    fn single_device_and_garbage() {
        let one = json!({"devices": {"id": "USB\\VID_1\\2", "hw": ["USB\\VID_1&PID_2"]}});
        assert_eq!(from_json(&one).devices.len(), 1);
        assert!(from_json(&json!("nope")).devices.is_empty());
    }

    /// The real machine (Windows): prints what the agent would send.
    #[test]
    #[ignore]
    fn live_machine() {
        let sys = crate::sys::OsSys::new();
        let d = collect(&sys).expect("Windows only");
        eprintln!("{} devices", d.devices.len());
        for x in d.devices.iter().take(10) {
            eprintln!("{x:?}");
        }
        assert!(!d.devices.is_empty());
    }
}
