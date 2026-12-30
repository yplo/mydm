// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.driver_updates@1`: install the driver updates approved for the device's group from the
//! MDM's content store, and roll them back (PLAN.md, "Driver updates from Windows Update").
//!
//! The server writes the group's approved drivers into a managed policy (`Drivers: <group>`).
//! The device decides: a driver is installed only where a present device fits it and runs an older
//! driver (or none, or a failing one: [`mdm_core::drivers::is_update_for`]), so most approved
//! drivers are "not applicable" on most PCs and are never downloaded ([`wanted_files`]). A working
//! driver that didn't come from Windows, Windows Update or MyDM is left alone, and the report says
//! so ([`mdm_core::drivers::keeps_own_driver`]). Devices
//! never contact Microsoft for drivers; Windows Update's own driver installs are turned off
//! (`ExcludeWUDriversInQualityUpdate`, put back when the setting goes).
//!
//! Install: the cached `.cab` is expanded into the agent's work folder, the cabinet and every
//! `.cat` must carry a valid signature from Microsoft (Windows checks kernel-mode drivers again
//! when it installs them), then `pnputil /add-driver <inf> /install`. Before that the agent writes
//! down the device's current driver package, and afterwards the package Windows published
//! (`oemNN.inf`). Rollback (`uninstall`) removes that published package from the device with
//! `pnputil /delete-driver oemNN.inf /uninstall`, so Windows goes back to the previous driver,
//! still in the driver store; it never removes a package without that previous driver present,
//! and never an inbox (non-`oem`) one. Removing the setting leaves installed drivers as they are.

use super::{registry::Registry, Applied, Plugin};
use crate::sys::Sys;
use mdm_core::drivers::{
    is_update_for, keeps_own_driver, DriverInUse, DriverOrigin, PnpDevice, PnpDevices,
};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Map, Value};
use std::path::Path;

pub struct DriverUpdates;

/// The setting type without its major.
pub const NAME: &str = "windows.driver_updates";

const WU: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
const WORK: &str = r"C:\ProgramData\MyDM\drivers";
const INF_DIR: &str = r"C:\Windows\INF";

/// One approved driver from the setting.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub update_id: String,
    pub version: String,
    /// The driver's date (`YYYY-MM-DD`); servers up to 26.12.19 don't send it.
    pub version_date: Option<String>,
    pub hardware_ids: Vec<String>,
    /// `install` or `optional` (installed when a user asks for it in the App store); `false` =
    /// `uninstall` (roll back).
    pub install: bool,
    pub optional: bool,
    /// An optional driver someone asked for (set by the App store for this round, agent-side).
    pub requested: bool,
    pub title: Option<String>,
    pub sha256: Option<String>,
    pub local_path: Option<String>,
}

fn guid_ok(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit() && !c.is_ascii_uppercase(),
        })
}

fn sha_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The setting's drivers; malformed entries are skipped (the schema already refused them).
pub fn items(value: &Value) -> Vec<Item> {
    value["drivers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| {
            let update_id = d["update_id"].as_str().filter(|s| guid_ok(s))?.to_string();
            let version = d["version"].as_str()?.to_string();
            let hardware_ids: Vec<String> = d["hardware_ids"]
                .as_array()?
                .iter()
                .filter_map(|h| h.as_str().map(str::to_string))
                .collect();
            let (install, optional) = match d["action"].as_str()? {
                "install" => (true, false),
                "optional" => (true, true),
                "uninstall" => (false, false),
                _ => return None,
            };
            Some(Item {
                update_id,
                version,
                version_date: d["version_date"].as_str().map(str::to_string),
                hardware_ids,
                install,
                optional,
                requested: d["requested"].as_bool() == Some(true),
                title: d["title"].as_str().map(str::to_string),
                sha256: d["sha256"]
                    .as_str()
                    .filter(|s| sha_ok(s))
                    .map(str::to_ascii_lowercase),
                local_path: d["local_path"].as_str().map(str::to_string),
            })
        })
        .collect()
}

/// The present device an item is an update for.
pub fn target<'a>(item: &Item, devices: &'a [PnpDevice]) -> Option<&'a PnpDevice> {
    devices
        .iter()
        .filter(|d| {
            is_update_for(
                d,
                &item.hardware_ids,
                &item.version,
                item.version_date.as_deref(),
            )
        })
        .min_by_key(|d| mdm_core::drivers::match_rank(d, &item.hardware_ids))
}

/// After an install: the devices the item was an update for now use it, so an older approved
/// driver later in the list isn't installed after it.
fn now_in_use(item: &Item, devices: &mut [PnpDevice]) {
    while let Some(id) = target(item, devices).map(|d| d.instance_id.clone()) {
        let Some(d) = devices.iter_mut().find(|d| d.instance_id == id) else {
            return;
        };
        let matching_id = mdm_core::drivers::match_rank(d, &item.hardware_ids)
            .and_then(|n| d.hardware_ids.iter().chain(&d.compatible_ids).nth(n))
            .cloned();
        d.problem = None;
        d.driver = Some(DriverInUse {
            version: Some(item.version.clone()),
            date: item.version_date.clone(),
            matching_id,
            origin: Some(DriverOrigin::Mydm),
            ..Default::default()
        });
    }
}

/// The files the content cache should fetch for this setting: only drivers to install that fit
/// a device this PC has (from the hardware read last), as `<sha256>.cab`. Before the hardware was
/// read once, nothing (the next round fetches).
pub fn wanted_files(value: &Value) -> Vec<(String, String)> {
    let Some(devices) = crate::drivers::last_read() else {
        return vec![];
    };
    items(value)
        .into_iter()
        .filter(|i| i.install && (!i.optional || i.requested))
        .filter(|i| target(i, &devices.devices).is_some())
        .filter_map(|i| i.sha256.map(|s| (s.clone(), format!("{s}.cab"))))
        .collect()
}

/// Point each driver at its cached file (`local_path`, agent-side only).
pub fn attach(content_dir: &Path, value: &mut Value) {
    let Some(list) = value.get_mut("drivers").and_then(Value::as_array_mut) else {
        return;
    };
    for d in list {
        let Some(sha) = d["sha256"].as_str().filter(|s| sha_ok(s)) else {
            continue;
        };
        let file = content_dir.join(format!("{}.cab", sha.to_ascii_lowercase()));
        if file.exists() {
            if let Some(o) = d.as_object_mut() {
                o.insert(
                    "local_path".into(),
                    Value::String(file.to_string_lossy().into_owned()),
                );
            }
        }
    }
}

fn ps(sys: &dyn Sys, script: &str) -> Result<Value, String> {
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", script],
        )
        .map_err(|e| e.to_string())?;
    if !o.ok() {
        let msg = o.stderr.trim();
        return Err(if msg.is_empty() {
            format!("PowerShell exited with {}", o.code)
        } else {
            msg.lines().next().unwrap_or_default().to_string()
        });
    }
    serde_json::from_str(o.stdout.trim()).map_err(|e| format!("unexpected output: {e}"))
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Expand the cabinet and check signatures; the INF files to install.
fn unpack(sys: &dyn Sys, cab: &str, update_id: &str) -> Result<Vec<String>, String> {
    let dir = format!(r"{WORK}\{update_id}");
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $c = {cab}; $d = {dir}; \
         if (Test-Path -LiteralPath $d) {{ Remove-Item -LiteralPath $d -Recurse -Force }}; \
         New-Item -ItemType Directory -Path $d | Out-Null; \
         $s = Get-AuthenticodeSignature -LiteralPath $c; \
         if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {{ throw \"the driver package is not signed by Microsoft ($($s.Status))\" }}; \
         & expand.exe $c -F:* $d | Out-Null; if ($LASTEXITCODE) {{ throw \"expand failed ($LASTEXITCODE)\" }}; \
         $cats = @(Get-ChildItem -LiteralPath $d -Recurse -Filter *.cat); if (-not $cats) {{ throw 'no catalog file in the package' }}; \
         foreach ($k in $cats) {{ $s = Get-AuthenticodeSignature -LiteralPath $k.FullName; if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {{ throw \"$($k.Name) is not signed by Microsoft ($($s.Status))\" }} }}; \
         ConvertTo-Json -Compress @{{ infs = @(Get-ChildItem -LiteralPath $d -Recurse -Filter *.inf | ForEach-Object {{ $_.FullName }}) }}",
        cab = quote(cab),
        dir = quote(&dir),
    );
    let v = ps(sys, &script)?;
    let infs: Vec<String> = match &v["infs"] {
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        Value::String(s) => vec![s.clone()],
        _ => vec![],
    };
    if infs.is_empty() {
        return Err("no INF file in the package".into());
    }
    Ok(infs)
}

/// The published INF a device uses now.
fn inf_of(sys: &dyn Sys, instance_id: &str) -> Option<String> {
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $id = {}; \
         $p = Get-PnpDeviceProperty -InstanceId $id -KeyName DEVPKEY_Device_DriverInfPath,DEVPKEY_Device_DriverVersion; \
         ConvertTo-Json -Compress @{{ inf = ($p | Where-Object KeyName -eq 'DEVPKEY_Device_DriverInfPath').Data; version = ($p | Where-Object KeyName -eq 'DEVPKEY_Device_DriverVersion').Data }}",
        quote(instance_id)
    );
    ps(sys, &script)
        .ok()?
        .get("inf")?
        .as_str()
        .map(str::to_string)
}

fn is_oem_inf(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    s.strip_prefix("oem")
        .and_then(|r| r.strip_suffix(".inf"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// pnputil: 0 done, 3010 done with a restart needed, 259 nothing to update.
enum Pnp {
    Done { restart: bool },
    NothingToDo,
    Failed(String),
}

fn pnputil(sys: &dyn Sys, args: &[&str]) -> Pnp {
    match sys.run("pnputil.exe", args) {
        Ok(o) if o.code == 0 => Pnp::Done { restart: false },
        Ok(o) if o.code == 3010 => Pnp::Done { restart: true },
        Ok(o) if o.code == 259 => Pnp::NothingToDo,
        Ok(o) => Pnp::Failed(format!(
            "pnputil {} exited with {}",
            args.first().copied().unwrap_or_default(),
            o.code
        )),
        Err(e) => Pnp::Failed(e.to_string()),
    }
}

#[derive(Default)]
struct Tally {
    installed: usize,
    rolled_back: usize,
    not_applicable: usize,
    /// Newer than a driver in use that isn't known to come from Windows, so left alone.
    own_driver: usize,
    offered: usize,
    waiting: usize,
    /// Held back by the update schedule (`mdm.update_schedule@1`): why, for the first one.
    held: usize,
    held_why: Option<String>,
    restart: bool,
    errors: Vec<String>,
}

impl Plugin for DriverUpdates {
    fn name(&self) -> &'static str {
        NAME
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
        let mut record: Map<String, Value> =
            prev.and_then(Value::as_object).cloned().unwrap_or_default();
        let mut t = Tally::default();
        let mut changed = false;

        // Windows Update stops installing drivers on its own.
        let exclude = value["exclude_from_windows_update"]
            .as_bool()
            .unwrap_or(true);
        let reg_prev = record.get("registry").cloned();
        if exclude {
            let v = json!({"values": [{"key": WU, "name": "ExcludeWUDriversInQualityUpdate", "type": "dword", "data": 1}]});
            let a = Registry.apply(sys, id, &v, reg_prev.as_ref());
            changed |= a.state == SettingState::Applied;
            if a.state == SettingState::Failed {
                t.errors.extend(a.detail);
            }
            if let Some(r) = a.record {
                record.insert("registry".into(), r);
            }
        } else if let Some(r) = reg_prev {
            match Registry.remove(sys, &r) {
                Ok(()) => {
                    record.remove("registry");
                    changed = true;
                }
                Err(e) => t.errors.push(e),
            }
        }

        let mut list = items(value);
        // Newest first by date: of several approved drivers a device gets only the newest.
        list.sort_by(|a, b| b.version_date.cmp(&a.version_date));
        if !list.is_empty() {
            let Some(PnpDevices { mut devices }) = crate::drivers::collect(sys) else {
                return Applied {
                    state: SettingState::Failed,
                    detail: Some("couldn't read the PC's devices".into()),
                    record: Some(Value::Object(record)),
                };
            };
            let mut installed = record
                .get("installed")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            for item in &list {
                if item.install {
                    let Some(dev) = target(item, &devices).cloned() else {
                        if devices.iter().any(|d| {
                            let date = item.version_date.as_deref();
                            keeps_own_driver(d, &item.hardware_ids, &item.version, date)
                        }) {
                            t.own_driver += 1;
                        } else {
                            t.not_applicable += 1;
                        }
                        continue;
                    };
                    // Optional: offered in the App store, installed when someone asks for it.
                    if item.optional && !item.requested {
                        t.offered += 1;
                        continue;
                    }
                    let Some(cab) = &item.local_path else {
                        t.waiting += 1;
                        continue;
                    };
                    // Install plans (contract §38): a driver the server holds waits.
                    if let Some(why) = crate::install_plan::held(
                        mdm_core::install_plan::Kind::Driver,
                        &item.update_id,
                    ) {
                        t.held += 1;
                        t.held_why = t.held_why.take().or(Some(why));
                        continue;
                    }
                    // Business hours and activity; a driver a user asked for installs now.
                    if !item.requested {
                        let d = crate::schedule::check(
                            mdm_core::update_schedule::Kind::Driver,
                            &item.update_id,
                            false,
                        );
                        if !d.goes() {
                            t.held += 1;
                            t.held_why = t.held_why.take().or(d.detail());
                            continue;
                        }
                    }
                    let infs = match unpack(sys, cab, &item.update_id) {
                        Ok(i) => i,
                        Err(e) => {
                            t.errors.push(format!("{}: {e}", item.update_id));
                            continue;
                        }
                    };
                    let _turn = crate::progress::turn(&format!("driver:{}", item.update_id));
                    crate::progress::started();
                    let before = dev.driver.clone().unwrap_or_default();
                    let mut ok = false;
                    let mut kept = false;
                    for inf in &infs {
                        match pnputil(sys, &["/add-driver", inf, "/install"]) {
                            Pnp::Done { restart } => {
                                ok = true;
                                t.restart |= restart;
                            }
                            Pnp::NothingToDo => kept = true,
                            Pnp::Failed(e) => t.errors.push(format!("{}: {e}", item.update_id)),
                        }
                    }
                    if ok {
                        let published = inf_of(sys, &dev.instance_id);
                        installed.insert(
                            item.update_id.clone(),
                            json!({
                                "instance_id": dev.instance_id,
                                "before_inf": before.inf,
                                "before_version": before.version,
                                "inf": published,
                                "version": item.version,
                            }),
                        );
                        t.installed += 1;
                        changed = true;
                        now_in_use(item, &mut devices);
                    } else if kept {
                        // Windows ranks the driver in use higher: not an error, nothing changed.
                        t.not_applicable += 1;
                    }
                } else {
                    // Roll back what this agent installed.
                    let Some(done) = installed.get(&item.update_id).cloned() else {
                        continue;
                    };
                    if done["rolled_back"].as_bool() == Some(true) {
                        continue;
                    }
                    let inf = done["inf"].as_str().unwrap_or_default().to_string();
                    let before = done["before_inf"].as_str().unwrap_or_default().to_string();
                    if !is_oem_inf(&inf) {
                        t.errors.push(format!(
                            "{}: no published driver package to remove",
                            item.update_id
                        ));
                        continue;
                    }
                    if before.is_empty()
                        || before.eq_ignore_ascii_case(&inf)
                        || !sys.path_exists(&Path::new(INF_DIR).join(&before))
                    {
                        t.errors.push(format!(
                            "{}: the previous driver is no longer on the PC; not removing {inf}",
                            item.update_id
                        ));
                        continue;
                    }
                    match pnputil(sys, &["/delete-driver", &inf, "/uninstall", "/force"]) {
                        Pnp::Done { restart } => {
                            t.restart |= restart;
                            let _ = pnputil(sys, &["/scan-devices"]);
                            if let Some(o) = installed
                                .get_mut(&item.update_id)
                                .and_then(Value::as_object_mut)
                            {
                                o.insert("rolled_back".into(), Value::Bool(true));
                            }
                            t.rolled_back += 1;
                            changed = true;
                        }
                        Pnp::NothingToDo => {}
                        Pnp::Failed(e) => t.errors.push(format!("{}: {e}", item.update_id)),
                    }
                }
            }
            record.insert("installed".into(), Value::Object(installed));
        }

        let mut parts = vec![];
        if t.installed > 0 {
            parts.push(format!("{} installed", t.installed));
        }
        if t.rolled_back > 0 {
            parts.push(format!("{} rolled back", t.rolled_back));
        }
        if t.waiting > 0 {
            parts.push(format!("{} waiting for download", t.waiting));
        }
        if t.held > 0 {
            parts.push(format!(
                "{} {}",
                t.held,
                t.held_why
                    .as_deref()
                    .unwrap_or("held by the update schedule")
            ));
        }
        if t.not_applicable > 0 {
            parts.push(format!("{} not for this PC", t.not_applicable));
        }
        if t.own_driver > 0 {
            parts.push(format!(
                "{} left out: the driver in use isn't known to come from Windows",
                t.own_driver
            ));
        }
        if t.offered > 0 {
            parts.push(format!("{} offered to users", t.offered));
        }
        if t.restart {
            parts.push("restart needed".into());
        }
        parts.extend(t.errors.iter().cloned());
        let detail = (!parts.is_empty()).then(|| parts.join("; "));
        let record = Some(Value::Object(record));
        let state = if !t.errors.is_empty() {
            SettingState::Failed
        } else if t.waiting > 0 || t.held > 0 {
            SettingState::Pending
        } else if changed {
            SettingState::Applied
        } else {
            SettingState::Compliant
        };
        Applied {
            state,
            detail,
            record,
        }
    }

    /// Put Windows Update's driver setting back; installed drivers stay.
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        match record.get("registry") {
            Some(r) => Registry.remove(sys, r),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{FakeSys, RegValue};

    const NIC: &str = r"PCI\VEN_8086&DEV_15BB&SUBSYS_00008086\3&1&0&FE";
    const ID: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    const INVENTORY: &str =
        "powershell.exe -NoProfile -NonInteractive -Command $ErrorActionPreference = 'Stop'; $e = ";

    fn hardware(version: &str) -> String {
        json!({"devices": [{"id": NIC, "class": "Net",
            "hw": [r"PCI\VEN_8086&DEV_15BB&SUBSYS_00008086&REV_10", r"PCI\VEN_8086&DEV_15BB"],
            "compat": [r"PCI\CC_020000"], "problem": 0, "inf": "oem12.inf",
            "source": r"C:\Windows\SoftwareDistribution\Download\Install", "provider": "Intel", "version": version}]})
        .to_string()
    }

    fn setting(action: &str, local: bool) -> Value {
        let mut d = json!({"update_id": ID, "version": "12.19.2.68", "action": action,
            "hardware_ids": [r"pci\ven_8086&dev_15bb"], "sha256": "ab".repeat(32), "size": 1});
        if local {
            d["local_path"] = json!(format!(
                r"C:\ProgramData\MDM\content\{}.cab",
                "ab".repeat(32)
            ));
        }
        json!({"drivers": [d]})
    }

    #[test]
    fn installs_where_it_fits_and_rolls_back_to_the_previous_driver() {
        let _l = crate::drivers::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(INVENTORY, 0, &hardware("12.19.2.66"));

        // Not downloaded yet: waiting, and Windows Update's driver installs are off.
        let a = DriverUpdates.apply(&sys, "default", &setting("install", false), None);
        assert_eq!(a.state, SettingState::Pending, "{:?}", a.detail);
        assert_eq!(
            sys.reg_get(WU, "ExcludeWUDriversInQualityUpdate").unwrap(),
            Some(RegValue::Dword(1))
        );
        let rec = a.record.unwrap();

        // Downloaded: unpacked, signatures checked, installed, the published INF written down.
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $ErrorActionPreference = 'Stop'; $c",
            0,
            r#"{"infs":["C:\\ProgramData\\MyDM\\drivers\\x\\e1d.inf"]}"#,
        );
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $ErrorActionPreference = 'Stop'; $id",
            0,
            r#"{"inf":"oem45.inf","version":"12.19.2.68"}"#,
        );
        sys.answer("pnputil.exe /add-driver", 3010, "");
        let a = DriverUpdates.apply(&sys, "default", &setting("install", true), Some(&rec));
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(a.detail.as_deref().unwrap().contains("restart needed"));
        let rec = a.record.unwrap();
        assert_eq!(rec["installed"][ID]["inf"], "oem45.inf");
        assert_eq!(rec["installed"][ID]["before_inf"], "oem12.inf");
        assert!(sys.ran().iter().any(
            |c| c == r"pnputil.exe /add-driver C:\ProgramData\MyDM\drivers\x\e1d.inf /install"
        ));

        // Now in use: compliant, nothing run again.
        sys.answer(INVENTORY, 0, &hardware("12.19.2.68"));
        let before = sys.ran().len();
        let a = DriverUpdates.apply(&sys, "default", &setting("install", true), Some(&rec));
        assert_eq!(a.state, SettingState::Compliant, "{:?}", a.detail);
        assert!(!sys.ran()[before..].iter().any(|c| c.starts_with("pnputil")));

        // Rollback refused while the previous package isn't there.
        let a = DriverUpdates.apply(&sys, "default", &setting("uninstall", false), Some(&rec));
        assert_eq!(a.state, SettingState::Failed, "{:?}", a.detail);
        assert!(!sys.ran().iter().any(|c| c.contains("/delete-driver")));
        // With it: the published package goes, Windows falls back to oem12.inf.
        sys.put(r"C:\Windows\INF\oem12.inf", "x");
        let a = DriverUpdates.apply(&sys, "default", &setting("uninstall", false), Some(&rec));
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(sys
            .ran()
            .iter()
            .any(|c| c == "pnputil.exe /delete-driver oem45.inf /uninstall /force"));
        let rec = a.record.unwrap();
        // Done once.
        let n = sys.ran().len();
        let a = DriverUpdates.apply(&sys, "default", &setting("uninstall", false), Some(&rec));
        assert_eq!(a.state, SettingState::Compliant);
        assert!(!sys.ran()[n..].iter().any(|c| c.contains("/delete-driver")));

        // Removing the setting puts Windows Update's value back, drivers stay.
        DriverUpdates.remove(&sys, &rec).unwrap();
        assert_eq!(
            sys.reg_get(WU, "ExcludeWUDriversInQualityUpdate").unwrap(),
            None
        );
    }

    #[test]
    fn other_hardware_newer_drivers_and_bad_packages() {
        let _l = crate::drivers::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sys = FakeSys::new(Platform::Windows);
        // A newer driver in use: not for this PC, nothing downloaded or run.
        sys.answer(INVENTORY, 0, &hardware("12.19.3.0"));
        let a = DriverUpdates.apply(&sys, "default", &setting("install", true), None);
        assert_eq!(a.state, SettingState::Applied); // the registry value was set
        assert!(a.detail.unwrap().contains("1 not for this PC"));
        assert!(!sys.ran().iter().any(|c| c.starts_with("pnputil")));

        // A package whose signature check fails: failed, nothing installed.
        sys.answer(INVENTORY, 0, &hardware("12.19.2.66"));
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $ErrorActionPreference = 'Stop'; $c",
            1,
            "",
        );
        let a = DriverUpdates.apply(&sys, "default", &setting("install", true), None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(!sys.ran().iter().any(|c| c.starts_with("pnputil")));
    }

    #[test]
    fn optional_drivers_wait_for_a_request() {
        let _l = crate::drivers::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(INVENTORY, 0, &hardware("12.19.2.66"));
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $ErrorActionPreference = 'Stop'; $c",
            0,
            r#"{"infs":["C:\\ProgramData\\MyDM\\drivers\\x\\e1d.inf"]}"#,
        );
        let mut v = setting("optional", true);
        // Offered, not installed, and not downloaded.
        assert!(wanted_files(&v).is_empty());
        let a = DriverUpdates.apply(&sys, "default", &v, None);
        assert!(a.detail.unwrap().contains("1 offered to users"));
        assert!(!sys.ran().iter().any(|c| c.starts_with("pnputil")));
        // Someone asked for it in the App store: downloaded and installed.
        v["drivers"][0]["requested"] = json!(true);
        assert_eq!(wanted_files(&v).len(), 1);
        let a = DriverUpdates.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.starts_with("pnputil.exe /add-driver")));
    }

    #[test]
    fn an_older_dated_driver_is_not_for_this_pc_and_a_block_stops_windows_update() {
        let _l = crate::drivers::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sys = FakeSys::new(Platform::Windows);
        let mut hw: Value = serde_json::from_str(&hardware("12.19.2.66")).unwrap();
        hw["devices"][0]["date"] = json!("2026-11-20");
        sys.answer(INVENTORY, 0, &hw.to_string());
        let mut v = setting("install", true);
        v["drivers"][0]["version_date"] = json!("2026-06-03");
        let a = DriverUpdates.apply(&sys, "default", &v, None);
        let detail = a.detail.clone().unwrap();
        assert!(detail.contains("1 not for this PC"), "{detail}");
        assert!(wanted_files(&v).is_empty());
        assert!(!sys.ran().iter().any(|c| c.starts_with("pnputil")));

        // Every driver blocked: an empty list, and Windows Update installs none either.
        let wu = || sys.reg_get(WU, "ExcludeWUDriversInQualityUpdate").unwrap();
        let blocked = json!({"exclude_from_windows_update": true, "drivers": []});
        let a = DriverUpdates.apply(&sys, "default", &blocked, a.record.as_ref());
        assert_eq!(a.state, SettingState::Compliant, "{:?}", a.detail);
        assert_eq!(wu(), Some(RegValue::Dword(1)));
        // The block lifted: Windows Update's value is back.
        let lifted = json!({"exclude_from_windows_update": false, "drivers": []});
        let a = DriverUpdates.apply(&sys, "default", &lifted, a.record.as_ref());
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert_eq!(wu(), None);
    }

    #[test]
    fn the_newest_by_date_is_installed_whatever_its_version() {
        let _l = crate::drivers::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sys = FakeSys::new(Platform::Windows);
        let mut hw: Value = serde_json::from_str(&hardware("31.0.24027.1012")).unwrap();
        hw["devices"][0]["date"] = json!("2026-06-03");
        // A second device of the same kind.
        let mut second = hw["devices"][0].clone();
        second["id"] = json!(format!("{NIC}2"));
        hw["devices"].as_array_mut().unwrap().push(second);
        sys.answer(INVENTORY, 0, &hw.to_string());
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $ErrorActionPreference = 'Stop'; $c",
            0,
            r#"{"infs":["C:\\x\\display.inf"]}"#,
        );
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $ErrorActionPreference = 'Stop'; $id",
            0,
            r#"{"inf":"oem45.inf"}"#,
        );
        sys.answer("pnputil.exe /add-driver", 0, "");
        // Two approved drivers: the first in the list has the higher version, the second is later.
        const LATER: &str = "22222222-aaaa-4bbb-8ccc-000000000002";
        let mut v = setting("install", true);
        v["drivers"][0]["version"] = json!("32.0.11000.5");
        v["drivers"][0]["version_date"] = json!("2026-09-01");
        let mut later = v["drivers"][0].clone();
        later["update_id"] = json!(LATER);
        later["version"] = json!("30.0.1.1");
        later["version_date"] = json!("2026-11-20");
        v["drivers"].as_array_mut().unwrap().push(later);
        let a = DriverUpdates.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let rec = a.record.unwrap();
        assert_eq!(rec["installed"][LATER]["version"], "30.0.1.1");
        assert!(rec["installed"].get(ID).is_none(), "{rec}");
        let added = |sys: &FakeSys| {
            let ran = sys.ran();
            ran.iter()
                .filter(|c| c.starts_with("pnputil.exe /add-driver"))
                .count()
        };
        assert_eq!(added(&sys), 1);

        // In use now: nothing more to do, also when Windows reports the date a day earlier.
        for day in ["2026-11-20", "2026-11-19"] {
            for d in hw["devices"].as_array_mut().unwrap() {
                d["version"] = json!("30.0.1.1");
                d["date"] = json!(day);
            }
            sys.answer(INVENTORY, 0, &hw.to_string());
            let a = DriverUpdates.apply(&sys, "default", &v, Some(&rec));
            assert_eq!(a.state, SettingState::Compliant, "{:?}", a.detail);
        }
        assert_eq!(added(&sys), 1);
    }

    #[test]
    fn a_driver_that_did_not_come_from_windows_stays() {
        let _l = crate::drivers::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sys = FakeSys::new(Platform::Windows);
        let mut hw: Value = serde_json::from_str(&hardware("12.19.2.66")).unwrap();
        hw["devices"][0]["source"] = json!(r"C:\Intel\PRO1000\Winx64");
        sys.answer(INVENTORY, 0, &hw.to_string());
        for action in ["install", "optional"] {
            let mut v = setting(action, true);
            v["drivers"][0]["requested"] = json!(true);
            let a = DriverUpdates.apply(&sys, "default", &v, None);
            assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail); // the registry value
            let detail = a.detail.unwrap();
            assert!(detail.contains("1 left out"), "{detail}");
            assert!(wanted_files(&v).is_empty());
            sys.reg_delete(WU, "ExcludeWUDriversInQualityUpdate")
                .unwrap();
        }
        assert!(!sys.ran().iter().any(|c| c.starts_with("pnputil")));
        // The same driver from Windows Update is replaced.
        hw["devices"][0]["source"] = json!(r"C:\Windows\SoftwareDistribution\Download\Install");
        sys.answer(INVENTORY, 0, &hw.to_string());
        let _ = crate::drivers::collect(&sys);
        assert_eq!(wanted_files(&setting("install", true)).len(), 1);
    }

    #[test]
    fn only_inbox_safe_infs_are_removed() {
        assert!(is_oem_inf("oem45.inf"));
        assert!(is_oem_inf("OEM7.INF"));
        assert!(!is_oem_inf("net1ix64.inf"));
        assert!(!is_oem_inf("oem.inf"));
        assert!(!is_oem_inf("oem4x.inf"));
    }
}
