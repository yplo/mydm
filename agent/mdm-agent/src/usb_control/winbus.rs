// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows USB control (contract §59.3): Windows' own device installation restrictions under
//! `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`, enforced by Plug and
//! Play also while the agent is stopped, and the read-only attribute of USB disks.
//!
//! - Standing: `DenyDeviceIDs` with the `USB\Class_xx` compatible IDs of every blocked type and
//!   the hardware IDs of product block rules (`mdm_core::usb_control::windows_static`).
//! - As devices arrive: `AllowInstanceIDs` for a device a rule or exception allows although its
//!   type is blocked, `DenyInstanceIDs` for one blocked by a vendor, serial or timed rule or by
//!   `strict_input`; with `AllowDenyLayered` so an instance ID wins over a device ID.
//! - A device already installed that is now blocked is removed (`pnputil /remove-device`); the
//!   policy keeps it from coming back.
//! - A device Windows refused to install stays refused once it is let in (problem code 28; a
//!   rescan doesn't retry it), so it is removed too before the rescan, and installs as it is found
//!   again (lab run on Windows 11, 23 Dec 2026).
//!
//! Platform-neutral: the registry and programs go through `Sys`, devices through
//! [`Enumerator`], so the whole path is tested with `FakeSys`. The native enumerator is in
//! `windows.rs`.

use super::{Bus, Prep};
use crate::sys::{RegValue, Sys};
use mdm_core::usb_control::{self as core, Decision, Exception, Setting, StorageAccess, UsbDevice};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::Mutex;

pub const POLICY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions";
/// "Removable Disks: Deny write access".
pub const REMOVABLE_DISKS: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
/// The values the plugin owns under [`POLICY`].
const VALUES: &[&str] = &[
    "DenyDeviceIDs",
    "DenyDeviceIDsRetroactive",
    "DenyInstanceIDs",
    "DenyInstanceIDsRetroactive",
    "AllowInstanceIDs",
    "AllowDenyLayered",
];
const LISTS: &[&str] = &["DenyDeviceIDs", "DenyInstanceIDs", "AllowInstanceIDs"];

/// One USB device as Windows shows it.
#[derive(Debug, Clone, Default)]
pub struct WinDevice {
    /// Device instance ID (`USB\VID_0781&PID_5583\4C530001`).
    pub key: String,
    pub device: UsbDevice,
    /// Instance IDs of its interface devices, by interface number (composite devices).
    pub children: Vec<(u8, String)>,
    /// Instance ID of its disk (`USBSTOR\DISK&…`), once Windows made one.
    pub disk: Option<String>,
    /// Instance IDs of the device or its interfaces whose installation Windows refused (problem
    /// code 28). Windows never tries such a device again by itself, not even after the policy
    /// let it in or a device rescan: it has to be removed and found again.
    pub refused: Vec<String>,
}

/// Lists the USB devices present and who sits at the console.
pub trait Enumerator: Send + Sync {
    fn devices(&self) -> Vec<WinDevice>;
    fn active_user(&self) -> Option<(String, String)> {
        None
    }
}

/// For tests: a fixed list.
#[derive(Default)]
pub struct FakeEnumerator(pub Mutex<Vec<WinDevice>>);

impl Enumerator for FakeEnumerator {
    fn devices(&self) -> Vec<WinDevice> {
        self.0.lock().unwrap().clone()
    }
}

pub struct WindowsBus {
    pub devices: std::sync::Arc<dyn Enumerator>,
    /// The last listing, for the children and disk of a device being enforced.
    seen: Mutex<BTreeMap<String, WinDevice>>,
    /// Windows 10 2004 or later (layered evaluation, instance ID lists, `pnputil /remove-device`).
    pub layered: Mutex<Option<bool>>,
}

impl WindowsBus {
    pub fn with(devices: std::sync::Arc<dyn Enumerator>) -> Self {
        WindowsBus {
            devices,
            seen: Mutex::new(BTreeMap::new()),
            layered: Mutex::new(None),
        }
    }
    fn layered(&self, sys: &dyn Sys) -> bool {
        *self.layered.lock().unwrap().get_or_insert_with(|| {
            // An unreadable build counts as a current Windows.
            let b = crate::winver::build(sys);
            b == 0 || b >= 19041
        })
    }
}

fn obj(undo: &mut Value) -> &mut Map<String, Value> {
    if !undo.is_object() {
        *undo = json!({});
    }
    undo.as_object_mut().expect("object")
}

fn list(undo: &Value, name: &str) -> Vec<String> {
    undo.get(name)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn set_list(undo: &mut Value, name: &str, items: Vec<String>) {
    obj(undo).insert(name.into(), json!(items));
}

fn add(undo: &mut Value, name: &str, item: &str) -> bool {
    let mut l = list(undo, name);
    if l.iter().any(|x| x.eq_ignore_ascii_case(item)) {
        return false;
    }
    l.push(item.to_string());
    set_list(undo, name, l);
    true
}

fn take(undo: &mut Value, name: &str, item: &str) -> bool {
    let mut l = list(undo, name);
    let before = l.len();
    l.retain(|x| !x.eq_ignore_ascii_case(item));
    let changed = l.len() != before;
    set_list(undo, name, l);
    changed
}

/// Write one numbered list (`1`, `2`, …) under `POLICY\<name>` and its switch value.
fn write_list(sys: &dyn Sys, name: &str, items: &[String]) -> std::io::Result<()> {
    let key = format!(r"{POLICY}\{name}");
    let _ = sys.reg_delete_key(&key);
    if items.is_empty() {
        let _ = sys.reg_delete(POLICY, name);
        return Ok(());
    }
    for (i, v) in items.iter().enumerate() {
        sys.reg_set(&key, &(i + 1).to_string(), &RegValue::String(v.clone()))?;
    }
    sys.reg_set(POLICY, name, &RegValue::Dword(1))
}

/// Whether something else (a group policy, `windows.admin_templates@1`) already writes the
/// values this plugin needs.
fn foreign(sys: &dyn Sys) -> Option<String> {
    for v in VALUES {
        if matches!(sys.reg_get(POLICY, v), Ok(Some(_))) {
            return Some((*v).to_string());
        }
    }
    for l in LISTS {
        if sys
            .reg_key_exists(&format!(r"{POLICY}\{l}"))
            .unwrap_or(false)
        {
            return Some((*l).to_string());
        }
    }
    None
}

fn powershell(sys: &dyn Sys, script: &str) -> Result<String, String> {
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", script],
        )
        .map_err(|e| e.to_string())?;
    if o.code != 0 {
        return Err(format!("{} {}", o.stdout.trim(), o.stderr.trim())
            .trim()
            .to_string());
    }
    Ok(o.stdout)
}

/// The disk's path as `Get-Disk` shows it contains its instance ID with `#` for `\`.
fn disk_pattern(instance: &str) -> String {
    instance
        .replace('\\', "#")
        .replace('\'', "")
        .to_ascii_lowercase()
}

fn set_disk_read_only(sys: &dyn Sys, instance: &str, read_only: bool) -> Result<(), String> {
    let pat = disk_pattern(instance);
    let flag = if read_only { "$true" } else { "$false" };
    powershell(
        sys,
        &format!(
            "$d = Get-Disk | Where-Object {{ $_.Path.ToLower().Contains('{pat}') }}; \
             if (-not $d) {{ exit 3 }}; $d | Set-Disk -IsReadOnly {flag}; \
             if ({flag}) {{ $d | Get-Partition | Where-Object DriveLetter | ForEach-Object {{ \
             & fsutil.exe volume dismount ($_.DriveLetter + ':') | Out-Null }} }}"
        ),
    )
    .map(|_| ())
}

impl Bus for WindowsBus {
    fn present(&self, _sys: &dyn Sys) -> Vec<(String, UsbDevice)> {
        let all = self.devices.devices();
        let mut seen = self.seen.lock().unwrap();
        seen.clear();
        let mut out = vec![];
        for d in all {
            out.push((d.key.clone(), d.device.clone()));
            seen.insert(d.key.clone(), d);
        }
        out
    }

    fn prepare(
        &self,
        sys: &dyn Sys,
        s: &Setting,
        exceptions: &[Exception],
        undo: &mut Value,
    ) -> Prep {
        let layered = self.layered(sys);
        let plan = match core::windows_static(s, layered) {
            Ok(p) => p,
            Err(e) => return Prep::Unsupported(e),
        };
        set_list(undo, "static", plan.deny_device_ids.clone());
        if obj(undo).get("owned").is_none() {
            if let Some(v) = foreign(sys) {
                return Prep::Failed(format!(
                    "{POLICY}\\{v} is already set by another policy (a group policy or Administrative \
                     Templates setting); remove it there or don't use both"
                ));
            }
            obj(undo).insert("owned".into(), json!(true));
        }
        let mut errors = vec![];
        let mut put = |r: std::io::Result<()>, what: &str| {
            if let Err(e) = r {
                errors.push(format!("{what}: {e}"));
            }
        };
        put(
            write_list(sys, "DenyDeviceIDs", &plan.deny_device_ids),
            "DenyDeviceIDs",
        );
        let retro = if plan.retroactive { 1 } else { 0 };
        if plan.deny_device_ids.is_empty() {
            let _ = sys.reg_delete(POLICY, "DenyDeviceIDsRetroactive");
        } else {
            put(
                sys.reg_set(POLICY, "DenyDeviceIDsRetroactive", &RegValue::Dword(retro)),
                "retroactive",
            );
        }
        if layered {
            put(
                write_list(sys, "AllowInstanceIDs", &list(undo, "allow")),
                "AllowInstanceIDs",
            );
            put(
                write_list(sys, "DenyInstanceIDs", &list(undo, "deny")),
                "DenyInstanceIDs",
            );
            put(
                sys.reg_set(POLICY, "AllowDenyLayered", &RegValue::Dword(1)),
                "AllowDenyLayered",
            );
        }
        // Read-only storage while the agent is stopped too, where no device may write.
        let someone_writes =
            !exceptions.is_empty() || s.rules.iter().any(|r| r.action == core::RuleAction::Allow);
        if s.storage == StorageAccess::ReadOnly && !someone_writes {
            put(
                sys.reg_set(REMOVABLE_DISKS, "Deny_Write", &RegValue::Dword(1)),
                "Deny_Write",
            );
            obj(undo).insert("deny_write".into(), json!(true));
        } else if obj(undo).remove("deny_write").is_some() {
            let _ = sys.reg_delete(REMOVABLE_DISKS, "Deny_Write");
        }
        if errors.is_empty() {
            Prep::Ready("enforced by Windows device installation restrictions".into())
        } else {
            Prep::Failed(errors.join("; "))
        }
    }

    fn enforce(
        &self,
        sys: &dyn Sys,
        key: &str,
        _device: &UsbDevice,
        d: &Decision,
        undo: &mut Value,
    ) -> Result<&'static str, String> {
        let Some(w) = self.seen.lock().unwrap().get(key).cloned() else {
            return Err("the device is gone".into());
        };
        let layered = self.layered(sys);
        // Which of its parts the standing policy already keeps out.
        let standing: Vec<String> = list(undo, "static");
        let denied_class = |class: u8| {
            let id = format!("USB\\Class_{class:02X}");
            standing.iter().any(|x| x.eq_ignore_ascii_case(&id))
        };
        let interfaces = if w.device.interfaces.is_empty() {
            vec![(0u8, w.device.class)]
        } else {
            w.device
                .interfaces
                .iter()
                .map(|i| (i.number, i.class))
                .collect()
        };
        let ids_of = |n: u8| -> Vec<String> {
            let mut v: Vec<String> = w
                .children
                .iter()
                .filter(|(m, _)| *m == n)
                .map(|(_, id)| id.clone())
                .collect();
            if v.is_empty() {
                v.push(w.key.clone());
            }
            v
        };
        let none = !d.interfaces.iter().any(|(_, a)| *a);
        let mut policy_changed = false;
        let mut remove = vec![];
        if none {
            // Kept out by the standing policy, or by its instance ID where that doesn't cover it.
            let covered = interfaces.iter().all(|(_, c)| denied_class(*c));
            if layered {
                policy_changed |= take(undo, "allow", key);
                policy_changed |= if covered {
                    take(undo, "deny", key)
                } else {
                    add(undo, "deny", key)
                };
            } else if !covered {
                return Err(
                    "blocking a single device needs Windows 10 version 2004 or later".into(),
                );
            }
            remove.push(w.key.clone());
        } else {
            policy_changed |= take(undo, "deny", key);
            for (n, class) in &interfaces {
                let allow = d
                    .interfaces
                    .iter()
                    .find(|(m, _)| m == n)
                    .map(|(_, a)| *a)
                    .unwrap_or(false);
                for id in ids_of(*n) {
                    if allow && denied_class(*class) {
                        if !layered {
                            return Err("allowing a single device of a blocked type needs Windows 10 version 2004 or later".into());
                        }
                        policy_changed |= add(undo, "allow", &id);
                    } else if !allow {
                        if layered && !denied_class(*class) {
                            policy_changed |= add(undo, "deny", &id);
                        }
                        remove.push(id);
                    } else {
                        policy_changed |= take(undo, "allow", &id);
                    }
                }
            }
        }
        if policy_changed && layered {
            write_list(sys, "AllowInstanceIDs", &list(undo, "allow")).map_err(|e| e.to_string())?;
            write_list(sys, "DenyInstanceIDs", &list(undo, "deny")).map_err(|e| e.to_string())?;
            sys.reg_set(POLICY, "AllowDenyLayered", &RegValue::Dword(1))
                .map_err(|e| e.to_string())?;
        }
        tracing::info!(
            device = key,
            let_in = !none,
            policy_changed,
            remove = ?remove,
            refused = ?w.refused,
            "USB control: Windows device installation"
        );
        // Already installed: take it off now; the policy keeps it from coming back. Windows then
        // remembers the refused install under its instance ID, so the ID is kept to remove again
        // when it is let in.
        for id in &remove {
            let _ = sys.run("pnputil.exe", &["/remove-device", id]);
            add(undo, "kept_out", id);
        }
        if !none {
            // What Windows refused before and is let in now is found again by the rescan: what
            // it shows as refused, and what this agent kept out (Windows may not show it yet).
            let mut again: Vec<String> = w.refused.clone();
            for id in std::iter::once(&w.key).chain(w.children.iter().map(|(_, id)| id)) {
                if take(undo, "kept_out", id) && !again.iter().any(|x| x.eq_ignore_ascii_case(id)) {
                    again.push(id.clone());
                }
            }
            for id in &again {
                if !remove.iter().any(|x| x.eq_ignore_ascii_case(id)) {
                    let _ = sys.run("pnputil.exe", &["/remove-device", id]);
                }
            }
            // Devices allowed although their type is blocked install now.
            let _ = sys.run("pnputil.exe", &["/scan-devices"]);
        }
        if d.read_only {
            if let Some(disk) = &w.disk {
                set_disk_read_only(sys, disk, true)?;
                add(undo, "ro_disks", disk);
                return Ok("disk_read_only");
            }
            return Err("the disk isn't ready yet".into());
        }
        if let Some(disk) = &w.disk {
            if take(undo, "ro_disks", disk) {
                let _ = set_disk_read_only(sys, disk, false);
            }
        }
        Ok("device_install_policy")
    }

    fn release(&self, sys: &dyn Sys, undo: &mut Value) -> Result<(), String> {
        let mut errors = vec![];
        if obj(undo).get("owned").is_some() {
            for v in VALUES {
                let _ = sys.reg_delete(POLICY, v);
            }
            for l in LISTS {
                let _ = sys.reg_delete_key(&format!(r"{POLICY}\{l}"));
            }
        }
        if obj(undo).get("deny_write").is_some() {
            if let Err(e) = sys.reg_delete(REMOVABLE_DISKS, "Deny_Write") {
                errors.push(format!("Deny_Write: {e}"));
            }
        }
        for disk in list(undo, "ro_disks") {
            let _ = set_disk_read_only(sys, &disk, false);
        }
        // Devices that were kept out install again: what Windows refused is found again.
        // Windows keeps a refused install per instance ID even while the device is unplugged, so
        // everything this agent kept out is removed too, present or not.
        let mut refused: Vec<String> = self
            .seen
            .lock()
            .unwrap()
            .values()
            .flat_map(|w| w.refused.clone())
            .collect();
        for id in list(undo, "kept_out") {
            if !refused.iter().any(|x| x.eq_ignore_ascii_case(&id)) {
                refused.push(id);
            }
        }
        tracing::info!(refused = ?refused, "USB control: Windows restrictions removed");
        for id in &refused {
            let _ = sys.run("pnputil.exe", &["/remove-device", id]);
        }
        let _ = sys.run("pnputil.exe", &["/scan-devices"]);
        if errors.is_empty() {
            *undo = Value::Null;
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn active_user(&self, _sys: &dyn Sys) -> Option<(String, String)> {
        self.devices.active_user()
    }
}

/// What a device's interfaces are on Windows: `USB\Class_08&SubClass_06&Prot_50` → (8, 6, 0x50).
pub fn class_of_compatible_ids(ids: &[String]) -> Option<(u8, u8, u8)> {
    for id in ids {
        let up = id.to_ascii_uppercase();
        let Some(rest) = up.strip_prefix(r"USB\CLASS_") else {
            continue;
        };
        let mut parts = rest.split('&');
        let class = u8::from_str_radix(parts.next()?.get(..2)?, 16).ok()?;
        let mut sub = 0;
        let mut prot = 0;
        for p in parts {
            if let Some(v) = p.strip_prefix("SUBCLASS_") {
                sub = u8::from_str_radix(v, 16).unwrap_or(0);
            } else if let Some(v) = p.strip_prefix("PROT_") {
                prot = u8::from_str_radix(v, 16).unwrap_or(0);
            }
        }
        return Some((class, sub, prot));
    }
    None
}

/// Vendor, product and interface number from an instance ID: `USB\VID_0781&PID_5583&MI_01\…`.
pub fn ids_of_instance(instance: &str) -> Option<(String, String, Option<u8>)> {
    let up = instance.to_ascii_uppercase();
    let hw = up.strip_prefix(r"USB\")?.split('\\').next()?;
    let mut vid = None;
    let mut pid = None;
    let mut mi = None;
    for p in hw.split('&') {
        if let Some(v) = p.strip_prefix("VID_") {
            vid = Some(v.to_ascii_lowercase());
        } else if let Some(v) = p.strip_prefix("PID_") {
            pid = Some(v.to_ascii_lowercase());
        } else if let Some(v) = p.strip_prefix("MI_") {
            mi = u8::from_str_radix(v, 16).ok();
        }
    }
    Some((vid?, pid?, mi))
}

/// The serial number in an instance ID, when the device has one (Windows makes up an ID with `&`
/// in it when it hasn't).
pub fn serial_of_instance(instance: &str) -> Option<String> {
    let last = instance.rsplit('\\').next()?;
    (!last.is_empty() && !last.contains('&') && instance.matches('\\').count() == 2)
        .then(|| last.to_string())
}
