// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux USB control through sysfs (contract §59.3): devices from `/sys/bus/usb/devices`, the
//! kernel's USB authorization (`authorized_default`, `interface_authorized_default`, per device
//! and per interface `authorized`, the mechanism USBGuard uses) and a udev rule that marks USB
//! disks read-only before the desktop can mount them.
//!
//! Platform-neutral on purpose: sysfs is reached through [`Fs`], so the whole Linux path is
//! tested on any OS with [`FakeFs`]. The watcher and the netlink socket are in `linux.rs`.

use super::{Bus, Prep};
use crate::sys::Sys;
use mdm_core::usb_control::{
    self as core, Decision, Exception, Interface, RuleAction, Setting, StorageAccess, UsbDevice,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::Mutex;

pub const DEVICES: &str = "/sys/bus/usb/devices";
/// After 60-persistent-storage.rules, which the distributions' rules for disks come with.
pub const UDEV_RULE: &str = "/etc/udev/rules.d/61-mydm-usb.rules";

/// The part of sysfs USB control reads and writes. Attributes are written in place (never by
/// replacing the file, which sysfs refuses).
pub trait Fs: Send + Sync {
    fn read(&self, path: &str) -> Option<Vec<u8>>;
    fn write(&self, path: &str, value: &str) -> io::Result<()>;
    /// Names in a directory (links and folders too).
    fn entries(&self, dir: &str) -> Vec<String>;
}

pub struct RealFs;

impl Fs for RealFs {
    fn read(&self, path: &str) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }
    fn write(&self, path: &str, value: &str) -> io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
        f.write_all(value.as_bytes())
    }
    fn entries(&self, dir: &str) -> Vec<String> {
        let mut out: Vec<String> = std::fs::read_dir(dir)
            .map(|r| {
                r.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    }
}

/// sysfs in memory for tests: paths to contents; writes are logged. A device's interfaces
/// appear when it is authorized ([`FakeFs::on_authorize`]).
/// Files a device gets once authorized: path and contents.
pub type Appearing = Vec<(String, Vec<u8>)>;

#[derive(Default)]
pub struct FakeFs {
    pub files: Mutex<BTreeMap<String, Vec<u8>>>,
    pub writes: Mutex<Vec<(String, String)>>,
    /// device path -> files that appear once `authorized` becomes 1.
    pub on_authorize: Mutex<BTreeMap<String, Appearing>>,
}

impl FakeFs {
    pub fn set(&self, path: &str, v: impl Into<Vec<u8>>) {
        self.files.lock().unwrap().insert(path.into(), v.into());
    }
    pub fn get(&self, path: &str) -> Option<String> {
        self.files
            .lock()
            .unwrap()
            .get(path)
            .map(|v| String::from_utf8_lossy(v).trim().to_string())
    }
}

impl Fs for FakeFs {
    fn read(&self, path: &str) -> Option<Vec<u8>> {
        self.files.lock().unwrap().get(path).cloned()
    }
    fn write(&self, path: &str, value: &str) -> io::Result<()> {
        let mut files = self.files.lock().unwrap();
        if !files.contains_key(path) {
            return Err(io::Error::new(io::ErrorKind::NotFound, path.to_string()));
        }
        files.insert(path.into(), value.as_bytes().to_vec());
        self.writes
            .lock()
            .unwrap()
            .push((path.into(), value.into()));
        if value == "1" {
            if let Some(dev) = path.strip_suffix("/authorized") {
                if let Some(add) = self.on_authorize.lock().unwrap().remove(dev) {
                    files.extend(add);
                }
            }
        }
        Ok(())
    }
    fn entries(&self, dir: &str) -> Vec<String> {
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        let mut out: Vec<String> = self
            .files
            .lock()
            .unwrap()
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix))
            .filter_map(|rest| rest.split('/').next())
            .map(String::from)
            .collect();
        out.dedup();
        out
    }
}

fn text(fs: &dyn Fs, path: &str) -> Option<String> {
    fs.read(path)
        .map(|v| String::from_utf8_lossy(&v).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn hex_u8(s: Option<String>) -> u8 {
    s.and_then(|s| u8::from_str_radix(s.trim(), 16).ok())
        .unwrap_or(0)
}

/// Interfaces of the first configuration, alternate setting 0, from the raw `descriptors` file
/// (device descriptor, then configuration descriptors). The kernel reads them before a device is
/// authorized, so a device kept out can still be judged by what it says it is.
pub fn parse_interfaces(raw: &[u8]) -> Vec<Interface> {
    let mut out = vec![];
    let mut i = 0usize;
    let mut configs = 0;
    while i + 2 <= raw.len() {
        let len = raw[i] as usize;
        let kind = raw[i + 1];
        if len < 2 || i + len > raw.len() {
            break;
        }
        match kind {
            0x02 => {
                configs += 1;
                if configs > 1 {
                    break;
                }
            }
            0x04 if len >= 9 => {
                let alt = raw[i + 3];
                if alt == 0 {
                    out.push(Interface {
                        number: raw[i + 2],
                        class: raw[i + 5],
                        subclass: raw[i + 6],
                        protocol: raw[i + 7],
                        authorized: None,
                    });
                }
            }
            _ => {}
        }
        i += len;
    }
    out
}

/// The interface folders of a device (`1-2:1.0`), with their interface numbers.
fn interface_dirs(fs: &dyn Fs, root: &str, key: &str) -> Vec<(String, u8)> {
    let prefix = format!("{key}:");
    fs.entries(root)
        .into_iter()
        .filter(|e| e.starts_with(&prefix))
        .map(|e| {
            let n = hex_u8(text(fs, &format!("{root}/{e}/bInterfaceNumber")));
            (e, n)
        })
        .collect()
}

/// USB devices present (root hubs left out).
pub fn devices(fs: &dyn Fs, root: &str) -> Vec<(String, UsbDevice)> {
    let mut out = vec![];
    for name in fs.entries(root) {
        if name.contains(':') || name.starts_with("usb") {
            continue;
        }
        let at = |f: &str| text(fs, &format!("{root}/{name}/{f}"));
        let (Some(v), Some(p)) = (at("idVendor"), at("idProduct")) else {
            continue;
        };
        let mut interfaces = fs
            .read(&format!("{root}/{name}/descriptors"))
            .map(|raw| parse_interfaces(&raw))
            .unwrap_or_default();
        for (dir, n) in interface_dirs(fs, root, &name) {
            if let Some(i) = interfaces.iter_mut().find(|i| i.number == n) {
                i.authorized = text(fs, &format!("{root}/{dir}/authorized")).map(|a| a == "1");
            }
        }
        out.push((
            name.clone(),
            UsbDevice {
                vendor_id: v.to_ascii_lowercase(),
                product_id: p.to_ascii_lowercase(),
                class: hex_u8(at("bDeviceClass")),
                manufacturer: at("manufacturer"),
                product: at("product"),
                serial: at("serial"),
                interfaces,
                port: Some(name.clone()),
                state: None,
                rule: None,
            },
        ));
    }
    out
}

/// The udev rule that marks USB disks read-only (`None` when no device needs it). Lines in the
/// order of `decide`: exceptions, then ID rules from the most specific (allow first on a tie),
/// then `storage: read_only` for the rest.
pub fn udev_rule(s: &Setting, exceptions: &[Exception], blockdev: &str) -> Option<String> {
    let mut rules: Vec<&core::Rule> = s
        .rules
        .iter()
        .filter(|r| {
            r.action != RuleAction::Unknown && r.until.is_none_or(|u| u > chrono::Utc::now())
        })
        .collect();
    rules.sort_by_key(|r| {
        (
            std::cmp::Reverse(r.matches.specificity()),
            r.action != RuleAction::Allow,
        )
    });
    let any_ro = s.storage == StorageAccess::ReadOnly
        || rules.iter().any(|r| r.action == RuleAction::ReadOnly);
    if !any_ro {
        return None;
    }
    let attrs = |m: &core::DeviceMatch| {
        let mut a = format!(
            "ATTRS{{idVendor}}==\"{}\"",
            m.vendor_id.to_ascii_lowercase()
        );
        if let Some(p) = &m.product_id {
            a += &format!(", ATTRS{{idProduct}}==\"{}\"", p.to_ascii_lowercase());
        }
        if let Some(sn) = &m.serial {
            // check() allows printable characters only; quotes and backslashes can't close the
            // value early.
            let sn: String = sn.chars().filter(|c| *c != '"' && *c != '\\').collect();
            a += &format!(", ATTRS{{serial}}==\"{sn}\"");
        }
        a
    };
    let setro = format!("RUN+=\"{blockdev} --setro $devnode\"");
    let mut out = String::from(
        "# Written by MyDM (desktop.usb_control@1); removed when the setting goes.\n\
ACTION!=\"add|change\", GOTO=\"mydm_usb_end\"\n\
SUBSYSTEM!=\"block\", GOTO=\"mydm_usb_end\"\n\
SUBSYSTEMS==\"usb\", GOTO=\"mydm_usb_disk\"\n\
GOTO=\"mydm_usb_end\"\n\
LABEL=\"mydm_usb_disk\"\n",
    );
    for e in exceptions.iter().filter(|e| e.until > chrono::Utc::now()) {
        out += &format!("{}, GOTO=\"mydm_usb_end\"\n", attrs(&e.matches));
    }
    for r in rules {
        match r.action {
            RuleAction::ReadOnly => {
                out += &format!("{}, {setro}, GOTO=\"mydm_usb_end\"\n", attrs(&r.matches))
            }
            _ => out += &format!("{}, GOTO=\"mydm_usb_end\"\n", attrs(&r.matches)),
        }
    }
    if s.storage == StorageAccess::ReadOnly {
        out += &format!("{setro}\n");
    }
    out += "LABEL=\"mydm_usb_end\"\n";
    Some(out)
}

/// Linux: sysfs and kernel USB authorization.
pub struct LinuxBus {
    pub fs: std::sync::Arc<dyn Fs>,
    pub root: String,
    /// How long to wait for a device's interfaces after authorizing it.
    pub interface_wait_ms: u64,
}

impl LinuxBus {
    pub fn new() -> Self {
        LinuxBus {
            fs: std::sync::Arc::new(RealFs),
            root: DEVICES.into(),
            interface_wait_ms: 2_000,
        }
    }
    fn hubs(&self) -> Vec<String> {
        self.fs
            .entries(&self.root)
            .into_iter()
            .filter(|e| e.starts_with("usb") && !e.contains(':'))
            .collect()
    }
    fn attr(&self, key: &str, name: &str) -> String {
        format!("{}/{key}/{name}", self.root)
    }
}

impl Default for LinuxBus {
    fn default() -> Self {
        Self::new()
    }
}

fn obj(undo: &mut Value) -> &mut Map<String, Value> {
    if !undo.is_object() {
        *undo = json!({});
    }
    undo.as_object_mut().expect("object")
}

fn add_to(undo: &mut Value, list: &str, item: &str) {
    let o = obj(undo);
    let a = o.entry(list).or_insert_with(|| json!([]));
    if let Some(a) = a.as_array_mut() {
        if !a.iter().any(|x| x == item) {
            a.push(json!(item));
        }
    }
}

fn take_from(undo: &mut Value, list: &str, item: &str) {
    if let Some(a) = obj(undo).get_mut(list).and_then(Value::as_array_mut) {
        a.retain(|x| x != item);
    }
}

fn blockdev(sys: &dyn Sys) -> &'static str {
    if sys.exists(Path::new("/usr/sbin/blockdev")) || !sys.exists(Path::new("/sbin/blockdev")) {
        "/usr/sbin/blockdev"
    } else {
        "/sbin/blockdev"
    }
}

impl Bus for LinuxBus {
    fn present(&self, _sys: &dyn Sys) -> Vec<(String, UsbDevice)> {
        devices(self.fs.as_ref(), &self.root)
    }

    fn prepare(
        &self,
        sys: &dyn Sys,
        s: &Setting,
        exceptions: &[Exception],
        undo: &mut Value,
    ) -> Prep {
        let hubs = self.hubs();
        if hubs.is_empty() {
            return Prep::Unsupported("this system has no USB bus in /sys".into());
        }
        // New devices wait for the agent (it authorizes them, or the interfaces it allows).
        for hub in &hubs {
            for name in ["authorized_default", "interface_authorized_default"] {
                let path = self.attr(hub, name);
                let Some(cur) = text(self.fs.as_ref(), &path) else {
                    continue;
                };
                let o = obj(undo);
                let before = o.entry("defaults").or_insert_with(|| json!({}));
                let k = format!("{hub}/{name}");
                if before.get(&k).is_none() {
                    before[k] = json!(cur);
                }
                if cur != "0" {
                    if let Err(e) = self.fs.write(&path, "0") {
                        return Prep::Failed(format!("{path}: {e}"));
                    }
                }
            }
        }
        // Read-only USB disks.
        let rule = udev_rule(s, exceptions, blockdev(sys));
        let path = Path::new(UDEV_RULE);
        let now = sys.read_string(path).ok().flatten();
        if now.as_deref() != rule.as_deref() {
            let r = match &rule {
                Some(r) => sys.write(path, r.as_bytes(), 0o644),
                None => sys.remove(path),
            };
            if let Err(e) = r {
                return Prep::Failed(format!("{UDEV_RULE}: {e}"));
            }
            obj(undo).insert("udev".into(), json!(rule.is_some()));
            let _ = sys.run("udevadm", &["control", "--reload"]);
        }
        Prep::Ready("enforced by the kernel's USB authorization".into())
    }

    fn enforce(
        &self,
        _sys: &dyn Sys,
        key: &str,
        _device: &UsbDevice,
        d: &Decision,
        undo: &mut Value,
    ) -> Result<&'static str, String> {
        let dev_auth = self.attr(key, "authorized");
        let any = d.interfaces.iter().any(|(_, a)| *a);
        let fs = self.fs.as_ref();
        if !any {
            if text(fs, &dev_auth).as_deref() != Some("0") {
                fs.write(&dev_auth, "0")
                    .map_err(|e| format!("{dev_auth}: {e}"))?;
            }
            add_to(undo, "devices_off", key);
            return Ok("usb_authorized");
        }
        if text(fs, &dev_auth).as_deref() != Some("1") {
            fs.write(&dev_auth, "1")
                .map_err(|e| format!("{dev_auth}: {e}"))?;
        }
        take_from(undo, "devices_off", key);
        // The kernel makes the interfaces once the device is configured.
        let want = d.interfaces.len();
        let mut waited = 0;
        let mut dirs = interface_dirs(fs, &self.root, key);
        while dirs.len() < want && waited < self.interface_wait_ms {
            std::thread::sleep(std::time::Duration::from_millis(50));
            waited += 50;
            dirs = interface_dirs(fs, &self.root, key);
        }
        for (dir, n) in dirs {
            let allow = d
                .interfaces
                .iter()
                .find(|(m, _)| *m == n)
                .map(|(_, a)| *a)
                .unwrap_or(false);
            let path = format!("{}/{dir}/authorized", self.root);
            let v = if allow { "1" } else { "0" };
            if text(fs, &path).as_deref() != Some(v) {
                fs.write(&path, v).map_err(|e| format!("{path}: {e}"))?;
                if allow {
                    probe(fs, &self.root, &dir);
                }
            }
            if allow {
                take_from(undo, "interfaces_off", &dir);
            } else {
                add_to(undo, "interfaces_off", &dir);
            }
        }
        Ok(if d.read_only {
            "udev_read_only"
        } else {
            "usb_authorized"
        })
    }

    fn release(&self, sys: &dyn Sys, undo: &mut Value) -> Result<(), String> {
        let mut errors = vec![];
        let o = obj(undo).clone();
        if let Some(d) = o.get("defaults").and_then(Value::as_object) {
            for (k, v) in d {
                let path = format!("{}/{k}", self.root);
                if let Some(v) = v.as_str() {
                    if self.fs.read(&path).is_some() {
                        if let Err(e) = self.fs.write(&path, v) {
                            errors.push(format!("{path}: {e}"));
                        }
                    }
                }
            }
        }
        for list in ["interfaces_off", "devices_off"] {
            for k in o.get(list).and_then(Value::as_array).into_iter().flatten() {
                let Some(k) = k.as_str() else { continue };
                let path = self.attr(k, "authorized");
                if self.fs.read(&path).is_some() {
                    if let Err(e) = self.fs.write(&path, "1") {
                        errors.push(format!("{path}: {e}"));
                    } else if k.contains(':') {
                        probe(self.fs.as_ref(), &self.root, k);
                    }
                }
            }
        }
        // Devices that came while the ports waited for the agent (it was stopped with
        // `fail_closed`, or between its rounds) are let in too, as a port without the agent would.
        let opened = o
            .get("defaults")
            .and_then(Value::as_object)
            .is_some_and(|d| {
                d.iter()
                    .any(|(k, v)| k.ends_with("/authorized_default") && v.as_str() != Some("0"))
            });
        if opened {
            let fs = self.fs.as_ref();
            let mut keys = fs.entries(&self.root);
            // Devices before their interfaces: an interface exists only once its device is in.
            keys.sort_by_key(|k| k.contains(':'));
            for k in keys {
                let path = self.attr(&k, "authorized");
                if text(fs, &path).as_deref() == Some("0")
                    && fs.write(&path, "1").is_ok()
                    && k.contains(':')
                {
                    probe(fs, &self.root, &k);
                }
            }
        }
        if o.get("udev").is_some() {
            match sys.remove(Path::new(UDEV_RULE)) {
                Ok(()) => {
                    let _ = sys.run("udevadm", &["control", "--reload"]);
                }
                Err(e) => errors.push(format!("{UDEV_RULE}: {e}")),
            }
        }
        if errors.is_empty() {
            *undo = Value::Null;
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn active_user(&self, sys: &dyn Sys) -> Option<(String, String)> {
        let o = sys
            .run(
                "loginctl",
                &["show-seat", "seat0", "-p", "ActiveSession", "--value"],
            )
            .ok()?;
        let session = o.stdout.trim().to_string();
        if o.code != 0 || session.is_empty() {
            return None;
        }
        let o = sys
            .run(
                "loginctl",
                &[
                    "show-session",
                    &session,
                    "-p",
                    "User",
                    "-p",
                    "Name",
                    "--value",
                ],
            )
            .ok()?;
        let mut lines = o.stdout.lines();
        let uid = lines.next()?.trim().to_string();
        let name = lines.next()?.trim().to_string();
        (!uid.is_empty() && !name.is_empty()).then(|| (format!("uid:{uid}"), name))
    }
}

/// Ask the kernel to bind a driver to an interface just authorized: authorizing an interface
/// doesn't probe it by itself (Documentation/usb/authorization.rst). `root` is
/// `/sys/bus/usb/devices`, whose bus folder has `drivers_probe`.
fn probe(fs: &dyn Fs, root: &str, interface: &str) {
    if let Some(bus) = root.strip_suffix("/devices") {
        let _ = fs.write(&format!("{bus}/drivers_probe"), interface);
    }
}

/// Every root hub lets new devices in again (the agent stopped; contract §59.3).
pub fn open_defaults(fs: &dyn Fs, root: &str) {
    for hub in fs
        .entries(root)
        .into_iter()
        .filter(|e| e.starts_with("usb") && !e.contains(':'))
    {
        for name in ["authorized_default", "interface_authorized_default"] {
            let path = format!("{root}/{hub}/{name}");
            if text(fs, &path).as_deref() == Some("0") {
                let _ = fs.write(&path, "1");
            }
        }
    }
}
