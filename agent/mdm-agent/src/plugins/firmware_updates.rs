// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `linux.firmware_updates@1`: install the firmware approved for the device's group through fwupd
//! (docs/design/linux-firmware-updates-fwupd.md).
//!
//! The device decides ([`mdm_core::fwupd::fit`]): only hardware with a fitting GUID, only from an
//! older version, or back from a version the admin named. Nothing is written without enough power,
//! nor where a drive opens by itself through the TPM and no passphrase or recovery key could open
//! it afterwards. Each file is tried once per approval; an attempt that was interrupted is reported
//! and never repeated by itself. Removing the setting turns fwupd's own sources on again and leaves
//! firmware as it is.

use super::{Applied, Plugin};
use crate::disk_encryption::discover_linux;
use crate::fwupd::{self, Attempt, Stage};
use crate::sys::Sys;
use mdm_core::disk_encryption::Unlock;
use mdm_core::fwupd::{chosen, fit, target, Action, Device, Fit, Item, Setting, TYPE_NAME};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::Path;

pub struct FirmwareUpdates;

/// An approved firmware with what the agent added for this round.
struct Entry {
    item: Item,
    /// An optional one somebody asked for in the App Store.
    requested: bool,
    file: Option<String>,
}

fn entries(value: &Value) -> Vec<Entry> {
    value["firmware"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| {
            let item: Item = serde_json::from_value(v.clone()).ok()?;
            let sha = item.sha256.len() == 64 && item.sha256.bytes().all(|b| b.is_ascii_hexdigit());
            sha.then(|| Entry {
                item,
                requested: v["requested"].as_bool() == Some(true),
                file: v["local_path"].as_str().map(str::to_string),
            })
        })
        .collect()
}

/// What to install now: a requested optional firmware counts as approved to install.
fn to_install(list: &[Entry], devices: &[Device]) -> Vec<usize> {
    let items: Vec<Item> = list
        .iter()
        .map(|e| {
            let mut i = e.item.clone();
            if e.requested && i.action == Action::Optional {
                i.action = Action::Install;
            }
            i
        })
        .collect();
    chosen(&items, devices)
}

/// Optional firmware that fits this PC, for the App Store.
pub fn offers(value: &Value, devices: &[Device]) -> Vec<(Item, String)> {
    entries(value)
        .into_iter()
        .filter(|e| e.item.action == Action::Optional)
        .filter_map(|e| {
            let from = target(&e.item, devices)?.1;
            Some((e.item, from))
        })
        .collect()
}

/// The files to download: only firmware that is about to be installed on this PC.
pub fn wanted_files(value: &Value) -> Vec<(String, String)> {
    let Some(devices) = fwupd::last_read() else {
        return vec![];
    };
    let list = entries(value);
    to_install(&list, &devices)
        .into_iter()
        .map(|n| {
            let sha = list[n].item.sha256.to_ascii_lowercase();
            (sha.clone(), format!("{sha}.cab"))
        })
        .collect()
}

/// Point each firmware at its cached file (`local_path`, agent-side only).
pub fn attach(content_dir: &Path, value: &mut Value) {
    let list = value.get_mut("firmware").and_then(Value::as_array_mut);
    for v in list.into_iter().flatten() {
        let Some(o) = v.as_object_mut() else { continue };
        // Never one the server sent.
        o.remove("local_path");
        let sha = o.get("sha256").and_then(Value::as_str).unwrap_or_default();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let file = content_dir.join(format!("{}.cab", sha.to_ascii_lowercase()));
        if file.exists() {
            o.insert(
                "local_path".into(),
                Value::String(file.to_string_lossy().into_owned()),
            );
        }
    }
}

/// Whether new firmware on this device changes what a TPM checks at start: system firmware, the
/// Secure Boot lists and the TPM itself. A device that doesn't say how it is updated counts.
fn measured(d: &Device) -> bool {
    d.protocols.is_empty()
        || d.protocols.iter().any(|p| {
            p.starts_with("org.uefi.")
                || p.starts_with("org.trustedcomputinggroup.")
                || p.starts_with("com.intel.")
                || p.starts_with("com.amd.")
        })
}

/// Why this must wait before anything is written.
fn unsafe_now(sys: &dyn Sys, d: &Device, min_battery: u8) -> Option<String> {
    let on_battery = crate::schedule::linux_on_battery(sys) == Some(true);
    if on_battery && d.needs_power {
        return Some("needs the PC to be plugged in".into());
    }
    if on_battery {
        match fwupd::battery_percent(sys) {
            Some(p) if p >= min_battery => {}
            Some(p) => {
                return Some(format!(
                    "the battery is at {p}%, {min_battery}% or mains power is needed"
                ))
            }
            None => return Some("the battery's charge can't be read".into()),
        }
    }
    // The start-up image may be being written, and a restart must not hit a half-installed system.
    let busy = sys
        .run(
            "pgrep",
            &["-x", "apt|apt-get|dpkg|dnf|dnf5|yum|rpm|zypper|rpm-ostree"],
        )
        .is_ok_and(|o| o.code == 0 && !o.stdout.trim().is_empty());
    if busy {
        return Some("another installation is running".into());
    }
    if measured(d) && crate::disk_encryption::tpm_unlock_in_use(sys) {
        let volumes = discover_linux(sys);
        let by_tpm: Vec<_> = volumes
            .iter()
            .filter(|v| {
                v.unlock
                    .iter()
                    .any(|u| matches!(u, Unlock::Tpm | Unlock::TpmPin))
            })
            .collect();
        let openable = |u: &[Unlock]| {
            u.iter()
                .any(|u| matches!(u, Unlock::Passphrase | Unlock::RecoveryKey))
        };
        if by_tpm.is_empty() || !by_tpm.iter().all(|v| openable(&v.unlock)) {
            return Some(
                "an encrypted drive opens only through the TPM, which this firmware can change: add a passphrase or recovery key to it first".into(),
            );
        }
    }
    None
}

#[derive(Default)]
struct Tally {
    installed: usize,
    offered: usize,
    waiting: usize,
    restart: usize,
    unclear: usize,
    held: Vec<String>,
    errors: Vec<String>,
}

fn label(i: &Item) -> String {
    format!(
        "{} {}",
        i.name.as_deref().unwrap_or(&i.release_id),
        i.version
    )
}

impl Plugin for FirmwareUpdates {
    fn name(&self) -> &'static str {
        TYPE_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        (!fwupd::installed(sys)).then(|| "fwupd is not installed on this device".into())
    }

    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let setting: Setting = match serde_json::from_value(value.clone()) {
            Ok(s) => s,
            Err(e) => {
                return Applied::failed(format!("the setting can't be read: {e}"), prev.cloned())
            }
        };
        let mut t = Tally::default();
        let mut changed = false;
        let mut off: Vec<String> = prev
            .and_then(|p| p["remotes"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str().map(str::to_string))
            .collect();
        if setting.only_approved {
            match fwupd::enabled_remotes(sys) {
                Ok(on) => {
                    for id in on {
                        match fwupd::set_remote(sys, &id, false) {
                            Ok(()) => {
                                changed = true;
                                if !off.contains(&id) {
                                    off.push(id);
                                }
                            }
                            Err(e) => t.errors.push(format!("source {id} stays on: {e}")),
                        }
                    }
                }
                Err(e) => t.errors.push(format!("fwupd's sources can't be read: {e}")),
            }
        } else {
            changed |= !off.is_empty();
            off.retain(|id| match fwupd::set_remote(sys, id, true) {
                Ok(()) => false,
                Err(e) => {
                    t.errors.push(format!("source {id} stays off: {e}"));
                    true
                }
            });
        }
        let record = Some(json!({ "remotes": off }));

        let list = entries(value);
        if !list.is_empty() {
            match fwupd::read(sys) {
                Ok(devices) => install_all(sys, &setting, &list, devices, &mut t),
                Err(e) => t.errors.push(format!("fwupd doesn't answer: {e}")),
            }
        }

        let mut parts = vec![];
        let mut count = |n: usize, what: &str| {
            if n > 0 {
                parts.push(format!("{n} {what}"));
            }
        };
        count(t.installed, "installed");
        count(t.waiting, "waiting for download");
        count(t.restart, "waiting for a restart");
        count(t.offered, "offered to users");
        count(
            t.unclear,
            "left alone: the installed version can't be compared, or fwupd can't update the device",
        );
        parts.extend(t.held.iter().cloned());
        parts.extend(t.errors.iter().cloned());
        let state = if !t.errors.is_empty() {
            SettingState::Failed
        } else if t.waiting + t.restart + t.held.len() > 0 {
            SettingState::Pending
        } else if changed || t.installed > 0 {
            SettingState::Applied
        } else {
            SettingState::Compliant
        };
        Applied {
            state,
            detail: (!parts.is_empty()).then(|| parts.join("; ")),
            record,
        }
    }

    /// fwupd's sources that were on come back; firmware stays.
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let mut errors = vec![];
        for id in record["remotes"].as_array().into_iter().flatten() {
            if let Some(id) = id.as_str() {
                if let Err(e) = fwupd::set_remote(sys, id, true) {
                    errors.push(format!("source {id} stays off: {e}"));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

fn install_all(
    sys: &dyn Sys,
    setting: &Setting,
    list: &[Entry],
    mut devices: Vec<Device>,
    t: &mut Tally,
) {
    let mut book = fwupd::load(sys);
    let before = book.clone();
    let boot = sys.boot_time();
    // What an earlier attempt came to. Entries of approvals that are gone are forgotten, except
    // what still waits for its restart.
    book.retain(|k, a| {
        (a.stage == Stage::Restart && a.boot == boot)
            || list.iter().any(|e| e.item.attempt_key() == *k)
    });
    for e in list {
        let Some(a) = book.get_mut(&e.item.attempt_key()) else {
            continue;
        };
        if target(&e.item, &devices).is_none() {
            // It runs now, or the device isn't there at the moment.
            let runs = devices
                .iter()
                .any(|d| fit(&e.item, d, &devices) == Fit::Nothing);
            if runs && a.stage != Stage::Done {
                a.stage = Stage::Done;
                a.error = None;
                t.installed += 1;
            }
            continue;
        }
        match a.stage {
            Stage::Writing => {
                a.stage = Stage::Failed;
                a.error = Some("was interrupted and is not repeated by itself".into());
            }
            Stage::Restart if a.boot != boot => {
                a.stage = Stage::Failed;
                a.error = Some(
                    target(&e.item, &devices)
                        .and_then(|(d, _)| fwupd::last_error(d))
                        .unwrap_or_else(|| "the old version still runs after the restart".into()),
                );
            }
            // Installed once and older again: a part was swapped, or someone went back by hand.
            Stage::Done => {
                a.stage = Stage::Failed;
                a.error = Some("was installed, but an older version runs again".into());
            }
            _ => {}
        }
    }

    for e in list {
        if e.item.action == Action::Optional && !e.requested && target(&e.item, &devices).is_some()
        {
            t.offered += 1;
        }
        t.unclear += usize::from(
            devices
                .iter()
                .any(|d| fit(&e.item, d, &devices) == Fit::Unclear),
        );
    }

    for n in to_install(list, &devices) {
        let e = &list[n];
        let (key, name) = (e.item.attempt_key(), label(&e.item));
        let mut one = e.item.clone();
        if one.action == Action::Optional {
            one.action = Action::Install;
        }
        // A file before this one may have brought the device up to date.
        let Some((device, from)) = target(&one, &devices).map(|(d, f)| (d.clone(), f)) else {
            continue;
        };
        match book.get(&key).map(|a| (a.stage, a.error.clone())) {
            Some((Stage::Failed, why)) => {
                t.errors.push(format!(
                    "{name}: {}; approve it again to try once more",
                    why.unwrap_or_else(|| "failed".into())
                ));
                continue;
            }
            Some((Stage::Restart, _)) => {
                t.restart += 1;
                continue;
            }
            _ => {}
        }
        if fwupd::accepts_unsigned(sys) {
            t.errors.push(
                "fwupd accepts unsigned firmware here (OnlyTrusted=false): nothing is installed"
                    .into(),
            );
            break;
        }
        // fwupd takes one update per device and start.
        if fwupd::restart_waits_in(&book, boot) && device.needs_restart {
            t.restart += 1;
            continue;
        }
        let Some(file) = &e.file else {
            t.waiting += 1;
            continue;
        };
        if let Some(why) = unsafe_now(sys, &device, setting.min_battery_percent) {
            t.held.push(format!("{name}: {why}"));
            continue;
        }
        if let Some(why) =
            crate::install_plan::held(mdm_core::install_plan::Kind::Firmware, &e.item.release_id)
        {
            t.held.push(format!("{name}: {why}"));
            continue;
        }
        if !e.requested {
            let d = crate::schedule::check(
                mdm_core::update_schedule::Kind::Driver,
                &e.item.release_id,
                false,
            );
            if !d.goes() {
                t.held.push(format!(
                    "{name}: {}",
                    d.detail()
                        .unwrap_or_else(|| "held by the update schedule".into())
                ));
                continue;
            }
        }
        // Written down first: a crash from here on is never repeated by itself.
        book.insert(
            key.clone(),
            Attempt {
                stage: Stage::Writing,
                name: name.clone(),
                from,
                to: e.item.version.clone(),
                boot,
                error: None,
            },
        );
        if let Err(why) = fwupd::save(sys, &book) {
            t.errors.push(format!("{name}: {why}"));
            break;
        }
        if measured(&device) && crate::disk_encryption::tpm_unlock_in_use(sys) {
            // Told before anything is written; nobody may be signed in, so a failure is fine.
            let text = format!(
                "New firmware is being installed: {name}. At the next start this device may ask for the passphrase or recovery key of its encrypted drive.\n"
            );
            let _ = sys.run_input("wall", &[], text.as_bytes());
        }
        let _turn = crate::progress::turn(&format!("firmware:{}", e.item.release_id));
        crate::progress::started();
        let result = fwupd::install(sys, file, e.item.action == Action::Downgrade);
        if let Ok(now) = fwupd::read(sys) {
            devices = now;
        }
        let Some(a) = book.get_mut(&key) else {
            continue;
        };
        match result {
            Err(why) => {
                a.stage = Stage::Failed;
                a.error = Some(why.clone());
                t.errors.push(format!("{name}: {why}"));
            }
            Ok(()) if target(&one, &devices).is_none() => {
                a.stage = Stage::Done;
                t.installed += 1;
            }
            Ok(()) => {
                a.stage = Stage::Restart;
                t.restart += 1;
            }
        }
        if let Err(why) = fwupd::save(sys, &book) {
            t.errors.push(why);
        }
    }
    if book != before {
        if let Err(why) = fwupd::save(sys, &book) {
            t.errors.push(why);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const G: &str = "2082b5e0-7a64-478a-b1b2-e3404fab6dad";
    const FILE: &str = "/cache/dock.cab";

    fn devices(version: &str, protocol: &str) -> String {
        json!({"Devices": [{"Name": "Dock", "Guid": [G], "Version": version,
            "VersionFormat": "triplet", "Flags": ["updatable", "require-ac"],
            "Protocols": [protocol]}]})
        .to_string()
    }

    /// A PC with a dock on 1.2.3 and one fwupd source on.
    fn pc() -> FakeSys {
        let s = FakeSys::new(Platform::Linux);
        s.put("/usr/bin/fwupdmgr", "");
        s.answer(
            "fwupdmgr get-devices",
            0,
            &devices("1.2.3", "com.dell.dock"),
        );
        s.answer(
            "fwupdmgr get-remotes",
            0,
            &json!({"Remotes": [
                {"Id": "lvfs", "Kind": "download", "Enabled": "true"},
                {"Id": "vendor", "Kind": "local", "Enabled": "true"},
                {"Id": "lvfs-testing", "Kind": "download", "Enabled": "false"}]})
            .to_string(),
        );
        s
    }

    fn value(version: &str, action: &str, file: bool) -> Value {
        let mut f = json!({"release_id": "dock-1", "name": "Dock", "guids": [G],
            "version": version, "version_format": "triplet", "action": action,
            "approval": "a1", "sha256": "ab".repeat(32), "size": 10});
        if file {
            f["local_path"] = json!(FILE);
        }
        json!({"firmware": [f]})
    }

    fn go(s: &FakeSys, v: &Value, prev: Option<&Value>) -> Applied {
        let _l = fwupd::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        FirmwareUpdates.apply(s, "default", v, prev)
    }

    fn installs(s: &FakeSys) -> usize {
        s.ran()
            .iter()
            .filter(|c| c.starts_with("fwupdmgr local-install"))
            .count()
    }

    #[test]
    fn installs_once_and_turns_fwupds_sources_off_and_on_again() {
        let s = pc();
        s.on("fwupdmgr local-install", |s| {
            s.answer(
                "fwupdmgr get-devices",
                0,
                &devices("1.2.4", "com.dell.dock"),
            );
        });
        let v = value("1.2.4", "install", true);
        let a = go(&s, &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let line = s
            .ran()
            .into_iter()
            .find(|c| c.starts_with("fwupdmgr local-install"))
            .unwrap();
        assert_eq!(
            line,
            format!("fwupdmgr local-install {FILE} --no-reboot-check --assume-yes")
        );
        assert!(s
            .ran()
            .contains(&"fwupdmgr disable-remote lvfs --json".into()));
        assert!(!s.ran().iter().any(|c| c.contains("remote vendor")));
        let rec = a.record.unwrap();
        assert_eq!(rec, json!({"remotes": ["lvfs"]}));
        go(&s, &v, Some(&rec));
        assert_eq!(installs(&s), 1);
        FirmwareUpdates.remove(&s, &rec).unwrap();
        assert!(s
            .ran()
            .contains(&"fwupdmgr enable-remote lvfs --json".into()));
    }

    #[test]
    fn going_back_tells_fwupd_so() {
        let s = pc();
        s.answer(
            "fwupdmgr get-devices",
            0,
            &devices("1.2.4", "com.dell.dock"),
        );
        s.on("fwupdmgr local-install", |s| {
            s.answer(
                "fwupdmgr get-devices",
                0,
                &devices("1.2.2", "com.dell.dock"),
            );
        });
        let mut v = value("1.2.2", "downgrade", true);
        v["firmware"][0]["from_versions"] = json!(["1.2.4"]);
        let a = go(&s, &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(s.ran().contains(&format!(
            "fwupdmgr local-install {FILE} --no-reboot-check --assume-yes --allow-older"
        )));
    }

    #[test]
    fn a_restart_decides_between_done_and_failed() {
        for (after, want) in [
            ("1.2.4", SettingState::Applied),
            ("1.2.3", SettingState::Failed),
        ] {
            let s = pc();
            let v = value("1.2.4", "install", true);
            let a = go(&s, &v, None);
            assert_eq!(a.state, SettingState::Pending, "{:?}", a.detail);
            assert!(fwupd::restart_waits(&s));
            let a = go(&s, &v, a.record.as_ref());
            assert_eq!(a.state, SettingState::Pending);
            *s.boot.lock().unwrap() = Some(2_000);
            s.answer("fwupdmgr get-devices", 0, &devices(after, "com.dell.dock"));
            let a = go(&s, &v, a.record.as_ref());
            assert_eq!(a.state, want, "{:?}", a.detail);
            assert!(!fwupd::restart_waits(&s));
            assert_eq!(installs(&s), 1, "never twice");
        }
    }

    #[test]
    fn a_failure_is_tried_again_only_after_a_new_approval() {
        let s = pc();
        s.answer("fwupdmgr local-install", 1, "signature refused\n");
        let mut v = value("1.2.4", "install", true);
        for _ in 0..2 {
            let a = go(&s, &v, None);
            assert_eq!(a.state, SettingState::Failed);
            assert!(a.detail.unwrap().contains("signature refused"));
        }
        assert_eq!(installs(&s), 1);
        v["firmware"][0]["approval"] = json!("a2");
        go(&s, &v, None);
        assert_eq!(installs(&s), 2);
    }

    #[test]
    fn an_interrupted_attempt_is_reported_and_not_repeated() {
        let s = pc();
        let v = value("1.2.4", "install", true);
        // The agent died while fwupd was writing.
        let item: Item = serde_json::from_value(v["firmware"][0].clone()).unwrap();
        let mut b = fwupd::Book::new();
        b.insert(
            item.attempt_key(),
            Attempt {
                stage: Stage::Writing,
                name: "Dock".into(),
                from: "1.2.3".into(),
                to: "1.2.4".into(),
                boot: Some(1_000),
                error: None,
            },
        );
        fwupd::save(&s, &b).unwrap();
        let a = go(&s, &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("interrupted"));
        assert_eq!(installs(&s), 0);
    }

    #[test]
    fn nothing_is_written_when_it_isnt_safe() {
        let v = value("1.2.4", "install", true);
        let held = |s: &FakeSys, word: &str, state: SettingState| {
            let a = go(s, &v, None);
            assert_eq!(a.state, state, "{:?}", a.detail);
            assert!(a.detail.clone().unwrap().contains(word), "{:?}", a.detail);
            assert_eq!(installs(s), 0);
        };
        let s = pc();
        s.put("/sys/class/power_supply/BAT0/type", "Battery\n");
        s.put("/sys/class/power_supply/BAT0/status", "Discharging\n");
        s.put("/sys/class/power_supply/BAT0/capacity", "90\n");
        held(&s, "plugged in", SettingState::Pending);

        let s = pc();
        s.put("/etc/fwupd/fwupd.conf", "[fwupd]\nOnlyTrusted = false\n");
        held(&s, "OnlyTrusted", SettingState::Failed);

        let s = pc();
        s.answer("pgrep", 0, "4711\n");
        held(&s, "another installation", SettingState::Pending);
    }

    #[test]
    fn a_drive_only_the_tpm_opens_holds_system_firmware() {
        let slots = |more: &str| {
            format!(
                r#"{{"tokens": {{"0": {{"type": "systemd-tpm2", "keyslots": ["1"]}}}},
                    "keyslots": {{"1": {{}}{more}}}}}"#
            )
        };
        for (more, protocol, want) in [
            ("", "org.uefi.capsule", 0),
            (r#", "0": {}"#, "org.uefi.capsule", 1),
            ("", "com.dell.dock", 1),
        ] {
            let s = pc();
            s.answer("fwupdmgr get-devices", 0, &devices("1.2.3", protocol));
            s.put("/etc/crypttab", "root UUID=1 none tpm2-device=auto\n");
            s.answer(
                "lsblk",
                0,
                r#"{"blockdevices": [{"name": "/dev/mapper/root", "type": "crypt", "mountpoint": "/",
                    "children": [{"name": "/dev/sda3", "type": "part", "fstype": "crypto_LUKS"}]}]}"#,
            );
            s.answer("cryptsetup luksDump", 0, &slots(more));
            let a = go(&s, &value("1.2.4", "install", true), None);
            assert_eq!(installs(&s), want, "{protocol} {:?}", a.detail);
            // The person is told first when the next start may ask for the passphrase.
            let told = s.ran().iter().any(|c| c.starts_with("wall"));
            assert_eq!(told, want == 1 && protocol == "org.uefi.capsule");
        }
    }

    #[test]
    fn optional_firmware_waits_to_be_asked_for() {
        let s = pc();
        let mut v = value("1.2.4", "optional", true);
        let a = go(&s, &v, None);
        assert!(a.detail.unwrap().contains("offered"));
        assert_eq!(installs(&s), 0);
        let list = fwupd::read(&s).unwrap();
        assert_eq!(offers(&v, &list)[0].1, "1.2.3");
        v["firmware"][0]["requested"] = json!(true);
        go(&s, &v, None);
        assert_eq!(installs(&s), 1);
    }

    #[test]
    fn fwupd_missing_or_silent_is_never_up_to_date() {
        let s = FakeSys::new(Platform::Linux);
        assert!(FirmwareUpdates.unavailable(&s).is_some());
        assert!(!fwupd::section(&s).unwrap().answered);
        let s = pc();
        s.answer("fwupdmgr get-devices", 1, "Failed to connect to daemon");
        let sec = fwupd::section(&s).unwrap();
        assert!(!sec.answered && sec.reason.unwrap().contains("daemon"));
        let a = go(&s, &value("1.2.4", "install", true), None);
        assert_eq!(a.state, SettingState::Failed);
    }
}
