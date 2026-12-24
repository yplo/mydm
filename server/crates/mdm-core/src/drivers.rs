// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Driver updates (PLAN.md, "Driver updates from Windows Update"; for Linux and FreeBSD
//! docs/design/driver-updates-on-every-platform.md): the hardware a device has, which drivers it
//! uses, and the rules the agent and the server share to decide whether an approved driver package
//! applies.
//!
//! Each platform keeps its own form of hardware ID (`PCI\VEN_8086&DEV_15BB` on Windows, the
//! kernel's modalias `pci:v00008086d000015BBsv…` on Linux, `pci:v00008086d000015BB` on FreeBSD);
//! rules are kept per platform and never match across them.
//!
//! Agents report present devices as the inventory section `pnp_devices`: each with its hardware
//! and compatible IDs and the driver in use. The server looks the hardware IDs up in the
//! Microsoft Update Catalog on staging; devices never contact Microsoft for drivers.
//!
//! Compatibility (owner rule, AGENTS.md rule 5): agents older than this section never send it,
//! and their devices count as "not reported", never as missing drivers. Every field except
//! `instance_id` is optional.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// The inventory section name.
pub const SECTION: &str = "pnp_devices";
/// Bounds per device.
pub const MAX_DEVICES: usize = 2_000;
pub const MAX_IDS: usize = 64;

/// The inventory section: present Plug and Play devices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct PnpDevices {
    #[serde(default)]
    pub devices: Vec<PnpDevice>,
}

/// One present device and the driver it uses.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct PnpDevice {
    /// Device instance ID (`PCI\VEN_8086&DEV_15BB&SUBSYS_...\3&11583659&0&FE`; on Linux the
    /// sysfs device name such as `pci/0000:00:02.0`, on FreeBSD the `pciconf` selector).
    pub instance_id: String,
    /// `pci` or `usb` on Linux and FreeBSD; absent on Windows, whose IDs carry their bus.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bus: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Setup class name (`Net`, `Display`, `Firmware`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// Most specific first, as Windows lists them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hardware_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compatible_ids: Vec<String>,
    /// Device problem code (`ConfigManagerErrorCode`; 0 = working, 28 = no driver).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<DriverInUse>,
}

/// The driver package a device uses.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DriverInUse {
    /// Published INF name in the driver store (`oem12.inf`, or the inbox INF name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `YYYY-MM-DD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// The device ID the driver was chosen for (`DEVPKEY_Device_MatchingDeviceId`): one of the
    /// device's hardware or compatible IDs. A generic class driver matches a compatible ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching_id: Option<String>,
    /// Where the driver came from; absent from agents up to 26.12.19.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<DriverOrigin>,
    /// Linux and FreeBSD: the kernel module bound to the device (`e1000e`, `i915`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Linux and FreeBSD: the package that installed the module file; `version` is then that
    /// package's version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

/// Where the driver in use came from. The signer doesn't tell: makers' own drivers and those on
/// Windows Update carry the same Microsoft hardware signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverOrigin {
    /// Part of Windows.
    Windows,
    WindowsUpdate,
    /// Installed by MyDM: from the Microsoft Update Catalog, or a driver package from a feed.
    Mydm,
    /// Linux and FreeBSD: part of the operating system (the distribution's kernel package, the
    /// base system). Added 21 Dec 2026; older readers take it as `Unknown`.
    Os,
    /// Anything else: the maker's installer, another program, the PC maker's image.
    Other,
    /// The PC can't tell (or a newer agent's value).
    #[serde(other)]
    Unknown,
}

/// The origin of a driver from its INF name and the folder the driver store says its package was
/// imported from. `Unknown` without a folder on record, or with one an upgrade of Windows carried
/// the package over from; `None` without a driver.
pub fn origin_of(inf: Option<&str>, source: Option<&str>) -> Option<DriverOrigin> {
    if !inf?.trim().to_ascii_lowercase().starts_with("oem") {
        return Some(DriverOrigin::Windows);
    }
    let dir = source
        .unwrap_or_default()
        .trim()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let dir = format!("{}\\", dir.trim_end_matches('\\'));
    if dir == "\\" {
        return Some(DriverOrigin::Unknown);
    }
    if dir.contains("\\softwaredistribution\\") {
        return Some(DriverOrigin::WindowsUpdate);
    }
    if dir.contains("\\programdata\\mydm\\") {
        return Some(DriverOrigin::Mydm);
    }
    let carried = ["\\driverstore\\", "\\windows.old\\", "\\$windows.~"];
    if carried.iter().any(|c| dir.contains(c)) {
        return Some(DriverOrigin::Unknown);
    }
    Some(DriverOrigin::Other)
}

/// Check and normalise a reported section: bounded, every device keyed, sorted by instance ID
/// (last one wins for a repeated ID).
pub fn parse(value: &serde_json::Value) -> Result<PnpDevices, String> {
    if !value.is_object() {
        return Err(format!("section `{SECTION}` must be a JSON object"));
    }
    let d: PnpDevices = serde_json::from_value(value.clone())
        .map_err(|e| format!("section `{SECTION}` is malformed: {e}"))?;
    if d.devices.len() > MAX_DEVICES {
        return Err(format!(
            "section `{SECTION}` has more than {MAX_DEVICES} devices"
        ));
    }
    let mut by_id = std::collections::BTreeMap::new();
    for mut x in d.devices {
        let id = x.instance_id.trim();
        if id.is_empty() || id.len() > 512 {
            return Err(format!(
                "section `{SECTION}`: every device needs an instance_id"
            ));
        }
        if x.hardware_ids.len() > MAX_IDS || x.compatible_ids.len() > MAX_IDS {
            return Err(format!(
                "section `{SECTION}`: more than {MAX_IDS} IDs on a device"
            ));
        }
        x.instance_id = id.to_string();
        by_id.insert(x.instance_id.clone(), x);
    }
    Ok(PnpDevices {
        devices: by_id.into_values().collect(),
    })
}

/// Normalise a hardware ID for comparison (Windows compares them without regard to case).
pub fn norm_id(id: &str) -> String {
    id.trim().to_ascii_uppercase()
}

/// Hardware IDs worth looking up for drivers: bus-enumerated hardware, not software devices,
/// root-enumerated legacy devices or volumes.
pub fn is_lookup_id(id: &str) -> bool {
    let id = norm_id(id);
    let Some((bus, _)) = id.split_once('\\') else {
        return false;
    };
    !id.is_empty()
        && !matches!(
            bus,
            "ROOT"
                | "SWD"
                | "SWC"
                | "HTREE"
                | "STORAGE"
                | "UMB"
                | "SW"
                | "DISPLAY"
                | "MONITOR"
                | "SCSI"
                | "COMPUTER"
                | "PRINTENUM"
                | "ACPI_HAL"
        )
}

/// Compare driver versions (`a.b.c.d`, numeric parts; missing parts count as 0).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let pa: Vec<&str> = a.trim().split('.').collect();
    let pb: Vec<&str> = b.trim().split('.').collect();
    for i in 0..pa.len().max(pb.len()) {
        let x = pa.get(i).copied().unwrap_or("0");
        let y = pb.get(i).copied().unwrap_or("0");
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            _ => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// How well a driver package fits a device: the position of the best of the package's IDs in
/// the device's list (hardware IDs first, then compatible IDs), lower is better; `None` when
/// none fits. This mirrors the first criterion of Windows' own driver ranking.
pub fn match_rank(device: &PnpDevice, package_ids: &[String]) -> Option<usize> {
    device
        .hardware_ids
        .iter()
        .chain(device.compatible_ids.iter())
        .position(|d| package_ids.iter().any(|p| id_matches(d, p)))
}

/// Whether a device's ID fits a package's ID. Windows IDs (they hold a backslash) are equal without
/// regard to case. Linux and FreeBSD IDs are matched as `modprobe` matches modaliases: the
/// package's ID is a shell pattern (`*`, `?`, `[…]`), here also without regard to case, since
/// packages write the hex digits either way.
pub fn id_matches(device_id: &str, package_id: &str) -> bool {
    let (d, p) = (norm_id(device_id), norm_id(package_id));
    if d.is_empty() || p.is_empty() {
        return false;
    }
    if d.contains('\\') {
        return d == p;
    }
    glob(p.as_bytes(), d.as_bytes())
}

/// `fnmatch` without flags, over ASCII: `*`, `?` and bracket sets with ranges and `!`/`^`.
fn glob(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        let step = match p.get(pi) {
            Some(b'*') => {
                star = Some((pi, si));
                pi += 1;
                continue;
            }
            Some(b'?') => Some(pi + 1),
            Some(b'[') => set(&p[pi..], s[si])
                .map(|(hit, len)| (hit, pi + len))
                .and_then(|(hit, next)| hit.then_some(next)),
            Some(&c) if c == s[si] => Some(pi + 1),
            _ => None,
        };
        match (step, star) {
            (Some(next), _) => {
                pi = next;
                si += 1;
            }
            (None, Some((sp, ss))) => {
                pi = sp + 1;
                si = ss + 1;
                star = Some((sp, ss + 1));
            }
            (None, None) => return false,
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// A bracket set at the start of `p`: whether `c` is in it, and its length. A `[` without its
/// `]` is no set (and then fits nothing, which is safer than a literal here).
fn set(p: &[u8], c: u8) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = matches!(p.get(i), Some(b'!' | b'^'));
    if negate {
        i += 1;
    }
    let mut hit = false;
    let mut first = true;
    while let Some(&x) = p.get(i) {
        if x == b']' && !first {
            return Some((hit != negate, i + 1));
        }
        first = false;
        if p.get(i + 1) == Some(&b'-') && p.get(i + 2).is_some_and(|&y| y != b']') {
            hit |= (x..=p[i + 2]).contains(&c);
            i += 3;
        } else {
            hit |= x == c;
            i += 1;
        }
    }
    None
}

/// Where the driver in use matched in the device's ID list (same order as [`match_rank`]), when
/// the agent reported it.
pub fn current_rank(device: &PnpDevice) -> Option<usize> {
    let m = norm_id(device.driver.as_ref()?.matching_id.as_deref()?);
    device
        .hardware_ids
        .iter()
        .chain(device.compatible_ids.iter())
        .position(|d| norm_id(d) == m)
}

/// Whether an approved package (`ids`, `version`) is an update for `device`, ranked as Windows
/// ranks drivers: it must fit; a package matching a more specific ID than the driver in use wins
/// whatever its version (a hardware maker's driver over a generic class driver such as Microsoft
/// Basic Display); one matching a less specific ID never does; at the same match, the newer
/// driver wins ([`newer`]: by date, not by version number). No driver, or one failing to load
/// (problem 28), always takes it. Equal or newer drivers in use mean "not applicable", never an
/// update and never a failure. `date` is the package's driver date (`YYYY-MM-DD`) when known.
///
/// A working driver that didn't come from Windows, Windows Update or MyDM is never replaced
/// (owner, 19 Dec 2026), whatever its date: see [`keeps_own_driver`].
pub fn is_update_for(
    device: &PnpDevice,
    ids: &[String],
    version: &str,
    date: Option<&str>,
) -> bool {
    !has_own_driver(device) && is_newer_for(device, ids, version, date)
}

/// Whether the package would be an update for `device`, if the driver in use didn't come from
/// somewhere other than Windows. For telling admins what is left alone, and why.
pub fn keeps_own_driver(
    device: &PnpDevice,
    ids: &[String],
    version: &str,
    date: Option<&str>,
) -> bool {
    has_own_driver(device) && is_newer_for(device, ids, version, date)
}

/// A driver that came from somewhere other than Windows, and works. One whose origin the PC can't
/// tell counts too: a missed update shows and does no harm, a replaced maker's driver does. An
/// older agent reports no origin at all, and replaces drivers by its own rules.
fn has_own_driver(device: &PnpDevice) -> bool {
    let origin = device.driver.as_ref().and_then(|d| d.origin);
    device.problem != Some(28)
        && matches!(origin, Some(DriverOrigin::Other | DriverOrigin::Unknown))
}

fn is_newer_for(device: &PnpDevice, ids: &[String], version: &str, date: Option<&str>) -> bool {
    let Some(rank) = match_rank(device, ids) else {
        return false;
    };
    if device.problem == Some(28) {
        return true;
    }
    let Some(v) = device.driver.as_ref().and_then(|d| d.version.as_deref()) else {
        return true;
    };
    match current_rank(device) {
        Some(cur) if rank < cur => true,
        Some(cur) if rank > cur => false,
        _ => {
            let used = device.driver.as_ref().and_then(|d| d.date.as_deref());
            newer((version, date), (v, used))
        }
    }
}

/// Whether driver `a` is newer than driver `b`, each a version and a date (`YYYY-MM-DD`). The
/// date decides (owner, 19 Dec 2026), as Windows ranks drivers: makers number the drivers on
/// their own site, those of PC makers and those on Windows Update differently (graphics drivers
/// above all), so a later driver can have the lower number. The same day is not newer. The version
/// counts in two cases only: the same version is the same driver, whatever the dates say (so a
/// catalog date that differs from the package's own never installs a driver again and again), and
/// where either date is missing or unreadable there is nothing else to go by.
pub fn newer(a: (&str, Option<&str>), b: (&str, Option<&str>)) -> bool {
    let day = |s: &str| chrono::NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").ok();
    let versions = compare_versions(a.0, b.0);
    if versions == Ordering::Equal {
        return false;
    }
    match (a.1.and_then(day), b.1.and_then(day)) {
        (Some(a), Some(b)) => a > b,
        _ => versions == Ordering::Greater,
    }
}

/// How a platform's packages number their versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageStyle {
    Deb,
    Rpm,
    /// FreeBSD `pkg`: `version[_revision][,epoch]`.
    Pkg,
}

/// Compare two package versions in a platform's own order.
pub fn compare_package_versions(style: PackageStyle, a: &str, b: &str) -> Ordering {
    use crate::linux_pkg::{compare, Style};
    match style {
        PackageStyle::Deb => compare(Style::Deb, a, b),
        PackageStyle::Rpm => compare(Style::Rpm, a, b),
        PackageStyle::Pkg => {
            // `1.2_3,1` read as epoch 1, version 1.2, revision 3, which Debian's order compares
            // as pkg(8) does for the versions drivers carry.
            let deb = |v: &str| {
                let (v, e) = v.trim().rsplit_once(',').unwrap_or((v.trim(), "0"));
                let (v, r) = v.rsplit_once('_').unwrap_or((v, "0"));
                format!("{e}:{v}-{r}")
            };
            compare(Style::Deb, &deb(a), &deb(b))
        }
    }
}

/// Linux and FreeBSD: whether installing driver package `package` at `version` (approved for
/// the hardware `patterns`) is an update for `device`. `installed` is the version of that
/// package the device has, if any. The same order as on Windows: it must fit the hardware, a
/// working driver from elsewhere is kept ([`keeps_own_package_driver`]), and then the package is
/// an update when it isn't installed yet or `version` is newer in the platform's order.
pub fn is_package_update_for(
    device: &PnpDevice,
    patterns: &[String],
    style: PackageStyle,
    version: &str,
    installed: Option<&str>,
) -> bool {
    !has_own_driver(device) && is_newer_package_for(device, patterns, style, version, installed)
}

/// Whether the package would be an update for `device` if its working driver hadn't come from
/// elsewhere (DKMS, akmod, a maker's installer): what the console shows as kept.
pub fn keeps_own_package_driver(
    device: &PnpDevice,
    patterns: &[String],
    style: PackageStyle,
    version: &str,
    installed: Option<&str>,
) -> bool {
    has_own_driver(device) && is_newer_package_for(device, patterns, style, version, installed)
}

fn is_newer_package_for(
    device: &PnpDevice,
    patterns: &[String],
    style: PackageStyle,
    version: &str,
    installed: Option<&str>,
) -> bool {
    match_rank(device, patterns).is_some()
        && installed
            .is_none_or(|i| compare_package_versions(style, version, i) == Ordering::Greater)
}

/// Whether two driver class names mean the same kind of driver. The Microsoft Update Catalog and
/// Windows name some classes differently (`Video` and `Display`, `Networking` and `Net`).
pub fn same_class(a: &str, b: &str) -> bool {
    fn key(s: &str) -> String {
        let s = s.trim().to_ascii_lowercase();
        match s.as_str() {
            "video" | "graphics" | "display adapters" => "display".into(),
            "networking" | "network" | "network adapters" => "net".into(),
            "sound" | "audio" => "media".into(),
            _ => s,
        }
    }
    key(a) == key(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(version: Option<&str>) -> PnpDevice {
        PnpDevice {
            instance_id: "PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086\\3&1&0&FE".into(),
            hardware_ids: vec![
                "PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086&REV_10".into(),
                "PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086".into(),
                "PCI\\VEN_8086&DEV_15BB".into(),
            ],
            compatible_ids: vec!["PCI\\CC_020000".into()],
            driver: version.map(|v| DriverInUse {
                version: Some(v.into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn rank_and_update() {
        let ids = vec!["pci\\ven_8086&dev_15bb".to_string()];
        assert_eq!(match_rank(&dev(None), &ids), Some(2));
        assert!(is_update_for(
            &dev(Some("12.19.2.66")),
            &ids,
            "12.19.2.68",
            None
        ));
        assert!(!is_update_for(
            &dev(Some("12.19.2.68")),
            &ids,
            "12.19.2.68",
            None
        ));
        assert!(!is_update_for(
            &dev(Some("12.19.3.0")),
            &ids,
            "12.19.2.68",
            None
        ));
        assert!(is_update_for(&dev(None), &ids, "1.0", None));
        assert!(!is_update_for(
            &dev(None),
            &["pci\\ven_8086&dev_0000".into()],
            "1.0",
            None
        ));
    }

    #[test]
    fn a_hardware_match_beats_a_generic_driver() {
        // Microsoft Basic Display (10.0) chosen through the class's compatible ID; the maker's
        // driver (9.17) matches a hardware ID: an update despite the lower version.
        let mut d = PnpDevice {
            instance_id: "PCI\\VEN_15AD&DEV_0405&SUBSYS_040515AD&REV_00\\3&1&0&78".into(),
            hardware_ids: vec![
                "PCI\\VEN_15AD&DEV_0405&SUBSYS_040515AD&REV_00".into(),
                "PCI\\VEN_15AD&DEV_0405&SUBSYS_040515AD".into(),
                "PCI\\VEN_15AD&DEV_0405".into(),
            ],
            compatible_ids: vec!["PCI\\CC_030000".into(), "PCI\\CC_0300".into()],
            driver: Some(DriverInUse {
                inf: Some("display.inf".into()),
                version: Some("10.0.26100.1".into()),
                matching_id: Some("PCI\\CC_0300".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let vmware = vec!["pci\\ven_15ad&dev_0405&subsys_040515ad".to_string()];
        assert!(is_update_for(&d, &vmware, "9.17.11.4", None));
        // Once the maker's driver is in use (matched the same ID), only a newer version is.
        d.driver = Some(DriverInUse {
            version: Some("9.17.11.4".into()),
            matching_id: Some("PCI\\VEN_15AD&DEV_0405&SUBSYS_040515AD".into()),
            ..Default::default()
        });
        assert!(!is_update_for(&d, &vmware, "9.17.11.4", None));
        assert!(is_update_for(&d, &vmware, "9.17.12.0", None));
        // A package for the generic ID never replaces the maker's driver.
        assert!(!is_update_for(&d, &["PCI\\CC_0300".into()], "99.0", None));
    }

    #[test]
    fn the_date_decides_not_the_version() {
        // A graphics driver from the maker's site, and Windows Update's with a higher number.
        let ids = vec!["PCI\\VEN_8086&DEV_15BB".to_string()];
        let mut d = dev(Some("31.0.24027.1012"));
        let used = |d: &mut PnpDevice, date: Option<&str>| {
            d.driver.as_mut().unwrap().date = date.map(Into::into)
        };
        used(&mut d, Some("2026-11-20"));
        let offered = |d: &PnpDevice, date| is_update_for(d, &ids, "32.0.11000.5", date);
        assert!(!offered(&d, Some("2026-06-03")));
        assert!(!offered(&d, Some("2026-11-20")), "the same day");
        assert!(offered(&d, Some("2026-12-01")));
        // Later with a lower version number: an update.
        assert!(is_update_for(&d, &ids, "31.0.1.1", Some("2026-12-01")));
        // The version in use is never installed again, whatever the catalog's date says.
        let same = "31.0.24027.1012";
        assert!(!is_update_for(&d, &ids, same, Some("2026-12-01")));
        // Without both dates only the version counts, as before.
        assert!(offered(&d, None));
        assert!(offered(&d, Some("soon")));
        used(&mut d, None);
        assert!(offered(&d, Some("2026-06-03")));
        // A device without a working driver takes it whatever its date.
        used(&mut d, Some("2026-11-20"));
        d.problem = Some(28);
        assert!(offered(&d, Some("2026-06-03")));
    }

    #[test]
    fn a_driver_from_elsewhere_is_never_replaced() {
        let ids = vec!["PCI\\VEN_8086&DEV_15BB".to_string()];
        let mut d = dev(Some("31.0.24027.1012"));
        let used = |d: &mut PnpDevice, o| {
            let x = d.driver.as_mut().unwrap();
            x.date = Some("2026-06-03".into());
            x.origin = o;
        };
        let later = Some("2026-12-01");
        for o in [
            None,
            Some(DriverOrigin::Windows),
            Some(DriverOrigin::WindowsUpdate),
            Some(DriverOrigin::Mydm),
        ] {
            used(&mut d, o);
            assert!(is_update_for(&d, &ids, "32.0.1.1", later), "{o:?}");
            assert!(!keeps_own_driver(&d, &ids, "32.0.1.1", later));
        }
        used(&mut d, Some(DriverOrigin::Unknown));
        assert!(!is_update_for(&d, &ids, "32.0.1.1", later));
        used(&mut d, Some(DriverOrigin::Other));
        assert!(!is_update_for(&d, &ids, "32.0.1.1", later));
        assert!(keeps_own_driver(&d, &ids, "32.0.1.1", later));
        // Not even by a package made for exactly this hardware.
        let exact = vec![d.hardware_ids[0].clone()];
        d.driver.as_mut().unwrap().matching_id = Some(ids[0].clone());
        assert!(!is_update_for(&d, &exact, "32.0.1.1", later));
        // Nothing to say about a driver that isn't newer.
        assert!(!keeps_own_driver(&d, &ids, "32.0.1.1", Some("2026-01-01")));
        // No working driver: there is nothing to keep.
        d.problem = Some(28);
        assert!(is_update_for(&d, &ids, "32.0.1.1", later));
        assert!(!keeps_own_driver(&d, &ids, "32.0.1.1", later));
    }

    #[test]
    fn origin_from_the_driver_store() {
        use DriverOrigin::*;
        let of = |dir| origin_of(Some("oem12.inf"), Some(dir));
        assert_eq!(origin_of(Some("display.inf"), None), Some(Windows));
        let wu = "C:\\WINDOWS\\SoftwareDistribution\\Download\\Install";
        assert_eq!(of(wu), Some(WindowsUpdate));
        let ours = "c:\\programdata\\mydm\\drivers\\11111111-aaaa-4bbb-8ccc-000000000001";
        assert_eq!(of(ours), Some(Mydm));
        for dir in [
            "C:\\NVIDIA\\DisplayDriver\\581.80\\Win11_Win10-DCH_64\\International\\Display.Driver",
            "C:\\Users\\someone\\AppData\\Local\\Temp\\ftdi-driver",
            "D:\\Drivers\\",
        ] {
            assert_eq!(of(dir), Some(Other), "{dir}");
        }
        for dir in [
            "",
            "C:\\Windows.old\\x",
            "C:\\$WINDOWS.~BT\\Drivers",
            "C:\\Windows\\System32\\DriverStore\\FileRepository\\x.inf_amd64_1",
        ] {
            assert_eq!(of(dir), Some(Unknown), "{dir}");
        }
        assert_eq!(origin_of(Some("oem12.inf"), None), Some(Unknown));
        assert_eq!(origin_of(None, Some(wu)), None);
        // A newer agent's value is read as unknown.
        let d: DriverInUse = serde_json::from_str(r#"{"origin":"moon"}"#).unwrap();
        assert_eq!(d.origin, Some(Unknown));
    }

    fn linux_dev(alias: &str, driver: Option<(&str, &str, DriverOrigin)>) -> PnpDevice {
        PnpDevice {
            instance_id: "pci/0000:01:00.0".into(),
            bus: Some("pci".into()),
            hardware_ids: vec![alias.into()],
            driver: driver.map(|(module, version, origin)| DriverInUse {
                module: Some(module.into()),
                package: Some("linux-image-6.8.0-50-generic".into()),
                version: Some(version.into()),
                origin: Some(origin),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn modalias_patterns_match_as_modprobe_does() {
        let alias = "pci:v000010DEd00001E84sv00001043sd00008700bc03sc00i00";
        let m = |p| id_matches(alias, p);
        assert!(m("pci:v000010DEd00001E84sv*sd*bc03sc*i*"));
        assert!(m("pci:v000010ded00001e84sv*sd*bc*sc*i*"), "case");
        assert!(m("pci:v000010DEd00001E8[0-9]sv*"));
        assert!(m("pci:v000010DEd00001E8?sv*"));
        assert!(!m("pci:v000010DEd00001E8[!4]sv*"));
        assert!(!m("pci:v000010DEd00001E85sv*"));
        assert!(
            !m("pci:v000010DEd00001E84"),
            "a pattern fits the whole alias"
        );
        assert!(!m("pci:v000010DEd00001E8[4sv*"), "no closing bracket");
        assert!(m("*"));
        assert!(!m(""));
        // FreeBSD's IDs are matched the same way; hand-linked drivers name them exactly.
        assert!(id_matches(
            "pci:v00008086d000015BB",
            "pci:v00008086d000015BB"
        ));
        // Windows IDs never as patterns: `*PNP0303` is a real ID there.
        assert!(id_matches("ACPI\\*PNP0303", "acpi\\*pnp0303"));
        assert!(!id_matches("ACPI\\PNP0303", "ACPI\\*"));
        // A pattern of one platform never fits another's ID.
        assert!(!id_matches("PCI\\VEN_10DE&DEV_1E84", "pci:v000010DE*"));
    }

    #[test]
    fn linux_driver_packages() {
        use DriverOrigin::*;
        let alias = "pci:v000010DEd00001E84sv00001043sd00008700bc03sc00i00";
        let pat = vec!["pci:v000010DEd00001E84sv*sd*bc03sc*i*".to_string()];
        let deb = PackageStyle::Deb;
        let up = |d: &PnpDevice, v, installed| is_package_update_for(d, &pat, deb, v, installed);
        // The kernel's own driver (nouveau) or none at all: the approved package goes on.
        let nouveau = linux_dev(alias, Some(("nouveau", "6.8.0-50.51", Os)));
        assert!(up(&nouveau, "550.120-0ubuntu1", None));
        assert!(up(&linux_dev(alias, None), "550.120-0ubuntu1", None));
        // Installed already: only a newer version, in Debian's order.
        assert!(!up(&nouveau, "550.120-0ubuntu1", Some("550.120-0ubuntu1")));
        assert!(!up(&nouveau, "550.120-0ubuntu1", Some("1:550.90-0ubuntu1")));
        assert!(up(&nouveau, "550.120-0ubuntu2", Some("550.120-0ubuntu1")));
        // One MyDM put there updates as usual.
        let ours = linux_dev(alias, Some(("nvidia", "550.90-0ubuntu1", Mydm)));
        assert!(up(&ours, "550.120-0ubuntu1", Some("550.90-0ubuntu1")));
        // DKMS or the maker's installer: kept, and said so.
        for o in [Other, Unknown] {
            let theirs = linux_dev(alias, Some(("nvidia", "560.35.03", o)));
            assert!(!up(&theirs, "565.1-1", None), "{o:?}");
            assert!(keeps_own_package_driver(
                &theirs, &pat, deb, "565.1-1", None
            ));
        }
        // Other hardware, or a Windows rule for the same chip: not this device.
        assert!(!up(
            &linux_dev("pci:v00008086d000015BBsv*", None),
            "1",
            None
        ));
        let win = vec!["PCI\\VEN_10DE&DEV_1E84".to_string()];
        assert!(!is_package_update_for(&nouveau, &win, deb, "1", None));
    }

    #[test]
    fn package_version_orders() {
        use PackageStyle::*;
        let c = compare_package_versions;
        assert_eq!(c(Rpm, "4.18-1.el10", "4.9-3.el10"), Ordering::Greater);
        assert_eq!(c(Deb, "1:1.0-1", "2.0-1"), Ordering::Greater);
        assert_eq!(c(Pkg, "6.1.1_2", "6.1.1_10"), Ordering::Less);
        assert_eq!(c(Pkg, "550.127.05,1", "565.77"), Ordering::Greater, "epoch");
        assert_eq!(c(Pkg, "20240410", "20240410_1"), Ordering::Less);
        assert_eq!(c(Pkg, "1.0", "1.0_0,0"), Ordering::Equal);
    }

    #[test]
    fn class_names_of_the_catalog_and_windows() {
        assert!(same_class("Video", "Display"));
        assert!(same_class(" display", "DISPLAY"));
        assert!(same_class("Networking", "Net"));
        assert!(!same_class("Net", "Display"));
    }

    #[test]
    fn lookup_ids() {
        assert!(is_lookup_id("PCI\\VEN_8086&DEV_15BB"));
        assert!(is_lookup_id("USB\\VID_046D&PID_C52B"));
        assert!(is_lookup_id("ACPI\\INT33A1"));
        assert!(!is_lookup_id("ROOT\\VMWVMCIHOSTDEV"));
        assert!(!is_lookup_id("SWD\\MMDEVAPI\\x"));
        assert!(!is_lookup_id(
            "COMPUTER\\{2959B9A0-A7E2-5748-9008-576A0E297AFC}"
        ));
        assert!(!is_lookup_id("PRINTENUM\\LocalPrintQueue"));
        assert!(!is_lookup_id("garbage"));
    }

    #[test]
    fn os_origin_reads_on_older_lines() {
        let d: DriverInUse =
            serde_json::from_str(r#"{"origin":"os","module":"i915","package":"kernel-core"}"#)
                .unwrap();
        assert_eq!(d.origin, Some(DriverOrigin::Os));
        assert_eq!(d.module.as_deref(), Some("i915"));
    }

    #[test]
    fn older_section_shape_reads() {
        let v: PnpDevices =
            serde_json::from_str(r#"{"devices":[{"instance_id":"X\\Y","future":1}],"other":2}"#)
                .unwrap();
        assert_eq!(v.devices.len(), 1);
        assert!(v.devices[0].hardware_ids.is_empty());
    }
}
