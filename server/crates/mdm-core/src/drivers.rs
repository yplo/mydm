// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Driver updates (PLAN.md, "Driver updates from Windows Update"): the hardware a Windows device
//! has, which drivers it uses, and the rules the agent and the server share to decide whether an
//! approved driver package applies.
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
    /// Device instance ID (`PCI\VEN_8086&DEV_15BB&SUBSYS_...\3&11583659&0&FE`).
    pub instance_id: String,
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
    let ids: Vec<String> = package_ids.iter().map(|i| norm_id(i)).collect();
    device
        .hardware_ids
        .iter()
        .chain(device.compatible_ids.iter())
        .position(|d| ids.contains(&norm_id(d)))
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
/// Basic Display); one matching a less specific ID never does; at the same match, only a newer
/// version is an update. No driver, or one failing to load (problem 28), always takes it. Equal
/// or newer drivers in use mean "not applicable", never an update and never a failure.
pub fn is_update_for(device: &PnpDevice, ids: &[String], version: &str) -> bool {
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
        _ => compare_versions(version, v) == Ordering::Greater,
    }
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
        assert!(is_update_for(&dev(Some("12.19.2.66")), &ids, "12.19.2.68"));
        assert!(!is_update_for(&dev(Some("12.19.2.68")), &ids, "12.19.2.68"));
        assert!(!is_update_for(&dev(Some("12.19.3.0")), &ids, "12.19.2.68"));
        assert!(is_update_for(&dev(None), &ids, "1.0"));
        assert!(!is_update_for(
            &dev(None),
            &["pci\\ven_8086&dev_0000".into()],
            "1.0"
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
        assert!(is_update_for(&d, &vmware, "9.17.11.4"));
        // Once the maker's driver is in use (matched the same ID), only a newer version is.
        d.driver = Some(DriverInUse {
            version: Some("9.17.11.4".into()),
            matching_id: Some("PCI\\VEN_15AD&DEV_0405&SUBSYS_040515AD".into()),
            ..Default::default()
        });
        assert!(!is_update_for(&d, &vmware, "9.17.11.4"));
        assert!(is_update_for(&d, &vmware, "9.17.12.0"));
        // A package for the generic ID never replaces the maker's driver.
        assert!(!is_update_for(&d, &["PCI\\CC_0300".into()], "99.0"));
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
    fn older_section_shape_reads() {
        let v: PnpDevices =
            serde_json::from_str(r#"{"devices":[{"instance_id":"X\\Y","future":1}],"other":2}"#)
                .unwrap();
        assert_eq!(v.devices.len(), 1);
        assert!(v.devices[0].hardware_ids.is_empty());
    }
}
