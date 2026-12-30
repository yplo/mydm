// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Inventory sections: validation, normalisation, hashing and diffing.
//!
//! The agent and server both hash each section the same way, so the agent
//! sends only sections whose hash changed (PLAN.md, Device inventory).

use crate::secrets::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub const APPS_SECTION: &str = "apps";
/// Devices built from an image (Yocto Project): build, layers, board, OTA slots.
pub const IMAGE_SECTION: &str = "image";

/// FreeBSD jails (docs/design/freebsd-agent.md): id, name, host name, path, addresses.
pub const JAILS_SECTION: &str = "jails";

/// USB on Android (docs/contracts/v1.md §58.2): what is plugged in, sent only while
/// `android.usb@1` asks to monitor.
pub const USB_SECTION: &str = "usb";

/// Sections the server accepts (PLAN.md, "What is collected").
pub const SECTIONS: &[&str] = &[
    "hardware",
    "os",
    APPS_SECTION,
    "security",
    "network",
    "users",
    "mdm",
    crate::security_tools::SECTION,
    crate::containers::SECTION,
    crate::drivers::SECTION,
    IMAGE_SECTION,
    JAILS_SECTION,
    crate::services::SECTION,
    crate::services::PROTECTION_SECTION,
    crate::systemd_units::SECTION,
    crate::directory_signin::SECTION,
    crate::password_reset::SECTION,
    crate::provenance::SECTION,
    crate::downloads::SECTION,
    USB_SECTION,
    crate::device_setup::SECTION,
    crate::games::SECTION,
    crate::virtualization::SECTION,
    crate::fwupd::SECTION,
    KERNEL_SECURITY_SECTION,
    crate::ports::SECTION,
    crate::driver_store::SECTION,
    crate::network_boot::SECTION,
];

/// Linux: what the kernel offers for enforcement and which mechanism each control uses
/// (docs/design/linux-enforcement-with-ebpf.md). Older agents leave it out: "not reported".
pub const KERNEL_SECURITY_SECTION: &str = "kernel_security";

/// Upper bounds that keep a single report from flooding the database.
pub const MAX_APPS: usize = 10_000;
pub const MAX_SECTION_BYTES: usize = 1024 * 1024;

pub fn is_known_section(name: &str) -> bool {
    SECTIONS.contains(&name)
}

/// One installed app. `app_key` is the stable identity (MSI product code,
/// package name or Android package) so versions line up over time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppEntry {
    pub app_key: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// e.g. `catalog`, `user`, `os`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// How it got onto the device, where the agent knows (docs/design/app-provenance-tracing.md,
    /// "Step 1"); absent = not reported. A value this server can't read counts as absent.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_origin"
    )]
    pub origin: Option<crate::app_control::Origin>,
    /// SHA-256 of its icon as a PNG of at most [`crate::app_icon::MAX_PX`] pixels, where the agent
    /// found one; the server asks for the picture (`icons_wanted`). Anything else counts as absent.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_icon"
    )]
    pub icon: Option<String>,
    /// Anything else the platform reports (install date, size, …).
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

fn lenient_origin<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<crate::app_control::Origin>, D::Error> {
    Ok(serde_json::from_value(Value::deserialize(d)?).ok())
}

fn lenient_icon<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(v.as_str()
        .filter(|s| crate::app_icon::is_hash(s))
        .map(str::to_string))
}

/// Recursively sort object keys so hashing does not depend on key order.
pub fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, canonicalize(v))).collect();
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

/// Hex SHA-256 of the canonical JSON form of a value.
pub fn hash_value(value: &Value) -> String {
    let bytes = serde_json::to_vec(&canonicalize(value)).expect("JSON values always serialise");
    sha256_hex(&bytes)
}

/// Check a section and return its normalised form: objects get sorted keys,
/// and the apps list is de-duplicated by `app_key` and sorted, so the same
/// set of apps always hashes the same.
pub fn normalize_section(name: &str, value: &Value) -> Result<Value, String> {
    if !is_known_section(name) {
        return Err(format!("unknown inventory section `{name}`"));
    }
    let size = serde_json::to_vec(value)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if size > MAX_SECTION_BYTES {
        return Err(format!(
            "section `{name}` is larger than {MAX_SECTION_BYTES} bytes"
        ));
    }
    if name == APPS_SECTION {
        let apps = parse_apps(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(apps).expect("apps serialise"),
        ));
    }
    if name == crate::security_tools::SECTION {
        let tools = crate::security_tools::parse_tools(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(tools).expect("security tools serialise"),
        ));
    }
    if name == crate::drivers::SECTION {
        let d = crate::drivers::parse(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(d).expect("devices serialise"),
        ));
    }
    if name == crate::services::SECTION {
        let s = crate::services::parse(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(s).expect("services serialise"),
        ));
    }
    if name == crate::systemd_units::SECTION {
        let s = crate::systemd_units::parse(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(s).expect("units serialise"),
        ));
    }
    if name == crate::containers::SECTION {
        let c = crate::containers::parse(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(c).expect("containers serialise"),
        ));
    }
    if name == crate::provenance::SECTION {
        let p = crate::provenance::parse(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(p).expect("traces serialise"),
        ));
    }
    if name == crate::downloads::SECTION {
        let d = crate::downloads::parse(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(d).expect("downloads serialise"),
        ));
    }
    if name == crate::games::SECTION {
        let g = crate::games::parse(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(g).expect("games serialise"),
        ));
    }
    if name == crate::ports::SECTION {
        let p = crate::ports::parse(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(p).expect("ports serialise"),
        ));
    }
    if name == crate::driver_store::SECTION {
        let d = crate::driver_store::parse(value)?;
        return Ok(canonicalize(
            &serde_json::to_value(d).expect("packages serialise"),
        ));
    }
    if !value.is_object() {
        return Err(format!("section `{name}` must be a JSON object"));
    }
    Ok(canonicalize(value))
}

/// Parse an apps section into entries, last entry wins per `app_key`, sorted by key.
pub fn parse_apps(value: &Value) -> Result<Vec<AppEntry>, String> {
    let list: Vec<AppEntry> = serde_json::from_value(value.clone())
        .map_err(|e| format!("section `apps` must be a list of apps: {e}"))?;
    if list.len() > MAX_APPS {
        return Err(format!("section `apps` has more than {MAX_APPS} entries"));
    }
    let mut by_key = BTreeMap::new();
    for app in list {
        if app.app_key.trim().is_empty() {
            return Err("every app needs a non-empty `app_key`".into());
        }
        by_key.insert(app.app_key.clone(), app);
    }
    Ok(by_key.into_values().collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Added,
    Removed,
    Changed,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::Added => "added",
            ChangeKind::Removed => "removed",
            ChangeKind::Changed => "changed",
        }
    }
}

/// One row of the change log: an item in a section was added, removed or changed.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub item: String,
    pub kind: ChangeKind,
    pub old: Option<Value>,
    pub new: Option<Value>,
}

/// Diff two object sections key by key (top level only). A missing previous
/// section is treated as empty, so the first report logs every key as added.
pub fn diff_object(old: Option<&Value>, new: &Value) -> Vec<Change> {
    let empty = Map::new();
    let old_map = old.and_then(Value::as_object).unwrap_or(&empty);
    let new_map = new.as_object().unwrap_or(&empty);
    diff_maps(
        old_map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        new_map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    )
}

/// Diff a plain object section for the change log, leaving out what moves without anything having
/// changed (docs/contracts/v1.md §44.4): free disk space, the order of lists, addresses a device
/// gives itself, and the figures of the agent's storage check. The current copy keeps all of it.
pub fn diff_section(name: &str, old: Option<&Value>, new: &Value) -> Vec<Change> {
    let mut changes = diff_object(old, new);
    changes.retain(|c| match (&c.old, &c.new) {
        (Some(o), Some(n)) => comparable(name, &c.item, o) != comparable(name, &c.item, n),
        _ => true,
    });
    // The total is the sum of the disks, and on some file systems (ZFS) it moves with use.
    if same_disks(name, old, new) {
        changes.retain(|c| c.item != "storage_bytes");
    }
    changes
}

/// Whether both hardware sections list their disks and list the same ones in the same sizes.
pub fn same_disks(section: &str, old: Option<&Value>, new: &Value) -> bool {
    let disks = |v: &Value| v.get("disks").map(|d| comparable("hardware", "disks", d));
    section == "hardware" && disks(new).is_some() && old.and_then(disks) == disks(new)
}

/// The part of an item that counts as a change. Migration `20261220000900_timeline_noise` has the
/// same rules in SQL, for the rows written before them.
fn comparable(section: &str, item: &str, value: &Value) -> Value {
    match (section, item, value) {
        ("hardware", "disks", Value::Array(disks)) => sorted(
            disks
                .iter()
                // A container engine mounts one per running container.
                .filter(|d| d["fs"] != "overlay")
                .map(|d| {
                    let mut d = d.clone();
                    if let Some(o) = d.as_object_mut() {
                        o.remove("free_bytes");
                        // A ZFS dataset's size is what it uses plus what the pool has left.
                        if o.get("fs").is_some_and(|f| f == "zfs") {
                            o.remove("total_bytes");
                        }
                    }
                    d
                })
                .collect(),
        ),
        // Android's USB section (docs/design/usb-device-control.md): devices in any order.
        ("usb", "devices" | "accessories" | "functions", Value::Array(items)) => {
            sorted(items.clone())
        }
        // fwupd lists devices in any order.
        ("firmware", "devices", Value::Array(items)) => sorted(items.clone()),
        ("network", "interfaces", Value::Array(ifs)) => {
            sorted(ifs.iter().filter_map(comparable_interface).collect())
        }
        ("mdm", "storage", Value::Object(s)) => serde_json::json!({
            "low_space": s.get("low_space"),
            "still_over": s.get("still_over"),
        }),
        _ => canonicalize(value),
    }
}

/// Interfaces that come and go by themselves: container ends and mobile data.
const PASSING_INTERFACES: &[&str] = &["veth", "cali", "rmnet", "r_rmnet", "v4-rmnet", "ccmni"];

/// An interface by name, MAC and the networks it is on; `None` when it isn't on any and has no
/// MAC, or comes and goes by itself.
fn comparable_interface(i: &Value) -> Option<Value> {
    let name = i["name"].as_str().unwrap_or_default();
    if PASSING_INTERFACES.iter().any(|p| name.starts_with(p)) {
        return None;
    }
    let mac = i["mac"]
        .as_str()
        .filter(|m| !m.is_empty() && *m != "00:00:00:00:00:00");
    let addresses: std::collections::BTreeSet<String> = i["addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(comparable_address)
        .collect();
    (mac.is_some() || !addresses.is_empty())
        .then(|| serde_json::json!({"name": name, "mac": mac, "addresses": addresses}))
}

/// An IPv4 address as it is and an IPv6 address as its /64 (privacy addresses change daily within
/// it); `None` for loopback and link-local addresses.
fn comparable_address(a: &str) -> Option<String> {
    use std::net::{IpAddr, Ipv6Addr};
    match a.split('/').next().unwrap_or(a).parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => (!v.is_loopback() && !v.is_link_local()).then(|| v.to_string()),
        Ok(IpAddr::V6(v)) if v.is_loopback() || v.segments()[0] & 0xffc0 == 0xfe80 => None,
        Ok(IpAddr::V6(v)) => Some(Ipv6Addr::from(u128::from(v) >> 64 << 64).to_string()),
        Err(_) => Some(a.to_string()),
    }
}

/// A list whose order says nothing.
fn sorted(items: Vec<Value>) -> Value {
    let mut items: Vec<Value> = items.iter().map(canonicalize).collect();
    items.sort_by_cached_key(|v| v.to_string());
    Value::Array(items)
}

/// Diff two security tool lists by `product_key`.
pub fn diff_tools(
    old: &[crate::security_tools::SecurityTool],
    new: &[crate::security_tools::SecurityTool],
) -> Vec<Change> {
    let to_map = |tools: &[crate::security_tools::SecurityTool]| -> BTreeMap<String, Value> {
        tools
            .iter()
            .map(|t| {
                (
                    t.product_key.clone(),
                    serde_json::to_value(t).expect("security tools serialise"),
                )
            })
            .collect()
    };
    diff_maps(to_map(old), to_map(new))
}

/// Diff two container sections by engine, container and image.
pub fn diff_containers(
    old: Option<&crate::containers::Containers>,
    new: &crate::containers::Containers,
) -> Vec<Change> {
    diff_maps(
        old.map(crate::containers::items).unwrap_or_default(),
        crate::containers::items(new),
    )
}

/// Diff two `games` sections by game and launcher. Turning reporting off isn't uninstalling
/// games, so it leaves no entries.
pub fn diff_games(old: Option<&crate::games::Games>, new: &crate::games::Games) -> Vec<Change> {
    if new.off {
        return Vec::new();
    }
    diff_maps(
        old.map(crate::games::items).unwrap_or_default(),
        crate::games::items(new),
    )
}

/// Diff two `listening_ports` sections by protocol, port and program.
pub fn diff_ports(old: Option<&crate::ports::Ports>, new: &crate::ports::Ports) -> Vec<Change> {
    diff_maps(
        old.map(crate::ports::items).unwrap_or_default(),
        crate::ports::items(new),
    )
}

/// Diff two `services` sections by service name (lower case): a new service, a changed start
/// type, account or program shows up in the change log (contract §26.3).
pub fn diff_services(
    old: Option<&crate::services::ServicesSection>,
    new: &crate::services::ServicesSection,
) -> Vec<Change> {
    let to_map = |s: &crate::services::ServicesSection| -> BTreeMap<String, Value> {
        s.items
            .iter()
            .map(|i| {
                (
                    i.name.to_ascii_lowercase(),
                    serde_json::to_value(i).expect("services serialise"),
                )
            })
            .collect()
    };
    diff_maps(old.map(to_map).unwrap_or_default(), to_map(new))
}

/// Diff two `systemd_units` sections by unit name (contract §52.2).
pub fn diff_units(
    old: Option<&crate::systemd_units::UnitsSection>,
    new: &crate::systemd_units::UnitsSection,
) -> Vec<Change> {
    let to_map = |s: &crate::systemd_units::UnitsSection| -> BTreeMap<String, Value> {
        s.items
            .iter()
            .map(|i| {
                (
                    i.name.clone(),
                    serde_json::to_value(i).expect("units serialise"),
                )
            })
            .collect()
    };
    diff_maps(old.map(to_map).unwrap_or_default(), to_map(new))
}

/// Diff two `pnp_devices` sections by device instance ID (a driver update shows as a change).
pub fn diff_pnp(
    old: Option<&crate::drivers::PnpDevices>,
    new: &crate::drivers::PnpDevices,
) -> Vec<Change> {
    let to_map = |d: &crate::drivers::PnpDevices| -> BTreeMap<String, Value> {
        d.devices
            .iter()
            .map(|x| {
                (
                    x.instance_id.clone(),
                    serde_json::to_value(x).expect("devices serialise"),
                )
            })
            .collect()
    };
    diff_maps(old.map(to_map).unwrap_or_default(), to_map(new))
}

/// Diff two `driver_store` sections by package: only what came and went, since whether a package
/// may go moves with time and with the policy.
pub fn diff_driver_store(
    old: Option<&crate::driver_store::DriverStore>,
    new: &crate::driver_store::DriverStore,
) -> Vec<Change> {
    // The first report isn't a hundred changes.
    old.map_or_else(Vec::new, |o| {
        diff_maps(
            crate::driver_store::items(o),
            crate::driver_store::items(new),
        )
    })
}

/// Diff two app lists by `app_key`.
///
/// The icon and what kind of uninstaller it has are left out: neither is news about an app.
pub fn diff_apps(old: &[AppEntry], new: &[AppEntry]) -> Vec<Change> {
    let to_map = |apps: &[AppEntry]| -> BTreeMap<String, Value> {
        apps.iter()
            .map(|a| {
                let mut v = serde_json::to_value(a).expect("apps serialise");
                if let Some(o) = v.as_object_mut() {
                    o.remove("icon");
                    // Whom it is installed for (§70): newly said, not newly so.
                    o.remove("scope");
                    o.remove("uninstall");
                }
                (a.app_key.clone(), v)
            })
            .collect()
    };
    diff_maps(to_map(old), to_map(new))
}

fn diff_maps(old: BTreeMap<String, Value>, new: BTreeMap<String, Value>) -> Vec<Change> {
    let mut changes = Vec::new();
    for (key, old_v) in &old {
        match new.get(key) {
            None => changes.push(Change {
                item: key.clone(),
                kind: ChangeKind::Removed,
                old: Some(old_v.clone()),
                new: None,
            }),
            Some(new_v) if canonicalize(new_v) != canonicalize(old_v) => changes.push(Change {
                item: key.clone(),
                kind: ChangeKind::Changed,
                old: Some(old_v.clone()),
                new: Some(new_v.clone()),
            }),
            Some(_) => {}
        }
    }
    for (key, new_v) in &new {
        if !old.contains_key(key) {
            changes.push(Change {
                item: key.clone(),
                kind: ChangeKind::Added,
                old: None,
                new: Some(new_v.clone()),
            });
        }
    }
    changes.sort_by(|a, b| a.item.cmp(&b.item));
    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn usb_devices_in_another_order_are_no_change() {
        let a = json!({"connected_to_computer": false, "devices": [
            {"vendor_id": "0781", "product_id": "5583"}, {"vendor_id": "046d", "product_id": "c52b"}]});
        let b = json!({"connected_to_computer": false, "devices": [
            {"vendor_id": "046d", "product_id": "c52b"}, {"vendor_id": "0781", "product_id": "5583"}]});
        assert!(diff_section("usb", Some(&a), &b).is_empty());
        let unplugged = json!({"connected_to_computer": false, "devices": [{"vendor_id": "046d", "product_id": "c52b"}]});
        assert_eq!(diff_section("usb", Some(&a), &unplugged).len(), 1);
    }

    #[test]
    fn hash_ignores_key_order() {
        let a = json!({"a": 1, "b": {"x": 1, "y": 2}});
        let b = json!({"b": {"y": 2, "x": 1}, "a": 1});
        assert_eq!(hash_value(&a), hash_value(&b));
    }

    #[test]
    fn apps_are_sorted_and_deduplicated() {
        let v = json!([
            {"app_key": "b", "name": "B"},
            {"app_key": "a", "name": "A", "version": "1"},
            {"app_key": "a", "name": "A", "version": "2"}
        ]);
        let n = normalize_section("apps", &v).unwrap();
        assert_eq!(
            n,
            json!([{"app_key": "a", "name": "A", "version": "2"}, {"app_key": "b", "name": "B"}])
        );
    }

    #[test]
    fn rejects_bad_sections() {
        assert!(normalize_section("secrets", &json!({})).is_err());
        assert!(normalize_section("hardware", &json!([1])).is_err());
        assert!(normalize_section("apps", &json!({"app_key": "x"})).is_err());
        assert!(normalize_section("apps", &json!([{"app_key": " ", "name": "x"}])).is_err());
    }

    /// Pairs that are the same for the change log, and pairs that aren't. The migration's SQL is
    /// checked against the same file (`mdm-db` `tests/timeline_noise.rs`).
    #[test]
    fn noise_is_not_a_change() {
        let cases: Value =
            serde_json::from_str(include_str!("../tests/data/timeline-noise.json")).unwrap();
        for c in cases.as_array().unwrap() {
            let (section, item) = (c["section"].as_str().unwrap(), c["item"].as_str().unwrap());
            let diff = diff_section(
                section,
                Some(&json!({ item: c["old"] })),
                &json!({ item: c["new"] }),
            );
            assert_eq!(!diff.is_empty(), c["changed"] == true, "{}", c["name"]);
        }
    }

    #[test]
    fn a_total_that_moves_with_use_is_not_a_change() {
        let hw = |total: u64, disk: &str| json!({"storage_bytes": total, "disks": [{"mount": disk, "fs": "zfs", "total_bytes": total, "free_bytes": 5}]});
        assert!(diff_section("hardware", Some(&hw(100, "/")), &hw(90, "/")).is_empty());
        let items: Vec<String> = diff_section("hardware", Some(&hw(100, "/")), &hw(90, "/data"))
            .into_iter()
            .map(|c| c.item)
            .collect();
        assert_eq!(items, vec!["disks", "storage_bytes"]);
        // Android sends the total only.
        let total = |b: u64| json!({ "storage_bytes": b });
        assert_eq!(
            diff_section("hardware", Some(&total(64)), &total(128)).len(),
            1
        );
    }

    #[test]
    fn diff_object_reports_each_key() {
        let old = json!({"memory_mb": 8192, "model": "X1", "tpm": "2.0"});
        let new = json!({"memory_mb": 16384, "model": "X1", "serial": "S1"});
        let c = diff_object(Some(&old), &new);
        assert_eq!(c.len(), 3);
        assert_eq!(
            c[0],
            Change {
                item: "memory_mb".into(),
                kind: ChangeKind::Changed,
                old: Some(json!(8192)),
                new: Some(json!(16384))
            }
        );
        assert_eq!(c[1].item, "serial");
        assert_eq!(c[1].kind, ChangeKind::Added);
        assert_eq!(c[2].item, "tpm");
        assert_eq!(c[2].kind, ChangeKind::Removed);
    }

    #[test]
    fn first_report_is_all_added() {
        let c = diff_object(None, &json!({"a": 1, "b": 2}));
        assert!(c.iter().all(|c| c.kind == ChangeKind::Added));
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn an_icon_is_a_hash_and_no_change() {
        let hash = "ab".repeat(32);
        let app = |icon: Value| {
            parse_apps(&json!([{"app_key": "vlc", "name": "VLC", "icon": icon}])).unwrap()
        };
        let with = app(json!(hash));
        assert_eq!(with[0].icon.as_deref(), Some(hash.as_str()));
        for bad in [
            json!("../x"),
            json!(hash.to_uppercase()),
            json!(7),
            Value::Null,
        ] {
            assert_eq!(app(bad)[0].icon, None);
        }
        assert!(diff_apps(&app(Value::Null), &with).is_empty());
    }

    #[test]
    fn diff_apps_tracks_versions() {
        let old = parse_apps(&json!([
            {"app_key": "chrome", "name": "Chrome", "version": "130"},
            {"app_key": "vlc", "name": "VLC", "version": "3.0"}
        ]))
        .unwrap();
        let new = parse_apps(&json!([
            {"app_key": "chrome", "name": "Chrome", "version": "131"},
            {"app_key": "7zip", "name": "7-Zip", "version": "24"}
        ]))
        .unwrap();
        let c = diff_apps(&old, &new);
        let summary: Vec<_> = c.iter().map(|c| (c.item.as_str(), c.kind)).collect();
        assert_eq!(
            summary,
            vec![
                ("7zip", ChangeKind::Added),
                ("chrome", ChangeKind::Changed),
                ("vlc", ChangeKind::Removed)
            ]
        );
    }
}
