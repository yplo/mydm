// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Driver packages Windows keeps and no longer needs (`windows.driver_cleanup@1`,
//! docs/design/driver-cleanup.md, docs/contracts/v1.md §76): what the agent finds in the driver
//! store, the rules that decide which packages may go, the inventory section `driver_store` and
//! the parameters of the command `driver_cleanup`.
//!
//! The rules only ever answer "may go" on evidence: a newer version of the same driver is in use,
//! or Windows remembers the absent device that used the package and how long it has been gone.
//! "No device uses it" is not evidence: network filters, antivirus and file system drivers never
//! bind to a device. Anything that can't be told is kept and says so.
//!
//! Compatibility (AGENTS.md rule 5): agents older than this never send the section and report the
//! setting `unsupported`; their devices are "not reported", never "nothing to clean up".

use crate::drivers::{compare_versions, newer};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The inventory section name.
pub const SECTION: &str = "driver_store";
/// The setting type without its major.
pub const SETTING_NAME: &str = "windows.driver_cleanup";
pub const MAX_PACKAGES: usize = 2_000;
/// Packages one command may name, and the agent removes at most in one go.
pub const MAX_PER_RUN: usize = 25;
/// Bounds and defaults of the setting.
pub const MIN_ABSENT_DAYS: i64 = 30;
pub const MAX_ABSENT_DAYS: i64 = 730;
pub const DEFAULT_ABSENT_DAYS: i64 = 90;
pub const MIN_KEEP_PREVIOUS: usize = 1;
pub const MAX_KEEP_PREVIOUS: usize = 5;

/// Setup class of firmware packages, which Windows applies at a restart.
const FIRMWARE_CLASS: &str = "firmware";
const PRINTER_CLASS: &str = "printer";

/// Kinds of devices whose record may be removed with their driver: things people plug in and out.
/// Every other class stays, also one nobody thought of: system devices, storage and network
/// adapters, Bluetooth with its pairings, software devices.
const FORGETTABLE_CLASSES: [&str; 12] = [
    "androidusbdeviceclass",
    "camera",
    "display",
    "hidclass",
    "image",
    "keyboard",
    "media",
    "modem",
    "monitor",
    "mouse",
    "ports",
    "usbdevice",
];
/// Devices nobody plugs in: made by software or part of the mainboard.
const FIXED_ENUMERATORS: [&str; 5] = ["ROOT\\", "SWD\\", "ACPI\\", "ACPI_HAL\\", "HTREE\\"];
/// Names of devices a package lists at most.
const MAX_DEVICE_NAMES: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Only say what could go.
    #[default]
    Report,
    Remove,
    /// A newer server's value: treated as `Report`.
    #[serde(other)]
    Unknown,
}

/// The setting `windows.driver_cleanup@1`; without it, the defaults decide what the device page
/// offers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Setting {
    pub mode: Mode,
    /// Older versions of a driver whose newer version is in use.
    pub superseded: bool,
    /// Drivers of hardware that is gone.
    pub absent_hardware: bool,
    /// Days since the hardware was last connected.
    pub absent_days: i64,
    /// Older versions to keep per driver, so Windows can go back.
    pub keep_previous: usize,
    /// Also remove Windows' record of hardware that is gone, so the driver it names can go. Never
    /// implied by `absent_hardware`; without that it has nothing to do.
    pub remove_device_records: bool,
}

impl Default for Setting {
    fn default() -> Self {
        Setting {
            mode: Mode::Report,
            superseded: true,
            absent_hardware: true,
            absent_days: DEFAULT_ABSENT_DAYS,
            keep_previous: MIN_KEEP_PREVIOUS,
            remove_device_records: false,
        }
    }
}

impl Setting {
    /// From a policy's value. What can't be read counts as the default, and numbers are held to
    /// their bounds: a value the schema wouldn't have let through never removes more.
    pub fn from_value(v: &Value) -> Setting {
        let d = Setting::default();
        let flag = |k: &str| v.get(k).and_then(Value::as_bool);
        let number = |k: &str| v.get(k).and_then(Value::as_i64);
        Setting {
            mode: match v.get("mode").and_then(Value::as_str) {
                Some("remove") => Mode::Remove,
                _ => Mode::Report,
            },
            superseded: flag("superseded").unwrap_or(d.superseded),
            absent_hardware: flag("absent_hardware").unwrap_or(d.absent_hardware),
            absent_days: number("absent_days")
                .unwrap_or(d.absent_days)
                .clamp(MIN_ABSENT_DAYS, MAX_ABSENT_DAYS),
            keep_previous: number("keep_previous").map_or(d.keep_previous, |n| {
                n.clamp(1, MAX_KEEP_PREVIOUS as i64) as usize
            }),
            remove_device_records: flag("remove_device_records").unwrap_or(false),
        }
    }
}

/// A third-party package as the driver store has it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Package {
    /// `oem12.inf`: Windows gives a freed number to the next package, so this alone never names
    /// a package.
    pub inf: String,
    /// The maker's file name (`e1d68x64.inf`).
    pub original_name: String,
    /// Its folder in the driver store.
    pub folder: String,
    pub provider: Option<String>,
    pub class: Option<String>,
    pub version: Option<String>,
    /// `YYYY-MM-DD`.
    pub date: Option<String>,
    pub size: Option<u64>,
    pub boot_critical: Option<bool>,
}

/// A device Windows knows, connected or not.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Node {
    pub instance_id: String,
    pub present: bool,
    pub inf: Option<String>,
    /// Extension packages applied to it.
    pub extensions: Vec<String>,
    /// When it was last seen, for an absent device; `None` when that can't be told.
    pub absent_since: Option<DateTime<Utc>>,
    /// Setup class (`Net`, `Monitor`).
    pub class: Option<String>,
    /// What people call it.
    pub name: Option<String>,
    /// Version of the driver its record names.
    pub driver_version: Option<String>,
    /// MyDM removed its record: it still tells that its driver is old, but no longer holds it.
    pub forgotten: bool,
}

/// Everything the rules look at.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub packages: Vec<Package>,
    pub nodes: Vec<Node>,
    /// Driver store folders Windows services run from; `None` when they couldn't be read.
    pub service_paths: Option<Vec<String>>,
    /// INF paths of installed printer drivers; `None` when they couldn't be read.
    pub printer_infs: Option<Vec<String>>,
    /// Windows or a device waits for a restart: what is loaded and what is installed differ.
    pub restart_pending: bool,
    /// Packages MyDM installed or needs to roll back (`oemNN.inf`).
    pub mydm_infs: BTreeSet<String>,
    /// Versions of the drivers the device's policy has approved.
    pub approved_versions: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Removable,
    Kept,
    #[serde(other)]
    Unknown,
}

/// Why a package may go or stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// May go: a newer version is in use.
    Superseded,
    /// May go: the hardware has been gone longer than the grace period.
    HardwareGone,
    InUse,
    BootCritical,
    /// Kept to go back to.
    Previous,
    /// Its hardware was connected within the grace period, or it can't be told when.
    RecentlyConnected,
    /// MyDM installed it, needs it to roll back, or its policy approves it.
    Mydm,
    Printer,
    Firmware,
    /// A Windows service runs from it.
    Service,
    /// Windows waits for a restart.
    RestartPending,
    /// It could go, but the policy doesn't clean up this kind.
    NotSelected,
    /// Windows refused to remove it.
    Refused,
    /// It could go, but Windows still has the record of an absent device that names it, and
    /// refuses to delete a package while such a record exists.
    DeviceRecord,
    /// Nothing says whether it is needed.
    Undetermined,
    #[serde(other)]
    Unknown,
}

impl Why {
    /// In plain words, for reports of the agent.
    pub fn text(self) -> &'static str {
        match self {
            Why::Superseded => "a newer version is in use",
            Why::HardwareGone => "its hardware is gone",
            Why::InUse => "a device uses it",
            Why::BootCritical => "Windows needs it to start",
            Why::Previous => "kept to go back to",
            Why::RecentlyConnected => "its hardware was connected recently",
            Why::Mydm => "MyDM installed it or needs it to roll back",
            Why::Printer => "a printer driver uses it",
            Why::Firmware => "it is firmware",
            Why::Service => "a Windows service runs from it",
            Why::RestartPending => "Windows waits for a restart",
            Why::NotSelected => "the policy doesn't clean up this kind",
            Why::Refused => "Windows refused to remove it",
            Why::DeviceRecord => "Windows still remembers the absent device it belongs to",
            Why::Undetermined | Why::Unknown => "nothing says whether it is needed",
        }
    }
}

/// One package of the inventory section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorePackage {
    pub inf: String,
    pub original_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub verdict: Verdict,
    pub why: Why,
    /// The version in use, for a superseded package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newer: Option<String>,
    /// The day its hardware was last seen (`YYYY-MM-DD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_connected: Option<String>,
    /// The absent devices whose Windows record is removed with it (`remove_device_records`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
}

/// A package that was removed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Removed {
    pub inf: String,
    pub original_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub why: Why,
    pub at: DateTime<Utc>,
}

/// The inventory section.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DriverStore {
    /// What decided: the policy's setting, or the defaults.
    #[serde(default)]
    pub setting: Setting,
    /// Whether the setting comes from the device's policy.
    #[serde(default)]
    pub from_policy: bool,
    #[serde(default)]
    pub packages: Vec<StorePackage>,
    /// The last packages MyDM removed, newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<Removed>,
}

/// What names a package for good, unlike its `oemNN.inf` number alone.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PackageRef {
    pub inf: String,
    pub original_name: String,
    pub version: String,
}

impl PackageRef {
    pub fn names(&self, p: &StorePackage) -> bool {
        self.inf.eq_ignore_ascii_case(&p.inf)
            && self.original_name.eq_ignore_ascii_case(&p.original_name)
            && p.version.as_deref() == Some(self.version.as_str())
    }
    pub fn of(p: &StorePackage) -> Option<PackageRef> {
        Some(PackageRef {
            inf: p.inf.clone(),
            original_name: p.original_name.clone(),
            version: p.version.clone()?,
        })
    }
}

/// Parameters of the command `driver_cleanup`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CommandParams {
    #[serde(default)]
    pub packages: Vec<PackageRef>,
}

/// Whether a name is that of a third-party package (`oem12.inf`), never one of Windows' own.
pub fn is_oem_inf(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    s.strip_prefix("oem")
        .and_then(|r| r.strip_suffix(".inf"))
        .is_some_and(|n| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Check and normalise a reported section.
pub fn parse(value: &Value) -> Result<DriverStore, String> {
    if !value.is_object() {
        return Err(format!("section `{SECTION}` must be a JSON object"));
    }
    let mut d: DriverStore = serde_json::from_value(value.clone())
        .map_err(|e| format!("section `{SECTION}` is malformed: {e}"))?;
    if d.packages.len() > MAX_PACKAGES || d.removed.len() > MAX_PACKAGES {
        return Err(format!(
            "section `{SECTION}` has more than {MAX_PACKAGES} packages"
        ));
    }
    if d.packages.iter().any(|p| !is_oem_inf(&p.inf)) {
        return Err(format!(
            "section `{SECTION}`: only third-party packages (oemNN.inf) belong there"
        ));
    }
    d.packages.sort_by(|a, b| a.inf.cmp(&b.inf));
    d.packages.dedup_by(|a, b| a.inf == b.inf);
    Ok(d)
}

/// The section by package for the change log: what is in the store, not what may go, which moves
/// with time and with the policy.
pub fn items(d: &DriverStore) -> BTreeMap<String, Value> {
    d.packages
        .iter()
        .map(|p| {
            (
                format!("{} {}", p.original_name, p.version.as_deref().unwrap_or("?")),
                serde_json::json!({"provider": p.provider, "class": p.class, "version": p.version, "date": p.date}),
            )
        })
        .collect()
}

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn lower(s: &Option<String>) -> String {
    s.as_deref().unwrap_or_default().trim().to_lowercase()
}

/// Packages of the same driver: the maker's file name, the maker and the class.
fn family(p: &Package) -> (String, String, String) {
    (
        p.original_name.trim().to_lowercase(),
        lower(&p.provider),
        lower(&p.class),
    )
}

/// Decide on every package. The order is that of `facts.packages`.
pub fn plan(facts: &Facts, setting: &Setting, now: DateTime<Utc>) -> Vec<StorePackage> {
    let users: Vec<Vec<&Node>> = facts
        .packages
        .iter()
        .map(|p| {
            let uses = |i: &String| same(i, &p.inf);
            facts
                .nodes
                .iter()
                .filter(|n| n.inf.as_ref().is_some_and(uses) || n.extensions.iter().any(uses))
                .collect()
        })
        .collect();
    let mut families: BTreeMap<_, Vec<usize>> = BTreeMap::new();
    for (i, p) in facts.packages.iter().enumerate() {
        families.entry(family(p)).or_default().push(i);
    }

    let mut out: Vec<StorePackage> = facts
        .packages
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let members = &families[&family(p)];
            decide(facts, setting, now, i, &users, members)
        })
        .collect();

    // Of the older versions, the newest stay to go back to.
    for members in families.values() {
        let mut older: Vec<usize> = members
            .iter()
            .copied()
            .filter(|&i| {
                out[i].newer.is_some()
                    && matches!(
                        out[i].why,
                        Why::Superseded | Why::HardwareGone | Why::NotSelected | Why::DeviceRecord
                    )
            })
            .collect();
        older.sort_by(|&a, &b| {
            let of = |i: usize| {
                let p = &facts.packages[i];
                (p.version.as_deref().unwrap_or_default(), p.date.as_deref())
            };
            if newer(of(a), of(b)) {
                std::cmp::Ordering::Less
            } else if newer(of(b), of(a)) {
                std::cmp::Ordering::Greater
            } else {
                facts.packages[a].inf.cmp(&facts.packages[b].inf)
            }
        });
        for &i in older.iter().take(setting.keep_previous.max(1)) {
            out[i].verdict = Verdict::Kept;
            out[i].why = Why::Previous;
            out[i].devices.clear();
        }
    }
    out
}

fn decide(
    facts: &Facts,
    setting: &Setting,
    now: DateTime<Utc>,
    i: usize,
    users: &[Vec<&Node>],
    members: &[usize],
) -> StorePackage {
    let p = &facts.packages[i];
    let mut r = StorePackage {
        inf: p.inf.clone(),
        original_name: p.original_name.clone(),
        provider: p.provider.clone(),
        class: p.class.clone(),
        version: p.version.clone(),
        date: p.date.clone(),
        size: p.size,
        verdict: Verdict::Kept,
        why: Why::Undetermined,
        newer: None,
        last_connected: None,
        devices: vec![],
    };
    let kept = |mut r: StorePackage, why| {
        r.why = why;
        r
    };
    let mine = &users[i];
    if mine.iter().any(|n| n.present) {
        return kept(r, Why::InUse);
    }
    if p.boot_critical == Some(true) {
        return kept(r, Why::BootCritical);
    }
    if lower(&p.class) == FIRMWARE_CLASS {
        return kept(r, Why::Firmware);
    }
    if facts.mydm_infs.iter().any(|m| same(m, &p.inf))
        || p.version
            .as_ref()
            .is_some_and(|v| facts.approved_versions.contains(v))
    {
        return kept(r, Why::Mydm);
    }
    // Without these facts nothing can be said for it.
    let version = p.version.as_deref().unwrap_or_default();
    if !is_oem_inf(&p.inf)
        || p.original_name.trim().is_empty()
        || p.folder.trim().is_empty()
        || version.is_empty()
        || p.boot_critical.is_none()
    {
        return kept(r, Why::Undetermined);
    }
    let folder = format!("{}\\", p.folder.trim_end_matches('\\').to_lowercase());
    match &facts.printer_infs {
        Some(l) if l.iter().any(|f| f.to_lowercase().starts_with(&folder)) => {
            return kept(r, Why::Printer)
        }
        None if lower(&p.class) == PRINTER_CLASS => return kept(r, Why::Undetermined),
        _ => {}
    }
    // Service paths come in several forms (`\SystemRoot\…`, quoted, with arguments): the
    // package's folder name is unique in the store.
    let name = folder
        .trim_end_matches('\\')
        .rsplit('\\')
        .next()
        .unwrap_or_default();
    match &facts.service_paths {
        Some(l) => {
            let needle = format!("\\{name}\\");
            if l.iter().any(|s| s.to_lowercase().contains(&needle)) {
                return kept(r, Why::Service);
            }
        }
        None => return kept(r, Why::Undetermined),
    }

    // Evidence that it may go.
    let gone_since = |nodes: &[&Node]| -> Option<DateTime<Utc>> {
        nodes
            .iter()
            .map(|n| n.absent_since)
            .collect::<Option<Vec<_>>>()?
            .into_iter()
            .max()
    };
    let long_gone = |at: DateTime<Utc>| {
        now.signed_duration_since(at) >= Duration::days(setting.absent_days.max(MIN_ABSENT_DAYS))
    };
    // Newer versions of the same driver, and the one of them a connected device uses.
    let me = (version, p.date.as_deref());
    let newer_ones: Vec<usize> = members
        .iter()
        .copied()
        .filter(|&m| {
            let q = &facts.packages[m];
            m != i
                && q.version
                    .as_deref()
                    .is_some_and(|v| newer((v, q.date.as_deref()), me))
        })
        .collect();
    let present = newer_ones
        .iter()
        .find(|&&m| users[m].iter().any(|n| n.present))
        .and_then(|&m| facts.packages[m].version.clone());
    let selected;
    if !mine.is_empty() {
        let Some(at) = gone_since(mine) else {
            return kept(r, Why::RecentlyConnected);
        };
        r.last_connected = Some(at.format("%Y-%m-%d").to_string());
        if !long_gone(at) {
            return kept(r, Why::RecentlyConnected);
        }
        // With a newer version in use this is also an older version, so the newest of them stay.
        r.newer = present;
        r.why = Why::HardwareGone;
        selected = setting.absent_hardware;
    } else {
        let absent: Vec<&Node> = newer_ones
            .iter()
            .flat_map(|&m| users[m].iter().copied())
            .collect();
        // Another version of the same driver that is in use although it is older: Windows or a
        // person went back to it, so this isn't an old version.
        let in_family = members.iter().any(|&m| users[m].iter().any(|n| n.present));
        if let Some(v) = present {
            r.newer = Some(v);
            r.why = Why::Superseded;
            selected = setting.superseded;
        } else if let (false, false, Some(at)) = (in_family, absent.is_empty(), gone_since(&absent))
        {
            // Older versions of a driver whose hardware is gone go with it.
            r.last_connected = Some(at.format("%Y-%m-%d").to_string());
            if !long_gone(at) {
                return kept(r, Why::RecentlyConnected);
            }
            r.why = Why::HardwareGone;
            selected = setting.absent_hardware;
        } else {
            return kept(r, Why::Undetermined);
        }
    }
    if facts.restart_pending {
        return kept(r, Why::RestartPending);
    }
    if !selected {
        return kept(r, Why::NotSelected);
    }
    let records: Vec<&Node> = mine.iter().copied().filter(|n| !n.forgotten).collect();
    if !records.is_empty() {
        if !setting.remove_device_records || !records.iter().all(|n| forgettable(n, p)) {
            return kept(r, Why::DeviceRecord);
        }
        r.devices = records
            .iter()
            .map(|n| n.name.as_ref().unwrap_or(&n.instance_id).clone())
            .take(MAX_DEVICE_NAMES)
            .collect();
    }
    r.verdict = Verdict::Removable;
    r
}

/// Whether an absent device's record may be removed with this package: a kind of device people
/// plug in, whose record names exactly this driver and nothing else. The caller has checked that
/// it has been gone long enough.
fn forgettable(n: &Node, p: &Package) -> bool {
    let class = lower(&n.class);
    let id = n.instance_id.to_uppercase();
    !n.present
        && FORGETTABLE_CLASSES.contains(&class.as_str())
        && !FIXED_ENUMERATORS.iter().any(|e| id.starts_with(e))
        && n.inf.as_ref().is_some_and(|i| same(i, &p.inf))
        && n.extensions.is_empty()
        && match (&n.driver_version, &p.version) {
            (Some(a), Some(b)) => compare_versions(a, b).is_eq(),
            _ => false,
        }
}

/// Windows' records of absent devices that name this package.
pub fn records<'a>(facts: &'a Facts, inf: &str) -> Vec<&'a Node> {
    facts
        .nodes
        .iter()
        .filter(|n| !n.present && !n.forgotten)
        .filter(|n| n.inf.iter().chain(&n.extensions).any(|i| same(i, inf)))
        .collect()
}

/// The packages that may go, those a device's record names or named last: they are what tells
/// that older versions of the same driver are old.
pub fn removable(facts: &Facts, plan: &[StorePackage]) -> Vec<PackageRef> {
    let bound = |inf: &str| {
        facts
            .nodes
            .iter()
            .any(|n| n.inf.iter().chain(&n.extensions).any(|i| same(i, inf)))
    };
    let mut l: Vec<(bool, PackageRef)> = plan
        .iter()
        .filter(|p| p.verdict == Verdict::Removable)
        .filter_map(|p| Some((bound(&p.inf), PackageRef::of(p)?)))
        .collect();
    l.sort();
    l.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const STORE: &str = r"C:\Windows\System32\DriverStore\FileRepository";

    fn now() -> DateTime<Utc> {
        "2026-12-25T00:00:00Z".parse().unwrap()
    }

    fn pkg(n: u32, name: &str, version: &str, date: &str) -> Package {
        Package {
            inf: format!("oem{n}.inf"),
            original_name: format!("{name}.inf"),
            folder: format!(r"{STORE}\{name}.inf_amd64_{n:04}"),
            provider: Some("Intel".into()),
            class: Some("Net".into()),
            version: Some(version.into()),
            date: Some(date.into()),
            size: Some(1000),
            boot_critical: Some(false),
        }
    }

    fn node(id: &str, inf: &str, absent_days: Option<i64>) -> Node {
        Node {
            instance_id: id.into(),
            present: absent_days.is_none(),
            inf: Some(inf.into()),
            extensions: vec![],
            absent_since: absent_days.map(|d| now() - Duration::days(d)),
            ..Default::default()
        }
    }

    /// An unplugged device whose record may go with version `version` of its driver.
    fn unplugged(id: &str, inf: &str, version: &str, days: i64) -> Node {
        Node {
            class: Some("Media".into()),
            name: Some(format!("Device {id}")),
            driver_version: Some(version.into()),
            ..node(id, inf, Some(days))
        }
    }

    fn with_records() -> Setting {
        Setting::from_value(&json!({"mode": "remove", "remove_device_records": true}))
    }

    fn facts(packages: Vec<Package>, nodes: Vec<Node>) -> Facts {
        Facts {
            packages,
            nodes,
            service_paths: Some(vec![]),
            printer_infs: Some(vec![]),
            ..Default::default()
        }
    }

    /// `nic` versions 1 to 4, the newest in use.
    fn four() -> Facts {
        facts(
            vec![
                pkg(1, "nic", "1.0", "2023-01-01"),
                pkg(2, "nic", "2.0", "2024-01-01"),
                pkg(3, "nic", "3.0", "2025-01-01"),
                pkg(4, "nic", "4.0", "2026-01-01"),
            ],
            vec![node("PCI\\NIC", "OEM4.INF", None)],
        )
    }

    fn whys(f: &Facts, s: &Setting) -> Vec<Why> {
        plan(f, s, now()).into_iter().map(|p| p.why).collect()
    }

    #[test]
    fn superseded_versions_go_and_the_previous_one_stays() {
        let f = four();
        let p = plan(&f, &Setting::default(), now());
        assert_eq!(
            p.iter().map(|p| p.why).collect::<Vec<_>>(),
            [Why::Superseded, Why::Superseded, Why::Previous, Why::InUse]
        );
        assert_eq!(p[0].newer.as_deref(), Some("4.0"));
        assert_eq!(p[0].verdict, Verdict::Removable);
        assert_eq!(p[2].verdict, Verdict::Kept);
        let two = Setting {
            keep_previous: 2,
            ..Default::default()
        };
        assert_eq!(
            whys(&f, &two),
            [Why::Superseded, Why::Previous, Why::Previous, Why::InUse]
        );
        // Never none, whatever a policy says.
        let none = Setting::from_value(&json!({"keep_previous": 0}));
        assert_eq!(whys(&f, &none)[2], Why::Previous);
    }

    /// The date decides, as for updates: makers number their lines differently.
    #[test]
    fn the_previous_version_is_the_one_before_by_date() {
        let mut f = four();
        f.packages[0].version = Some("30.0".into());
        assert_eq!(whys(&f, &Setting::default())[0], Why::Superseded);
        assert_eq!(whys(&f, &Setting::default())[2], Why::Previous);
    }

    #[test]
    fn a_driver_gone_back_to_doesnt_make_the_newer_one_old() {
        let mut f = four();
        f.nodes[0].inf = Some("oem2.inf".into());
        assert_eq!(
            whys(&f, &Setting::default()),
            [
                Why::Previous,
                Why::InUse,
                Why::Undetermined,
                Why::Undetermined
            ]
        );
    }

    /// Network filters, antivirus and others never bind to a device: that isn't evidence.
    #[test]
    fn a_package_no_device_ever_used_stays() {
        let f = facts(vec![pkg(7, "npcap", "1.8", "2020-01-01")], vec![]);
        let p = plan(&f, &Setting::default(), now());
        assert_eq!(p[0].verdict, Verdict::Kept);
        assert_eq!(p[0].why, Why::Undetermined);
    }

    #[test]
    fn hardware_must_be_gone_for_the_grace_period() {
        let f = |days| {
            facts(
                vec![pkg(5, "dock", "1.0", "2024-01-01")],
                vec![node("USB\\DOCK", "oem5.inf", Some(days))],
            )
        };
        let s = Setting::default();
        assert_eq!(whys(&f(89), &s), [Why::RecentlyConnected]);
        // Windows doesn't delete a package that a device's record names, connected or not.
        assert_eq!(whys(&f(90), &s), [Why::DeviceRecord]);
        let p = &plan(&f(100), &s, now())[0];
        assert_eq!(p.verdict, Verdict::Kept);
        assert_eq!(p.last_connected.as_deref(), Some("2026-09-16"));
        // One device not known to be gone long enough keeps the package for all.
        let mut two = f(400);
        two.nodes.push(Node {
            absent_since: None,
            ..node("USB\\DOCK2", "oem5.inf", Some(1))
        });
        assert_eq!(whys(&two, &s), [Why::RecentlyConnected]);
        two.nodes[1].present = true;
        assert_eq!(whys(&two, &s), [Why::InUse]);
        // The grace period can't be made shorter than 30 days.
        let zero = Setting::from_value(&json!({"absent_days": 0}));
        assert_eq!(whys(&f(29), &zero), [Why::RecentlyConnected]);
    }

    #[test]
    fn older_versions_go_with_hardware_that_is_gone() {
        let mut f = four();
        f.nodes = vec![node("USB\\NIC", "oem4.inf", Some(200))];
        // The one the device's record names stays, and is what tells the others are old.
        let all = [
            Why::HardwareGone,
            Why::HardwareGone,
            Why::HardwareGone,
            Why::DeviceRecord,
        ];
        assert_eq!(whys(&f, &Setting::default()), all);
        assert_eq!(
            removable(&f, &plan(&f, &Setting::default(), now())).len(),
            3
        );
        f.nodes[0].absent_since = Some(now() - Duration::days(5));
        assert_eq!(whys(&f, &Setting::default()), [Why::RecentlyConnected; 4]);
    }

    #[test]
    fn a_device_record_goes_only_where_the_policy_says_so() {
        assert!(!Setting::default().remove_device_records);
        let all = Setting::from_value(&json!({"mode": "remove", "absent_hardware": true}));
        assert!(!all.remove_device_records, "never implied");
        let f = facts(
            vec![
                pkg(5, "dock", "1.0", "2024-01-01"),
                pkg(6, "dock", "2.0", "2025-01-01"),
            ],
            vec![unplugged(r"USB\DOCK", "oem6.inf", "2.0.0.0", 100)],
        );
        assert_eq!(whys(&f, &all), [Why::HardwareGone, Why::DeviceRecord]);
        let p = plan(&f, &with_records(), now());
        assert_eq!(p[1].verdict, Verdict::Removable);
        assert_eq!(p[1].why, Why::HardwareGone);
        assert_eq!(p[1].devices, [r"Device USB\DOCK"]);
        assert!(p[0].devices.is_empty());
        // The one the record names goes last: it is what tells the other is old.
        assert_eq!(removable(&f, &p).last().unwrap().inf, "oem6.inf");
        assert_eq!(records(&f, "OEM6.inf").len(), 1);
        // Without cleaning up after absent hardware it has nothing to do.
        let mut off = with_records();
        off.absent_hardware = false;
        assert_eq!(whys(&f, &off), [Why::NotSelected; 2]);
    }

    #[test]
    fn records_that_cant_be_judged_stay() {
        let why = |change: &dyn Fn(&mut Facts)| {
            let mut f = facts(
                vec![pkg(5, "dock", "1.0", "2024-01-01")],
                vec![unplugged(r"USB\DOCK", "oem5.inf", "1.0", 100)],
            );
            change(&mut f);
            whys(&f, &with_records())[0]
        };
        assert_eq!(why(&|_| {}), Why::HardwareGone);
        assert_eq!(
            why(&|f| f.nodes[0].absent_since = Some(now() - Duration::days(89))),
            Why::RecentlyConnected
        );
        assert_eq!(
            why(&|f| f.nodes[0].absent_since = None),
            Why::RecentlyConnected
        );
        assert_eq!(why(&|f| f.nodes[0].present = true), Why::InUse);
        assert_eq!(
            why(&|f| f.packages[0].boot_critical = Some(true)),
            Why::BootCritical
        );
        for class in [
            "Net",
            "System",
            "HDC",
            "SCSIAdapter",
            "DiskDrive",
            "Volume",
            "USB",
            "Bluetooth",
            "Processor",
            "SoftwareComponent",
            "SomeMakersOwn",
        ] {
            assert_eq!(
                why(&|f| f.nodes[0].class = Some(class.into())),
                Why::DeviceRecord,
                "{class}"
            );
        }
        assert_eq!(why(&|f| f.nodes[0].class = None), Why::DeviceRecord);
        for id in [r"ROOT\MEDIA\0000", r"SWD\MMDEVAPI\X", r"acpi\pnp0501\1"] {
            assert_eq!(
                why(&|f| f.nodes[0].instance_id = id.into()),
                Why::DeviceRecord,
                "{id}"
            );
        }
        // Not known to have used exactly this package.
        assert_eq!(
            why(&|f| f.nodes[0].driver_version = None),
            Why::DeviceRecord
        );
        assert_eq!(
            why(&|f| f.nodes[0].driver_version = Some("1.1".into())),
            Why::DeviceRecord
        );
        assert_eq!(
            why(&|f| f.nodes[0].extensions = vec!["oem9.inf".into()]),
            Why::DeviceRecord
        );
        // One of two records that must stay keeps the package, and so the other record.
        assert_eq!(
            why(&|f| f.nodes.push(Node {
                class: Some("Net".into()),
                ..unplugged(r"USB\NIC", "oem5.inf", "1.0", 200)
            })),
            Why::DeviceRecord
        );
    }

    /// A stop between the record and the package: the package can still go.
    #[test]
    fn a_removed_record_still_tells_that_its_driver_is_old() {
        let mut f = facts(
            vec![pkg(5, "dock", "1.0", "2024-01-01")],
            vec![unplugged(r"USB\DOCK", "oem5.inf", "1.0", 100)],
        );
        f.nodes[0].forgotten = true;
        let p = plan(&f, &Setting::default(), now());
        assert_eq!(p[0].why, Why::HardwareGone);
        assert!(p[0].devices.is_empty());
        assert!(records(&f, "oem5.inf").is_empty());
    }

    /// The last older version stays also where a device that is long gone used it: the connected
    /// device may have to go back to it.
    #[test]
    fn the_previous_version_stays_though_its_own_device_is_gone() {
        let mut f = four();
        f.packages.drain(..2);
        f.nodes.push(node("PCI\\OLDNIC", "oem3.inf", Some(400)));
        assert_eq!(whys(&f, &Setting::default()), [Why::Previous, Why::InUse]);
        // With a newer one to go back to, it may go.
        f = four();
        f.nodes.push(node("PCI\\OLDNIC", "oem2.inf", Some(400)));
        assert_eq!(
            whys(&f, &Setting::default()),
            [
                Why::Superseded,
                Why::DeviceRecord,
                Why::Previous,
                Why::InUse
            ]
        );
    }

    #[test]
    fn whatever_is_needed_stays() {
        let first = |change: &dyn Fn(&mut Facts)| {
            let mut f = four();
            change(&mut f);
            whys(&f, &Setting::default())[0]
        };
        assert_eq!(first(&|_| {}), Why::Superseded);
        assert_eq!(
            first(&|f| f.packages[0].boot_critical = Some(true)),
            Why::BootCritical
        );
        assert_eq!(
            first(&|f| f.packages[0].boot_critical = None),
            Why::Undetermined
        );
        assert_eq!(
            first(&|f| f.nodes[0].extensions = vec!["oem1.inf".into()]),
            Why::InUse
        );
        assert_eq!(
            first(&|f| {
                let _ = f.mydm_infs.insert("OEM1.inf".into());
            }),
            Why::Mydm
        );
        assert_eq!(
            first(&|f| {
                let _ = f.approved_versions.insert("1.0".into());
            }),
            Why::Mydm
        );
        assert_eq!(
            first(&|f| f.printer_infs = Some(vec![format!(r"{STORE}\NIC.inf_amd64_0001\nic.inf")])),
            Why::Printer
        );
        assert_eq!(
            first(&|f| f.service_paths = Some(vec![
                r"\SystemRoot\System32\DriverStore\FileRepository\nic.inf_amd64_0001\svc.exe -k"
                    .into()
            ])),
            Why::Service
        );
        assert_eq!(first(&|f| f.service_paths = None), Why::Undetermined);
        assert_eq!(first(&|f| f.restart_pending = true), Why::RestartPending);
        assert_eq!(first(&|f| f.packages[0].version = None), Why::Undetermined);
        assert_eq!(
            first(&|f| f
                .packages
                .iter_mut()
                .for_each(|p| p.class = Some("Firmware".into()))),
            Why::Firmware
        );
        // Another maker's file of the same name is another driver.
        assert_eq!(
            first(&|f| f.packages[0].provider = Some("Other".into())),
            Why::Undetermined
        );
        // Printer drivers that couldn't be listed: only printer packages wait for that.
        assert_eq!(first(&|f| f.printer_infs = None), Why::Superseded);
        assert_eq!(
            first(&|f| {
                f.printer_infs = None;
                f.packages
                    .iter_mut()
                    .for_each(|p| p.class = Some("Printer".into()));
            }),
            Why::Undetermined
        );
    }

    #[test]
    fn kinds_the_policy_leaves_out_stay() {
        let f = four();
        let s = Setting::from_value(&json!({"mode": "remove", "superseded": false}));
        assert_eq!(s.mode, Mode::Remove);
        assert_eq!(
            whys(&f, &s),
            [
                Why::NotSelected,
                Why::NotSelected,
                Why::Previous,
                Why::InUse
            ]
        );
        // A mode this agent doesn't know removes nothing.
        assert_eq!(
            Setting::from_value(&json!({"mode": "everything"})).mode,
            Mode::Report
        );
    }

    #[test]
    fn a_reused_number_is_another_package() {
        let f = four();
        let p = plan(&f, &Setting::default(), now());
        let r = PackageRef::of(&p[0]).unwrap();
        assert!(r.names(&p[0]));
        let mut other = p[0].clone();
        other.original_name = "audio.inf".into();
        assert!(!r.names(&other));
        other = p[0].clone();
        other.version = Some("1.1".into());
        assert!(!r.names(&other));
    }

    #[test]
    fn sections_are_checked() {
        let f = four();
        let d = DriverStore {
            packages: plan(&f, &Setting::default(), now()),
            ..Default::default()
        };
        let v = serde_json::to_value(&d).unwrap();
        assert_eq!(parse(&v).unwrap(), d);
        assert!(parse(&json!([])).is_err());
        // Windows' own drivers are never listed.
        let own = json!({"packages": [{"inf": "usbhub3.inf", "original_name": "usbhub3.inf",
            "verdict": "removable", "why": "superseded"}]});
        assert!(parse(&own).is_err());
        // A newer agent's fields and reasons.
        let newer = json!({"later": 1, "packages": [{"inf": "oem1.inf", "original_name": "a.inf",
            "verdict": "perhaps", "why": "later", "more": true}]});
        let d = parse(&newer).unwrap();
        assert_eq!(d.packages[0].verdict, Verdict::Unknown);
        assert_eq!(d.packages[0].why, Why::Unknown);
        for (s, ok) in [
            ("oem1.inf", true),
            ("OEM12.INF", true),
            ("oem.inf", false),
            ("oem1a.inf", false),
            ("disk.inf", false),
            (r"..\oem1.inf", false),
        ] {
            assert_eq!(is_oem_inf(s), ok, "{s}");
        }
    }
}
