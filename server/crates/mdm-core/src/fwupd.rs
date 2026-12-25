// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Firmware updates on Linux through fwupd (docs/design/linux-firmware-updates-fwupd.md): the
//! inventory section `firmware`, how fwupd writes and compares versions, and the one rule by which
//! agent and server decide whether an approved firmware is an update for a device.
//!
//! A device whose agent doesn't send the section, or whose fwupd doesn't answer, counts as not
//! reported, never as up to date.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;

/// The setting type, and its name without the major.
pub const SETTING_TYPE: &str = "linux.firmware_updates@1";
pub const TYPE_NAME: &str = "linux.firmware_updates";
/// The inventory section.
pub const SECTION: &str = "firmware";
/// Bounds of the section.
pub const MAX_DEVICES: usize = 200;
pub const MAX_GUIDS: usize = 200;
const MAX_TEXT: usize = 200;

/// The inventory section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Section {
    /// Whether fwupd answered; `reason` says why not.
    #[serde(default)]
    pub answered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub devices: Vec<Device>,
}

/// One device with firmware, as fwupd lists it. Never its serial number, fwupd's device ID or
/// where it is plugged in.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Device {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// Lower case.
    #[serde(default)]
    pub guids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_raw: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_format: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
    #[serde(default)]
    pub updatable: bool,
    #[serde(default)]
    pub needs_restart: bool,
    #[serde(default)]
    pub needs_power: bool,
    /// What fwupd says about its last update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<Outcome>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Outcome {
    pub state: UpdateState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// Written at the next start.
    Pending,
    Success,
    Failed,
    NeedsReboot,
    #[serde(other)]
    Unknown,
}

impl UpdateState {
    /// fwupd 1.9 writes a number, later releases a word.
    fn read(v: &Value) -> Option<UpdateState> {
        let s = match v {
            Value::Number(n) => match n.as_u64()? {
                1 => UpdateState::Pending,
                2 => UpdateState::Success,
                3 | 5 => UpdateState::Failed,
                4 => UpdateState::NeedsReboot,
                _ => return None,
            },
            Value::String(s) => match s.replace('_', "-").as_str() {
                "pending" => UpdateState::Pending,
                "success" => UpdateState::Success,
                "failed" | "failed-transient" => UpdateState::Failed,
                "needs-reboot" => UpdateState::NeedsReboot,
                "unknown" => return None,
                _ => UpdateState::Unknown,
            },
            _ => return None,
        };
        Some(s)
    }
}

fn cut(s: &str) -> Option<String> {
    let s: String = s
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .collect();
    let s = s.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Whether a text is a GUID in lower case.
pub fn is_guid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_digit() || ('a'..='f').contains(&c),
        })
}

/// The devices in the answer of `fwupdmgr get-devices --json`.
pub fn parse_devices(json: &str) -> Result<Vec<Device>, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| format!("unexpected answer: {e}"))?;
    let list = v["Devices"]
        .as_array()
        .ok_or("unexpected answer: no list of devices")?;
    let text = |d: &Value, k: &str| d[k].as_str().and_then(cut);
    Ok(list
        .iter()
        .filter_map(|d| {
            let flags: Vec<&str> = d["Flags"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let guids: Vec<String> = d["Guid"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_ascii_lowercase)
                .filter(|g| is_guid(g))
                .take(MAX_GUIDS)
                .collect();
            if guids.is_empty() {
                return None;
            }
            // Several in newer releases, one in older ones.
            let protocols = match &d["Protocols"] {
                Value::Array(a) => a.iter().filter_map(Value::as_str).filter_map(cut).collect(),
                _ => text(d, "Protocol").into_iter().collect(),
            };
            Some(Device {
                name: text(d, "Name").unwrap_or_else(|| "Device".into()),
                vendor: text(d, "Vendor"),
                guids,
                version: text(d, "Version"),
                version_raw: d["VersionRaw"].as_u64(),
                version_format: text(d, "VersionFormat").filter(|f| f != "unknown"),
                protocols,
                updatable: flags.contains(&"updatable"),
                needs_restart: flags.contains(&"needs-reboot") || flags.contains(&"needs-shutdown"),
                needs_power: flags.contains(&"require-ac"),
                last: UpdateState::read(&d["UpdateState"]).map(|state| Outcome {
                    state,
                    error: text(d, "UpdateError"),
                }),
            })
        })
        .take(MAX_DEVICES)
        .collect())
}

/// A number as fwupd shows it in a version format; `None` for a format this build doesn't know.
pub fn version_from_u32(v: u32, format: &str) -> Option<String> {
    let b = |shift: u32| (v >> shift) & 0xff;
    let bcd = |shift: u32| ((b(shift) >> 4) & 0x0f) * 10 + (b(shift) & 0x0f);
    let low = v & 0xffff;
    Some(match format {
        "quad" => format!("{}.{}.{}.{}", b(24), b(16), b(8), b(0)),
        "triplet" => format!("{}.{}.{low}", b(24), b(16)),
        "pair" => format!("{}.{low}", v >> 16),
        "number" | "plain" => v.to_string(),
        "bcd" => format!("{}.{}.{}.{}", bcd(24), bcd(16), bcd(8), bcd(0)),
        "intel-me" => format!("{}.{}.{}.{low}", (v >> 29) + 11, b(24) & 0x1f, b(16)),
        "intel-me2" => format!("{}.{}.{}.{low}", v >> 28, b(24) & 0x0f, b(16)),
        "intel-csme19" => format!("{}.{}.{}.{low}", (v >> 29) + 19, b(24) & 0x1f, b(16)),
        "surface-legacy" => format!("{}.{}.{}", v >> 22, (v >> 10) & 0xfff, v & 0x3ff),
        "surface" => format!("{}.{}.{}", b(24), (v >> 8) & 0xffff, b(0)),
        "dell-bios" => format!("{}.{}.{}", b(16), b(8), b(0)),
        "dell-bios-msb" => format!("{}.{}.{}", b(24), b(16), b(8)),
        "compal-bios" => format!("{:02x}.{:02x}", b(8), b(0)),
        "hex" => format!("{v:#010x}"),
        _ => return None,
    })
}

/// A plain or `0x` number written out in a format; anything else, also a date such as
/// `20150915`, stays as it is.
pub fn normalize(version: &str, format: &str) -> String {
    let date = version.len() == 8 && version.starts_with("20");
    let n = match version.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => version.parse::<u32>().ok(),
    };
    n.filter(|n| *n != 0 && !date)
        .and_then(|n| version_from_u32(n, format))
        .unwrap_or_else(|| version.to_string())
}

/// The number a section starts with, and what follows it.
fn section(s: &str) -> (u64, &str) {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let n = if end == 0 {
        0
    } else {
        s[..end].parse().unwrap_or(u64::MAX)
    };
    (n, &s[end..])
}

/// Letters after a number: `~` comes before the end, the end before any letter
/// (`3~rc1` < `3` < `3a`).
fn rest(a: &str, b: &str) -> Ordering {
    let rank = |c: Option<u8>| match c {
        Some(b'~') => (0, 0),
        None => (1, 0),
        Some(c) => (2, c),
    };
    let (a, b) = (a.as_bytes(), b.as_bytes());
    (0..a.len().max(b.len()))
        .map(|i| rank(a.get(i).copied()).cmp(&rank(b.get(i).copied())))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// `version_format` of a release whose list entry names none.
pub const NO_FORMAT: &str = "unknown";

/// Two versions of one format, as fwupd compares them.
pub fn compare(a: &str, b: &str, format: &str) -> Ordering {
    if format == "plain" {
        return a.cmp(b);
    }
    let (a, b) = if format == "hex" {
        // The same number may be written with and without leading zeros.
        let n = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok();
        if let (Some(x), Some(y)) = (n(a), n(b)) {
            return x.cmp(&y);
        }
        (a, b)
    } else {
        (a, b)
    };
    let (mut x, mut y) = (a.split('.'), b.split('.'));
    loop {
        match (x.next(), y.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(p), Some(q)) => {
                let ((n, r), (m, s)) = (section(p), section(q));
                let o = n.cmp(&m).then_with(|| rest(r, s));
                if o.is_ne() {
                    return o;
                }
            }
        }
    }
}

/// The version a device runs, written in the release's format; `None` when it can't be told.
///
/// UEFI devices may show a bare number until fwupd has seen metadata for them, and with
/// `only_approved` it never does.
pub fn installed_version(d: &Device, format: &str) -> Option<String> {
    let own = d.version_format.as_deref();
    // The list doesn't say how some makers write versions: then the device's own way counts.
    if own == Some(format)
        || (format == NO_FORMAT && !matches!(own, None | Some("number") | Some("hex")))
    {
        return d.version.clone();
    }
    let untold = matches!(own, None | Some("number") | Some("hex"));
    if untold {
        if let Some(raw) = d.version_raw.and_then(|r| u32::try_from(r).ok()) {
            return version_from_u32(raw, format);
        }
        // `3.2` without a format is as good as it gets; a bare number is not.
        return d
            .version
            .as_deref()
            .map(|v| normalize(v, format))
            .filter(|v| v.contains('.') || matches!(format, "number" | "plain" | "hex"));
    }
    // Two different formats can't be compared.
    None
}

/// What the admin approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Install,
    /// Offered in the App Store, installed when a person asks.
    Optional,
    /// Back to this version, only from the versions named.
    Downgrade,
    #[serde(other)]
    Unknown,
}

/// One approved firmware in the setting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub release_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    pub guids: Vec<String>,
    /// Other parts the same PC must have, such as the maker's Secure Boot platform key: without
    /// them the firmware is another maker's, whatever `guids` says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs_guids: Vec<String>,
    pub version: String,
    #[serde(default = "plain")]
    pub version_format: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from_versions: Vec<String>,
    pub action: Action,
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    /// The approval it comes from: a new one allows one more attempt after a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<String>,
}

impl Item {
    /// What a device's one attempt is counted by.
    pub fn attempt_key(&self) -> String {
        format!(
            "{}:{}",
            self.sha256.to_ascii_lowercase(),
            self.approval.as_deref().unwrap_or_default()
        )
    }
}

fn plain() -> String {
    "plain".into()
}

fn yes() -> bool {
    true
}

fn battery() -> u8 {
    30
}

/// The value of `linux.firmware_updates@1`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Setting {
    #[serde(default = "yes")]
    pub only_approved: bool,
    #[serde(default = "battery")]
    pub min_battery_percent: u8,
    #[serde(default)]
    pub firmware: Vec<Item>,
}

/// What an approved firmware means for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fit {
    /// Another device's firmware.
    NotHere,
    /// This version or a newer one runs, or going back isn't meant for the version it runs.
    Nothing,
    /// The device runs a version that can't be compared, or fwupd can't update it: left alone.
    Unclear,
    /// To be installed over this version.
    Update { from: String },
}

/// The rule for `d`, one of the PC's devices (`all`): only a device with one of the firmware's
/// GUIDs in a PC that has the parts it needs, only from an older version, and back only from a
/// version the admin named.
pub fn fit(item: &Item, d: &Device, all: &[Device]) -> Fit {
    let has = |d: &Device, g: &String| d.guids.iter().any(|x| x.eq_ignore_ascii_case(g));
    if !item.guids.iter().any(|g| has(d, g))
        || !item
            .needs_guids
            .iter()
            .all(|g| all.iter().any(|d| has(d, g)))
    {
        return Fit::NotHere;
    }
    let Some(from) = installed_version(d, &item.version_format).filter(|_| d.updatable) else {
        return Fit::Unclear;
    };
    let order = compare(&from, &item.version, &item.version_format);
    let wanted = match item.action {
        Action::Install | Action::Optional => order.is_lt(),
        Action::Downgrade => {
            order.is_gt()
                && item
                    .from_versions
                    .iter()
                    .any(|v| compare(v, &from, &item.version_format).is_eq())
        }
        Action::Unknown => false,
    };
    if wanted {
        Fit::Update { from }
    } else {
        Fit::Nothing
    }
}

/// The first device an item is an update for, with the version it runs.
pub fn target<'a>(item: &Item, devices: &'a [Device]) -> Option<(&'a Device, String)> {
    devices.iter().find_map(|d| match fit(item, d, devices) {
        Fit::Update { from } => Some((d, from)),
        _ => None,
    })
}

/// Of several approvals for the same hardware the newest version is installed at once, not one
/// after the other; going back wins over all of them. Returns the indices to act on.
pub fn chosen(items: &[Item], devices: &[Device]) -> Vec<usize> {
    let mut out: Vec<usize> = vec![];
    for d in devices {
        let best = items
            .iter()
            .enumerate()
            .filter(|(_, i)| i.action != Action::Optional)
            .filter(|(_, i)| matches!(fit(i, d, devices), Fit::Update { .. }))
            .max_by(|(_, a), (_, b)| {
                (a.action == Action::Downgrade)
                    .cmp(&(b.action == Action::Downgrade))
                    .then_with(|| compare(&a.version, &b.version, &a.version_format))
            });
        if let Some((n, _)) = best {
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A PC with just this device.
    fn fit(i: &Item, d: &Device) -> Fit {
        super::fit(i, d, std::slice::from_ref(d))
    }

    const G: &str = "2082b5e0-7a64-478a-b1b2-e3404fab6dad";

    #[test]
    fn numbers_become_versions_as_in_fwupd() {
        for (v, f, want) in [
            (0xff01, "quad", "0.0.255.1"),
            (0xff000100, "triplet", "255.0.256"),
            (0xff000100, "number", "4278190336"),
            (0x0b32057a, "intel-me", "11.11.50.1402"),
            (0xffffffff, "intel-me", "18.31.255.65535"),
            (0xb8320d84, "intel-me2", "11.8.50.3460"),
            (0x00000741, "intel-csme19", "19.0.0.1857"),
            (0x226a4b00, "surface-legacy", "137.2706.768"),
            (0x06001988, "surface", "6.25.136"),
            (0x00ff0001, "dell-bios", "255.0.1"),
            (0x010f0201, "dell-bios-msb", "1.15.2"),
            (0xc8, "hex", "0x000000c8"),
            (0x1234, "compal-bios", "12.34"),
        ] {
            assert_eq!(version_from_u32(v, f).as_deref(), Some(want), "{v:#x} {f}");
        }
        assert_eq!(version_from_u32(1, "later"), None);
        for (v, want) in [
            ("0", "0"),
            ("0x1a", "0.0.26"),
            ("257", "0.0.257"),
            ("1.2.3", "1.2.3"),
            ("16711681", "0.255.1"),
            ("20150915", "20150915"),
            ("dave", "dave"),
            ("0x1x", "0x1x"),
        ] {
            assert_eq!(normalize(v, "triplet"), want);
        }
    }

    #[test]
    fn versions_compare_as_in_fwupd() {
        use Ordering::*;
        for (a, b, want) in [
            ("1.2.3", "1.2.3", Equal),
            ("001.002.003", "001.002.003", Equal),
            ("1.2.3", "1.2.4", Less),
            ("001.002.000", "001.002.009", Less),
            ("1.2.3", "1.2.3.1", Less),
            ("1.2.3.1", "1.2.4", Less),
            ("1.2.10", "1.2.9", Greater),
            ("1.2.3a", "1.2.3b", Less),
            ("1.2.3", "1.2.3a", Less),
            ("alpha", "beta", Less),
            ("1.2a.3", "1.2b.3", Less),
            ("1.2.3~rc1", "1.2.3", Less),
            ("1.2.3~rc2", "1.2.3~rc1", Greater),
        ] {
            assert_eq!(compare(a, b, "triplet"), want, "{a} {b}");
            assert_eq!(compare(b, a, "triplet"), want.reverse(), "{b} {a}");
        }
        assert_eq!(compare("0x00000002", "0x2", "hex"), Equal);
        // Plain versions are texts.
        assert_eq!(compare("10", "9", "plain"), Less);
    }

    #[test]
    fn devices_are_read_without_serials_from_old_and_new_releases() {
        let list = |state: Value, protocols: Value| {
            json!({"Devices": [
                {"Name": "System Firmware", "DeviceId": "abc", "Serial": "S-1", "Vendor": "Dell",
                 "Guid": [G.to_uppercase(), "not a guid"], "Version": "1.15.2",
                 "VersionFormat": "dell-bios-msb", "VersionRaw": 17760769,
                 "Flags": ["internal", "updatable", "require-ac", "needs-reboot"],
                 "UpdateState": state, "UpdateError": "no\u{0}power", "Protocols": protocols},
                {"Name": "No GUID", "Flags": []}
            ]})
            .to_string()
        };
        for state in [json!(3), json!("failed")] {
            let d = parse_devices(&list(state, json!(["org.uefi.capsule"]))).unwrap();
            assert_eq!(d.len(), 1);
            assert_eq!(d[0].guids, [G]);
            assert!(d[0].updatable && d[0].needs_power && d[0].needs_restart);
            assert_eq!(d[0].protocols, ["org.uefi.capsule"]);
            let last = d[0].last.clone().unwrap();
            assert_eq!(last.state, UpdateState::Failed);
            assert_eq!(last.error.as_deref(), Some("nopower"));
            let sent = serde_json::to_string(&d).unwrap();
            assert!(!sent.contains("S-1") && !sent.contains("abc"), "{sent}");
        }
        assert!(parse_devices("{}").is_err());
        assert!(parse_devices("No detected devices").is_err());
    }

    fn device(version: &str, format: Option<&str>, raw: Option<u64>) -> Device {
        Device {
            name: "Dock".into(),
            guids: vec![G.into()],
            version: Some(version.into()),
            version_format: format.map(str::to_string),
            version_raw: raw,
            updatable: true,
            ..Default::default()
        }
    }

    fn item(version: &str, action: Action, from: &[&str]) -> Item {
        Item {
            release_id: format!("dock-{version}"),
            name: None,
            vendor: None,
            guids: vec![G.into()],
            needs_guids: vec![],
            version: version.into(),
            version_format: "triplet".into(),
            from_versions: from.iter().map(|s| s.to_string()).collect(),
            action,
            sha256: "0".repeat(64),
            size: 1,
            approval: None,
        }
    }

    #[test]
    fn only_older_versions_of_the_same_hardware_are_updated() {
        let up = item("1.2.4", Action::Install, &[]);
        let d = |v| device(v, Some("triplet"), None);
        assert_eq!(
            fit(&up, &d("1.2.3")),
            Fit::Update {
                from: "1.2.3".into()
            }
        );
        assert_eq!(fit(&up, &d("1.2.4")), Fit::Nothing);
        assert_eq!(fit(&up, &d("1.10.0")), Fit::Nothing);
        let mut other = d("1.0.0");
        other.guids = vec!["00000000-0000-0000-0000-000000000001".into()];
        assert_eq!(fit(&up, &other), Fit::NotHere);
        let mut fixed = d("1.0.0");
        fixed.updatable = false;
        assert_eq!(fit(&up, &fixed), Fit::Unclear);
    }

    #[test]
    fn a_bare_number_is_read_in_the_releases_format_or_not_at_all() {
        let up = item("1.2.4", Action::Install, &[]);
        assert_eq!(
            fit(&up, &device("16908291", Some("number"), Some(0x01020003))),
            Fit::Update {
                from: "1.2.3".into()
            }
        );
        assert_eq!(
            fit(&up, &device("16908291", None, None)),
            Fit::Update {
                from: "1.2.3".into()
            }
        );
        // Another format says something else with the same digits.
        assert_eq!(fit(&up, &device("1.2", Some("pair"), None)), Fit::Unclear);
        assert_eq!(fit(&up, &device("20150915", None, None)), Fit::Unclear);
    }

    #[test]
    fn a_part_shared_by_makers_needs_the_makers_own() {
        // Every PC has the Secure Boot key list; the update signed by one maker is for the PCs
        // that hold that maker's platform key.
        const PK: &str = "70899466-619d-539a-a2f9-5590f5f8dd4c";
        let mut i = item("1.2.4", Action::Install, &[]);
        i.needs_guids = vec![PK.into()];
        let d = device("1.2.3", Some("triplet"), None);
        assert!(target(&i, std::slice::from_ref(&d)).is_none());
        assert!(chosen(std::slice::from_ref(&i), std::slice::from_ref(&d)).is_empty());
        let mut key = device("1", None, None);
        key.guids = vec![PK.into()];
        assert!(target(&i, &[d.clone(), key.clone()]).is_some());
        assert_eq!(chosen(&[i], &[d, key]), [0]);
    }

    #[test]
    fn without_a_format_the_devices_own_counts() {
        let mut i = item("88.4.10", Action::Install, &[]);
        i.version_format = NO_FORMAT.into();
        let d = device("88.4.9", Some("triplet"), None);
        assert!(matches!(fit(&i, &d), Fit::Update { .. }));
        assert_eq!(fit(&i, &device("9", Some("number"), None)), Fit::Unclear);
    }

    #[test]
    fn going_back_only_from_the_versions_named() {
        let back = item("1.2.2", Action::Downgrade, &["1.2.4"]);
        let d = |v| device(v, Some("triplet"), None);
        assert_eq!(
            fit(&back, &d("1.2.4")),
            Fit::Update {
                from: "1.2.4".into()
            }
        );
        assert_eq!(fit(&back, &d("1.2.3")), Fit::Nothing);
        assert_eq!(fit(&back, &d("1.2.1")), Fit::Nothing);
        assert_eq!(
            fit(&item("9.9.9", Action::Unknown, &[]), &d("1.0.0")),
            Fit::Nothing
        );
    }

    #[test]
    fn one_firmware_per_device() {
        let items = [
            item("1.2.4", Action::Install, &[]),
            item("1.3.0", Action::Install, &[]),
            item("1.4.0", Action::Optional, &[]),
            item("1.0.0", Action::Downgrade, &["1.2.0"]),
        ];
        let d = |v| device(v, Some("triplet"), None);
        assert_eq!(chosen(&items, &[d("1.1.0")]), [1]);
        assert_eq!(chosen(&items, &[d("1.2.0")]), [3]);
        assert!(chosen(&items, &[d("1.3.0")]).is_empty());
        assert_eq!(chosen(&items, &[d("1.1.0"), d("1.1.0")]), [1]);
    }
}
