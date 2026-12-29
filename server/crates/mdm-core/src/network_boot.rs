// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Starting a computer from the network once (docs/contracts/v1.md, `network_boot_once`): for an
//! approved reinstall the agent sets UEFI's `BootNext`, which the firmware forgets after that one
//! start, so the normal boot order never changes. The firmware needs a network entry already; the
//! agent never makes one and never touches the boot order.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Capability in the `mdm` inventory section: the agent carries out `network_boot_once`.
pub const CAPABILITY: &str = "network_boot_once";

/// Inventory section with [`Report`].
pub const SECTION: &str = "network_boot";

/// How the computer starts its operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Firmware {
    Uefi,
    /// A legacy BIOS, or UEFI in compatibility mode: no standard way to choose the next start.
    Bios,
    #[default]
    #[serde(other)]
    Unknown,
}

/// The firmware's network entry the agent would use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// `0003`, as in `Boot0003`.
    pub number: String,
    /// The firmware's own name for it.
    pub name: String,
    /// 4 or 6; absent where the entry doesn't say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

/// The inventory section [`SECTION`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Report {
    #[serde(default)]
    pub firmware: Firmware,
    /// `None`: the firmware doesn't say.
    #[serde(default)]
    pub secure_boot: Option<bool>,
    #[serde(default)]
    pub entry: Option<Entry>,
    /// The firmware's settings could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// MyDM has set the next start to the network, until this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_until: Option<DateTime<Utc>>,
}

/// Why a computer can't be started from the network by MyDM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Obstacle {
    /// The agent is too old, or hasn't reported yet.
    NotReported,
    LegacyBios,
    /// The loader isn't signed for Secure Boot.
    SecureBoot,
    /// Network boot is off in the firmware, or it has no entry for it.
    NoNetworkEntry,
    Unreadable,
    #[serde(other)]
    Unknown,
}

impl Obstacle {
    /// In words, for the API's errors and the agent's answers.
    pub fn text(self) -> &'static str {
        match self {
            Obstacle::NotReported => "the agent hasn't reported whether this computer can start from the network; it may need an update",
            Obstacle::LegacyBios => "this computer starts through a legacy BIOS, which has no way to choose the next start",
            Obstacle::SecureBoot => "Secure Boot is on, and MyDM's network boot doesn't work with it yet",
            Obstacle::NoNetworkEntry => "the firmware has no network boot entry; turn on network boot (PXE) in its setup",
            Obstacle::Unreadable | Obstacle::Unknown => "the agent could not read the firmware's boot settings",
        }
    }
}

/// What stands in the way, from what the agent reported (`None`: nothing reported).
pub fn obstacle(report: Option<&Report>) -> Option<Obstacle> {
    let Some(r) = report else {
        return Some(Obstacle::NotReported);
    };
    match r.firmware {
        Firmware::Bios => Some(Obstacle::LegacyBios),
        _ if r.error.is_some() => Some(Obstacle::Unreadable),
        Firmware::Unknown => Some(Obstacle::Unreadable),
        Firmware::Uefi if r.secure_boot == Some(true) => Some(Obstacle::SecureBoot),
        Firmware::Uefi if r.entry.is_none() => Some(Obstacle::NoNetworkEntry),
        Firmware::Uefi => None,
    }
}

/// `params.action` of the command `network_boot_once`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Set,
    /// The reinstall was cancelled: take the one-time entry out again.
    Clear,
    #[serde(other)]
    Unknown,
}

/// When the computer restarts for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Restart {
    /// In a minute.
    Now,
    /// Not by MyDM: whenever somebody restarts it. Also what an unknown value means.
    #[default]
    #[serde(other)]
    Never,
}

/// `params` of the command `network_boot_once`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    pub action: Action,
    /// With `set`: the agent takes the entry out again at this time, also without the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub restart: Restart,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn obstacles_come_from_the_report() {
        let of = |v: serde_json::Value| obstacle(Some(&serde_json::from_value(v).unwrap()));
        assert_eq!(obstacle(None), Some(Obstacle::NotReported));
        assert_eq!(of(json!({"firmware": "bios"})), Some(Obstacle::LegacyBios));
        let entry = json!({"number": "0003", "name": "EFI Network"});
        assert_eq!(
            of(json!({"firmware": "uefi", "secure_boot": true, "entry": entry})),
            Some(Obstacle::SecureBoot)
        );
        assert_eq!(
            of(json!({"firmware": "uefi", "secure_boot": false})),
            Some(Obstacle::NoNetworkEntry)
        );
        // Firmware without Secure Boot doesn't name it.
        assert_eq!(of(json!({"firmware": "uefi", "entry": entry})), None);
        assert_eq!(
            of(json!({"firmware": "uefi", "entry": entry, "error": "x"})),
            Some(Obstacle::Unreadable)
        );
        assert_eq!(
            of(json!({"firmware": "coreboot"})),
            Some(Obstacle::Unreadable)
        );
    }

    #[test]
    fn unknown_values_never_restart() {
        let p: Params =
            serde_json::from_value(json!({"action": "set", "restart": "later"})).unwrap();
        assert_eq!(p.restart, Restart::Never);
        let p: Params = serde_json::from_value(json!({"action": "x"})).unwrap();
        assert_eq!((p.action, p.restart), (Action::Unknown, Restart::Never));
    }
}
