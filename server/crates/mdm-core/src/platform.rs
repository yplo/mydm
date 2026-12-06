// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device platforms (`windows`, `linux`, `android`, `freebsd`) and device statuses as they appear on the
//! wire and in the database, with string parsing for both.
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Windows,
    Linux,
    Android,
    /// FreeBSD 14 and later (docs/design/freebsd-agent.md); added 5 Dec 2026, older readers map it
    /// to `Unknown`.
    Freebsd,
    /// Must-ignore: a platform this build does not know.
    #[serde(other)]
    Unknown,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Windows => "windows",
            Platform::Linux => "linux",
            Platform::Android => "android",
            Platform::Freebsd => "freebsd",
            Platform::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Platform {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "windows" => Ok(Platform::Windows),
            "linux" => Ok(Platform::Linux),
            "android" => Ok(Platform::Android),
            "freebsd" => Ok(Platform::Freebsd),
            other => Err(format!("unknown platform `{other}`")),
        }
    }
}

/// Device lifecycle state (PLAN.md, Database structure: devices.status).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceStatus {
    Pending,
    Active,
    Lost,
    Retired,
    /// Must-ignore: a status this build does not know.
    #[serde(other)]
    Unknown,
}

impl DeviceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceStatus::Pending => "pending",
            DeviceStatus::Active => "active",
            DeviceStatus::Lost => "lost",
            DeviceStatus::Retired => "retired",
            DeviceStatus::Unknown => "unknown",
        }
    }
}

impl fmt::Display for DeviceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeviceStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(DeviceStatus::Pending),
            "active" => Ok(DeviceStatus::Active),
            "lost" => Ok(DeviceStatus::Lost),
            "retired" => Ok(DeviceStatus::Retired),
            other => Err(format!("unknown device status `{other}`")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_enum_values_map_to_unknown() {
        let p: Platform = serde_json::from_str("\"ios\"").unwrap();
        assert_eq!(p, Platform::Unknown);
        let s: DeviceStatus = serde_json::from_str("\"quarantined\"").unwrap();
        assert_eq!(s, DeviceStatus::Unknown);
        assert_eq!("linux".parse::<Platform>().unwrap(), Platform::Linux);
        assert_eq!("freebsd".parse::<Platform>().unwrap(), Platform::Freebsd);
        assert_eq!(Platform::Freebsd.to_string(), "freebsd");
    }
}
