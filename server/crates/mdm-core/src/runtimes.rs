// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Shared runtimes (`desktop.runtime@1`, docs/design/runtime-templates.md): the Visual C++
//! redistributable, .NET, ASP.NET Core and .NET Framework. The rules the server and the agent
//! share: which devices a runtime package is for, and whether an installed copy is enough.
//!
//! A runtime differs from an application in two ways. A newer copy is always fine (another
//! program may have brought it), so nothing is ever put back to an older version. And which
//! version is the right one depends on the release of the operating system: Windows 7 stops at an
//! older line than Windows 11, so a setting names the releases it is for and every other device
//! reports it `unsupported`, which counts as compliant.
//!
//! The same two things are true of host packages such as Docker or a compiler, which the container
//! host templates install (`Kind::Package`, docs/design/container-hosts-and-build-runners.md).

use crate::arch;
use crate::release::compare_os_versions;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;

/// The setting type's name, without its major.
pub const TYPE_NAME: &str = "desktop.runtime";
/// The setting type.
pub const SETTING_TYPE: &str = "desktop.runtime@1";

/// Which runtime a package installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Visual C++ 2015 and later (the v14 line).
    Vcredist,
    /// .NET (`Microsoft.NETCore.App`).
    Dotnet,
    /// .NET with Windows Forms and WPF (`Microsoft.WindowsDesktop.App`).
    DotnetDesktop,
    /// ASP.NET Core (`Microsoft.AspNetCore.App`).
    Aspnetcore,
    /// .NET Framework 4.
    DotnetFramework,
    /// Any other package a whole group needs (Docker, a compiler), found as applications are.
    Package,
    #[serde(other)]
    Unknown,
}

/// One operating system a runtime is for: `windows` with build numbers, or an os-release `ID`
/// with `VERSION_ID`s; the range includes both ends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsRange {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version: Option<String>,
    /// `client` or `server` (Windows only: Windows 8 and Server 2012 have the same build).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// What a setting or a template says about the runtime it installs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Runtime {
    pub runtime: Kind,
    /// The runtime's own processor: `x64`, `x86` or `arm64`.
    pub arch: String,
    /// .NET Framework: the smallest `Release` number that counts as installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<u32>,
    /// The PCs it is for, by their own processor. Unlike `mdm.architectures` ("can run"), this
    /// names them exactly: an x86 .NET for 32-bit Windows is not wanted on every x64 PC.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pc_architectures: Vec<String>,
    /// Empty: every release of the setting's platforms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<OsRange>,
}

/// The device a setting is checked against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    /// `windows`, or the os-release `ID`.
    pub os_id: String,
    /// Windows build number or `VERSION_ID`; empty when it can't be read.
    pub os_version: String,
    pub server: bool,
    /// The processor as the OS names it; `None` when it can't be read.
    pub cpu: Option<String>,
}

impl OsRange {
    fn holds(&self, d: &Device) -> bool {
        self.id.eq_ignore_ascii_case(&d.os_id)
            && self
                .min_version
                .as_deref()
                .is_none_or(|m| compare_os_versions(&d.os_version, m) != Ordering::Less)
            && self
                .max_version
                .as_deref()
                .is_none_or(|m| compare_os_versions(&d.os_version, m) != Ordering::Greater)
            && match self.role.as_deref() {
                None => true,
                Some("server") => d.server,
                Some("client") => !d.server,
                // A role this reader doesn't know: not for this device, rather than a guess.
                Some(_) => false,
            }
    }
}

impl Runtime {
    pub fn of(value: &Value) -> Result<Runtime, String> {
        serde_json::from_value(value.clone()).map_err(|e| e.to_string())
    }

    /// Why this runtime isn't for the device; `None` when it is.
    pub fn misfit(&self, d: &Device) -> Option<String> {
        if let Some(cpu) = d.cpu.as_deref() {
            let own = arch::normalise(cpu);
            let listed = self
                .pc_architectures
                .iter()
                .any(|a| arch::normalise(a) == own && own.is_some());
            if !self.pc_architectures.is_empty() && !listed {
                return Some(format!(
                    "for {} devices; this device's processor is {}",
                    self.pc_architectures.join(", "),
                    own.unwrap_or(cpu)
                ));
            }
        }
        if self.os.is_empty()
            || self
                .os
                .iter()
                .any(|r| !d.os_version.is_empty() && r.holds(d))
        {
            return None;
        }
        Some(format!(
            "not for this release ({} {})",
            d.os_id,
            if d.os_version.is_empty() {
                "unknown version"
            } else {
                &d.os_version
            }
        ))
    }
}

/// The numbers of a version: `v14.52.37029.00` is 14, 52, 37029, 0.
fn numbers(v: &str) -> Vec<u64> {
    v.trim_start_matches(['v', 'V'])
        .split('.')
        .map(|p| {
            let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().unwrap_or(0)
        })
        .collect()
}

/// The first number of a version.
pub fn major(v: &str) -> u64 {
    numbers(v).first().copied().unwrap_or(0)
}

/// Whether `installed` is at least `wanted` for this runtime, as Windows records it. .NET's
/// installers are listed with a build number (`10.0.16.50000`) that the runtime itself doesn't
/// have (`10.0.16`), so only its three parts count; another major is another runtime.
pub fn new_enough(kind: Kind, installed: &str, wanted: &str) -> bool {
    let (mut have, mut want) = (numbers(installed), numbers(wanted));
    if matches!(kind, Kind::Dotnet | Kind::DotnetDesktop | Kind::Aspnetcore) {
        if have.first() != want.first() {
            return false;
        }
        have.truncate(3);
        want.truncate(3);
    }
    let n = have.len().max(want.len());
    have.resize(n, 0);
    want.resize(n, 0);
    have >= want
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pc(build: &str, server: bool, cpu: &str) -> Device {
        Device {
            os_id: "windows".into(),
            os_version: build.into(),
            server,
            cpu: Some(cpu.into()),
        }
    }

    #[test]
    fn versions_compare_as_windows_records_them() {
        assert!(new_enough(
            Kind::Vcredist,
            "v14.52.37029.00",
            "14.52.37029.0"
        ));
        assert!(new_enough(
            Kind::Vcredist,
            "v14.52.37029.00",
            "14.44.35211.0"
        ));
        assert!(!new_enough(
            Kind::Vcredist,
            "v14.44.35211.00",
            "14.52.37029.0"
        ));
        assert!(new_enough(Kind::DotnetDesktop, "10.0.16", "10.0.16.50000"));
        assert!(!new_enough(Kind::Dotnet, "10.0.9", "10.0.16"));
        assert!(
            !new_enough(Kind::Dotnet, "11.0.1", "10.0.16"),
            "another major is another runtime"
        );
    }

    #[test]
    fn a_runtime_names_the_releases_and_processors_it_is_for() {
        let r = Runtime::of(&json!({
            "runtime": "dotnet_desktop", "arch": "x64", "pc_architectures": ["x86_64"],
            "os": [{"id": "windows", "min_version": "14393"},
                   {"id": "windows", "min_version": "9200", "max_version": "9600", "role": "server"}]
        }))
        .unwrap();
        assert_eq!(r.misfit(&pc("26200", false, "AMD64")), None);
        assert_eq!(r.misfit(&pc("9200", true, "AMD64")), None, "Server 2012");
        assert!(r.misfit(&pc("9200", false, "AMD64")).is_some(), "Windows 8");
        assert!(r.misfit(&pc("7601", false, "AMD64")).is_some());
        assert_eq!(
            r.misfit(&pc("26200", false, "ARM64")).unwrap(),
            "for x86_64 devices; this device's processor is aarch64"
        );
        assert!(
            r.misfit(&pc("", false, "AMD64"))
                .unwrap()
                .contains("unknown version"),
            "an unreadable release is never guessed"
        );
    }

    #[test]
    fn linux_ranges_use_the_distribution() {
        let r = Runtime::of(&json!({"runtime": "dotnet", "arch": "x64",
            "os": [{"id": "rocky", "min_version": "9", "max_version": "9.99"}]}))
        .unwrap();
        let d = |id: &str, v: &str| Device {
            os_id: id.into(),
            os_version: v.into(),
            ..Default::default()
        };
        assert_eq!(r.misfit(&d("rocky", "9.6")), None);
        assert!(r.misfit(&d("rocky", "10.1")).is_some());
        assert!(r.misfit(&d("ubuntu", "24.04")).is_some());
    }

    #[test]
    fn unknown_kinds_still_parse() {
        let r = Runtime::of(&json!({"runtime": "java", "arch": "x64", "new": 1})).unwrap();
        assert_eq!(r.runtime, Kind::Unknown);
    }
}
