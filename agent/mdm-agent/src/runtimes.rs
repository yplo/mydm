// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Shared runtimes on this device (docs/design/runtime-templates.md): which version of the Visual
//! C++ redistributable, .NET or .NET Framework is installed, from the registry keys Microsoft's
//! installers keep for exactly this question, and what `mdm_core::runtimes` needs to know about
//! the device. The names in Installed apps are not used: they change between versions, and
//! Visual Studio, the .NET SDK and Windows itself bring runtimes without such an entry.

use crate::sys::{RegValue, Sys};
use mdm_core::runtimes::{self, Device, Kind, Runtime};
use mdm_core::Platform;
use serde_json::Value;
use std::path::Path;

/// 64-bit and 32-bit view; a 32-bit Windows has only the first.
const VIEWS: [&str; 2] = [r"HKLM\SOFTWARE", r"HKLM\SOFTWARE\WOW6432Node"];

/// This device, as a runtime's releases and processors are checked against.
pub fn device(sys: &dyn Sys) -> Device {
    let cpu = crate::cpu::native(sys);
    if sys.platform() == Platform::Windows {
        let os = crate::plugins::services::os_facts(sys);
        return Device {
            os_id: "windows".into(),
            os_version: match os.build {
                0 => String::new(),
                b => b.to_string(),
            },
            server: os.role != "workstation",
            cpu,
        };
    }
    let text = ["/etc/os-release", "/usr/lib/os-release"]
        .iter()
        .find_map(|p| sys.read_string(Path::new(p)).ok().flatten())
        .unwrap_or_default();
    let field = |key: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('='))
            .map(|v| v.trim().trim_matches(['"', '\'']).to_string())
            .unwrap_or_default()
    };
    Device {
        os_id: field("ID").to_ascii_lowercase(),
        os_version: field("VERSION_ID"),
        server: false,
        cpu,
    }
}

/// Whether a `desktop.runtime@1` value is for this device, for code that has no `Sys` (the
/// content cache: a package for another release is never downloaded). True when it can't be told;
/// the plugin then reports why.
pub fn fits_here(value: &Value) -> bool {
    static DEVICE: std::sync::OnceLock<Device> = std::sync::OnceLock::new();
    let d = DEVICE.get_or_init(|| device(&crate::sys::OsSys::new()));
    Runtime::of(value).map_or(true, |r| r.misfit(d).is_none())
}

fn dword(sys: &dyn Sys, key: &str, name: &str) -> Option<u32> {
    match sys.reg_get(key, name) {
        Ok(Some(RegValue::Dword(d))) => Some(d),
        _ => None,
    }
}

/// The newest installed version of a runtime on this Windows; `None` when there is none. `arch`
/// is the runtime's own processor. For .NET only versions with the same major as `wanted` count,
/// without previews. .NET Framework answers with its `Release` number.
pub fn installed(sys: &dyn Sys, kind: Kind, arch: &str, wanted: &str) -> Option<String> {
    if sys.platform() != Platform::Windows {
        return None;
    }
    let newest = |found: Vec<String>| {
        found.into_iter().reduce(|a, b| {
            if runtimes::new_enough(kind, &a, &b) {
                a
            } else {
                b
            }
        })
    };
    let framework = match kind {
        Kind::Vcredist => {
            return newest(
                VIEWS
                    .iter()
                    .map(|v| format!(r"{v}\Microsoft\VisualStudio\14.0\VC\Runtimes\{arch}"))
                    .filter(|k| dword(sys, k, "Installed") == Some(1))
                    .filter_map(|k| match sys.reg_get(&k, "Version") {
                        Ok(Some(RegValue::String(v))) => {
                            Some(v.trim_start_matches(['v', 'V']).to_string())
                        }
                        _ => None,
                    })
                    .collect(),
            );
        }
        Kind::DotnetFramework => {
            return dword(
                sys,
                r"HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full",
                "Release",
            )
            .map(|r| r.to_string());
        }
        Kind::Dotnet => "Microsoft.NETCore.App",
        Kind::DotnetDesktop => "Microsoft.WindowsDesktop.App",
        Kind::Aspnetcore => "Microsoft.AspNetCore.App",
        // Found as applications are (`plugins::runtimes`).
        Kind::Package | Kind::Unknown => return None,
    };
    newest(
        VIEWS
            .iter()
            .flat_map(|v| {
                let key =
                    format!(r"{v}\dotnet\Setup\InstalledVersions\{arch}\sharedfx\{framework}");
                sys.reg_values(&key).unwrap_or_default()
            })
            .filter(|v| !v.contains('-') && runtimes::major(v) == runtimes::major(wanted))
            .collect(),
    )
}

/// Whether what is installed is enough for `r` at version `wanted`.
pub fn enough(r: &Runtime, installed: &str, wanted: &str) -> bool {
    match (r.runtime, r.release) {
        (Kind::DotnetFramework, Some(min)) => {
            installed.parse::<u32>().is_ok_and(|have| have >= min)
        }
        // Without the number there is nothing to compare a `Release` with.
        (Kind::DotnetFramework, None) => false,
        (k, _) => runtimes::new_enough(k, installed, wanted),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sys::FakeSys;

    pub(crate) fn dotnet(sys: &FakeSys, arch: &str, framework: &str, version: &str) {
        sys.reg_set(
            &format!(
                r"HKLM\SOFTWARE\WOW6432Node\dotnet\Setup\InstalledVersions\{arch}\sharedfx\{framework}"
            ),
            version,
            &RegValue::Dword(1),
        )
        .unwrap();
    }

    pub(crate) fn vcredist(sys: &FakeSys, view: &str, arch: &str, version: &str) {
        let k = format!(r"{view}\Microsoft\VisualStudio\14.0\VC\Runtimes\{arch}");
        sys.reg_set(&k, "Installed", &RegValue::Dword(1)).unwrap();
        sys.reg_set(&k, "Version", &RegValue::String(version.into()))
            .unwrap();
    }

    #[test]
    fn finds_runtimes_in_the_registry() {
        let sys = FakeSys::new(Platform::Windows);
        assert_eq!(installed(&sys, Kind::Vcredist, "x64", "14.0"), None);
        vcredist(&sys, VIEWS[1], "X64", "v14.44.35211.00");
        vcredist(&sys, VIEWS[0], "X64", "v14.52.37029.00");
        assert_eq!(
            installed(&sys, Kind::Vcredist, "x64", "14.0").as_deref(),
            Some("14.52.37029.00"),
            "the newer of both views"
        );
        assert_eq!(installed(&sys, Kind::Vcredist, "x86", "14.0"), None);

        let fw = "Microsoft.WindowsDesktop.App";
        for v in ["9.0.23", "10.0.9", "10.0.16", "10.0.17-servicing.1"] {
            dotnet(&sys, "x64", fw, v);
        }
        let at = |w: &str| installed(&sys, Kind::DotnetDesktop, "x64", w);
        assert_eq!(at("10.0.16.50000").as_deref(), Some("10.0.16"));
        assert_eq!(at("9.0.1").as_deref(), Some("9.0.23"));
        assert_eq!(at("11.0.1"), None);
        assert_eq!(installed(&sys, Kind::Dotnet, "x64", "10.0.16"), None);

        sys.reg_set(
            r"HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full",
            "Release",
            &RegValue::Dword(534296),
        )
        .unwrap();
        assert_eq!(
            installed(&sys, Kind::DotnetFramework, "x64", "4.8").as_deref(),
            Some("534296")
        );
    }

    #[test]
    fn reads_the_linux_release() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put(
            "/etc/os-release",
            "NAME=\"Rocky Linux\"\nVERSION_ID=\"9.6\"\nID=\"rocky\"\nID_LIKE=\"rhel fedora\"\n",
        );
        let d = device(&sys);
        assert_eq!((d.os_id.as_str(), d.os_version.as_str()), ("rocky", "9.6"));
    }
}
