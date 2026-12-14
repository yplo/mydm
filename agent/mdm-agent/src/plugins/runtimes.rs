// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.runtime@1`: keep one shared runtime (Visual C++, .NET, ASP.NET Core, .NET Framework)
//! installed and current (docs/design/runtime-templates.md). The package fields and installers
//! are those of `desktop.applications@1`; what differs is the decision:
//! - a device whose release or processor the setting doesn't name reports `unsupported`;
//! - an equal or newer copy is enough, whoever installed it, and is never replaced;
//! - nothing is ever removed: other programs use the runtime.

use super::applications::{self as apps};
use super::{Applied, Plugin};
use crate::app_origin::carried;
use crate::runtimes;
use crate::sys::Sys;
use mdm_core::policy::SettingState;
use mdm_core::runtimes::{Kind, Runtime};
use mdm_core::Platform;
use serde_json::{json, Value};

pub struct Runtimes;

fn state(state: SettingState, detail: String, record: Option<Value>) -> Applied {
    Applied {
        state,
        detail: Some(detail),
        record,
    }
}

impl Plugin for Runtimes {
    fn name(&self) -> &'static str {
        mdm_core::runtimes::TYPE_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let (r, a) = match (Runtime::of(value), apps::parse(value)) {
            (Ok(r), Ok(a)) => (r, a),
            (Err(e), _) | (_, Err(e)) => return Applied::failed(e, prev.cloned()),
        };
        if r.runtime == Kind::Unknown {
            return state(
                SettingState::Unsupported,
                "this agent doesn't know this runtime".into(),
                prev.cloned(),
            );
        }
        let misfit = r
            .misfit(&runtimes::device(sys))
            .or_else(|| apps::fits(sys, &a.format).err())
            .or_else(|| crate::cpu::mismatch(sys, value));
        if let Some(why) = misfit {
            return state(SettingState::Unsupported, why, prev.cloned());
        }
        let Some(wanted) = a.version.clone() else {
            return Applied::failed("`version` is required", prev.cloned());
        };
        let windows = sys.platform() == Platform::Windows;
        let find = || {
            if windows && r.runtime == Kind::Package {
                // A newer version brought by the program's own updater has another product code,
                // so an MSI is looked up by its name as well.
                apps::detect(sys, &a).or_else(|| {
                    let named = apps::probe("exe", None, None, Some(a.name.clone()), true);
                    (a.format == "msi")
                        .then(|| apps::detect(sys, &named))
                        .flatten()
                })
            } else if windows {
                runtimes::installed(sys, r.runtime, &r.arch, &wanted)
            } else {
                apps::detect(sys, &a)
            }
        };
        let enough = |have: &str| {
            if windows {
                runtimes::enough(&r, have, &wanted)
            } else {
                !apps::version_older(have, &wanted)
            }
        };
        let found = find();
        let mut rec = json!({
            "installed_version": found,
            "origin": carried(prev, found.as_deref(), apps::origin(value, &a)),
        });
        if found.as_deref().is_some_and(enough) {
            return Applied::ok(false, Some(rec));
        }
        // The installer finished and asked for a restart: not run again before it.
        let boot = sys.boot_time();
        let waiting = json!({"sha256": a.sha256, "boot": boot});
        if boot.is_some() && prev.is_some_and(|p| p["restart"] == waiting) {
            rec["restart"] = waiting;
            rec["origin"] = prev.map(|p| p["origin"].clone()).unwrap_or_default();
            return state(
                SettingState::Pending,
                "installed; a restart completes it".into(),
                Some(rec),
            );
        }
        if a.local_path.is_none() {
            return state(
                SettingState::Pending,
                "waiting for the package to download".into(),
                Some(rec),
            );
        }
        if let Some(from) = &found {
            if let Some(held) = apps::held(id, from, Some(&wanted), rec.clone()) {
                return held;
            }
        }
        let note = match apps::install(sys, &a) {
            Ok(note) => note,
            Err(e) => return Applied::failed(e, Some(rec)),
        };
        let after = find();
        rec["installed_version"] = json!(after);
        if after.as_deref().is_some_and(enough) {
            rec["origin"] = apps::origin_now(apps::origin(value, &a), after.as_ref());
            let mut ok = Applied::ok(true, Some(rec));
            ok.detail = note;
            return ok;
        }
        if let Some(note) = note {
            rec["origin"] = apps::origin_now(apps::origin(value, &a), None);
            if boot.is_some() {
                rec["restart"] = waiting;
            }
            return state(SettingState::Pending, note, Some(rec));
        }
        rec["origin"] = Value::Null;
        Applied::failed(
            match after {
                Some(v) => format!("installed, but the version is {v} (wanted {wanted})"),
                None => format!("the installer finished but {} is not detected", a.name),
            },
            Some(rec),
        )
    }
    fn remove(&self, _sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtimes::tests::vcredist;
    use crate::sys::{FakeSys, RegValue};
    use crate::winver::fake_build;

    fn pc(build: u32, cpu: &str) -> FakeSys {
        let sys = FakeSys::new(Platform::Windows);
        fake_build(&sys, build);
        sys.reg_set(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "PROCESSOR_ARCHITECTURE",
            &RegValue::String(cpu.into()),
        )
        .unwrap();
        sys
    }

    fn vc(version: &str, min: Option<&str>, max: Option<&str>) -> Value {
        json!({
            "name": "Visual C++ runtime (x64)", "runtime": "vcredist", "arch": "x64",
            "pc_architectures": ["x86_64", "aarch64"],
            "os": [{"id": "windows", "min_version": min, "max_version": max}],
            "format": "exe", "version": version, "install_args": ["/quiet", "/norestart"],
            "display_name": "Microsoft Visual C++ v14 Redistributable (x64)",
            "mdm": {"sha256": "ab".repeat(32), "local_path": "C:\\cache\\vc.exe"}
        })
    }

    const SOFT: &str = r"HKLM\SOFTWARE";

    #[test]
    fn each_windows_takes_its_own_line() {
        let (new, old) = (
            vc("14.52.37029.0", Some("14393"), None),
            vc("14.44.35211.0", Some("7601"), Some("14392")),
        );
        for (build, takes, skips) in [(26200, &new, &old), (7601, &old, &new), (9600, &old, &new)] {
            let sys = pc(build, "AMD64");
            sys.answer("C:\\cache\\vc.exe", 0, "");
            assert_eq!(
                Runtimes.apply(&sys, "vc", skips, None).state,
                SettingState::Unsupported,
                "{build}"
            );
            assert!(sys.ran().is_empty(), "{build}: nothing runs");
            Runtimes.apply(&sys, "vc", takes, None);
            assert!(
                sys.ran().iter().any(|c| c.starts_with("C:\\cache\\vc.exe")),
                "{build}: {:?}",
                sys.ran()
            );
        }
        let x86 = pc(26200, "x86");
        assert_eq!(
            Runtimes.apply(&x86, "vc", &new, None).state,
            SettingState::Unsupported
        );
    }

    #[test]
    fn a_newer_copy_is_left_alone() {
        let sys = pc(7601, "AMD64");
        vcredist(&sys, SOFT, "X64", "v14.52.37029.00");
        let r = Runtimes.apply(&sys, "vc", &vc("14.44.35211.0", None, None), None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(sys.ran().is_empty());
    }

    #[test]
    fn a_restart_is_waited_for_once() {
        let sys = pc(26200, "AMD64");
        *sys.boot.lock().unwrap() = Some(100);
        sys.answer("C:\\cache\\vc.exe", 3010, "");
        let v = vc("14.52.37029.0", None, None);
        let first = Runtimes.apply(&sys, "vc", &v, None);
        assert_eq!(first.state, SettingState::Pending);
        let runs = sys.ran().len();
        let second = Runtimes.apply(&sys, "vc", &v, first.record.as_ref());
        assert_eq!(second.state, SettingState::Pending);
        assert_eq!(sys.ran().len(), runs, "not run again before the restart");
        *sys.boot.lock().unwrap() = Some(200);
        Runtimes.apply(&sys, "vc", &v, second.record.as_ref());
        assert!(sys.ran().len() > runs, "tried again after it");
        vcredist(&sys, SOFT, "X64", "v14.52.37029.00");
        assert_eq!(
            Runtimes.apply(&sys, "vc", &v, second.record.as_ref()).state,
            SettingState::Compliant
        );
    }

    /// Rancher Desktop updated itself: its new product code isn't the setting's, its name is.
    #[test]
    fn a_package_is_found_by_name_after_its_own_update() {
        let sys = pc(26200, "AMD64");
        let v = json!({"name": "Rancher Desktop", "runtime": "package", "arch": "x64",
            "format": "msi", "version": "1.25.0",
            "product_code": "{B589FE33-2E5E-46F2-B559-EBC1727D8CB7}",
            "mdm": {"sha256": "ab".repeat(32)}});
        assert_eq!(
            Runtimes.apply(&sys, "rd", &v, None).state,
            SettingState::Pending,
            "missing: waits for its download"
        );
        sys.answer("powershell.exe", 0, "found:1.26.0\n");
        assert_eq!(
            Runtimes.apply(&sys, "rd", &v, None).state,
            SettingState::Compliant
        );
    }

    #[test]
    fn framework_counts_by_release() {
        let sys = pc(26100, "AMD64");
        let k = r"HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full";
        let mut v = vc("4.8.1", None, None);
        v["runtime"] = json!("dotnet_framework");
        v["release"] = json!(533320);
        sys.reg_set(k, "Release", &RegValue::Dword(528040)).unwrap();
        v["mdm"].as_object_mut().unwrap().remove("local_path");
        assert_eq!(
            Runtimes.apply(&sys, "fx", &v, None).state,
            SettingState::Pending,
            "4.8 is older than 4.8.1"
        );
        sys.reg_set(k, "Release", &RegValue::Dword(534296)).unwrap();
        assert_eq!(
            Runtimes.apply(&sys, "fx", &v, None).state,
            SettingState::Compliant
        );
    }

    #[test]
    fn linux_takes_the_package_of_its_release() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
        sys.answer("dpkg --version", 0, "");
        sys.answer("uname -m", 0, "x86_64\n");
        sys.answer(
            "dpkg-query",
            0,
            "install ok installed\t10.0.17-0ubuntu1~24.04.1",
        );
        let v = |release: &str| {
            json!({"name": ".NET 10", "runtime": "dotnet", "arch": "x64",
                "os": [{"id": "ubuntu", "min_version": release, "max_version": release}],
                "format": "deb", "package_name": "dotnet-runtime-10.0",
                "version": "10.0.16-0ubuntu1~24.04.1", "mdm": {"sha256": "ab".repeat(32)}})
        };
        assert_eq!(
            Runtimes.apply(&sys, "n", &v("24.04"), None).state,
            SettingState::Compliant
        );
        assert_eq!(
            Runtimes.apply(&sys, "n", &v("26.04"), None).state,
            SettingState::Unsupported
        );
    }
}
