// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Copies of an app that MyDM didn't install: someone installed them by hand, or something else
//! did. A setting with `leave_manual_copies` leaves those as they are
//! (docs/design/leave-manual-copies.md, contract §73).
//!
//! What counts as MyDM's own: the setting's record says so, or the install origins
//! (crate::app_origin) name the app, whichever setting installed it. Without either the copy is
//! somebody else's, so an unclear case is left alone rather than changed.

use super::{listed, msi_version, scope, App};
use crate::plugins::Applied;
use crate::sys::Sys;
use mdm_core::Platform;
use serde_json::Value;

/// A copy as the report names it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Copy {
    pub name: String,
    /// Empty when the system doesn't say.
    pub version: String,
}

/// The setting leaves copies alone that MyDM didn't install.
pub(super) fn stays(value: &Value) -> bool {
    value["leave_manual_copies"].as_bool() == Some(true)
}

/// The setting's own record of the round before says MyDM installed or updated the app.
pub(super) fn recorded(prev: Option<&Value>) -> bool {
    prev.is_some_and(|p| p["installed_by_agent"].as_bool() == Some(true) || p["origin"].is_object())
}

/// MyDM installed the copy that is there, or an earlier version of it.
pub(super) fn ours(value: &Value, prev: Option<&Value>) -> bool {
    recorded(prev) || crate::app_origin::catalog_app(value).is_some_and(crate::app_origin::is_own)
}

/// The copy that is there for everyone. `found` is what the setting's own detection saw; it knows
/// an MSI only by the product code of the policy's version, so other versions are looked for by
/// the upgrade code in the package, then by the app's name.
pub(super) fn installed(sys: &dyn Sys, a: &App, found: Option<&str>) -> Option<Copy> {
    if let Some(v) = found {
        return Some(Copy {
            name: a.name.clone(),
            version: v.to_string(),
        });
    }
    if sys.platform() != Platform::Windows {
        return None;
    }
    if a.format == "msi" {
        let same = a
            .local_path
            .as_deref()
            .and_then(|p| upgrade_code(sys, p))
            .into_iter()
            .flat_map(|u| scope::versions_for_everyone(sys, &u))
            .find_map(|code| msi_version(sys, &code));
        if let Some(version) = same {
            return Some(Copy {
                name: a.name.clone(),
                version,
            });
        }
    }
    by_name(sys, a)
}

/// Windows ties the versions of an MSI app together by the package's upgrade code.
fn upgrade_code(sys: &dyn Sys, msi: &str) -> Option<String> {
    let ps = format!(
        "$i = New-Object -ComObject WindowsInstaller.Installer; \
         $d = $i.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $i, @('{}', 0)); \
         $v = $d.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $d, @('SELECT `Value` FROM `Property` WHERE `Property` = ''UpgradeCode''')); \
         [void]$v.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $v, $null); \
         $r = $v.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $v, $null); \
         if ($r) {{ 'upgrade:' + $r.GetType().InvokeMember('StringData', 'GetProperty', $null, $r, 1) }}",
        super::ps_quote(msi)
    );
    let o = powershell(sys, &ps)?;
    o.lines()
        .find_map(|l| l.trim().strip_prefix("upgrade:"))
        .map(|c| c.trim().to_string())
        .filter(|c| super::is_product_code(c))
}

/// Listed under Apps and features for the whole PC, by the installed name the setting gives or
/// else by the app's name, with a version or the like behind it.
fn by_name(sys: &dyn Sys, a: &App) -> Option<Copy> {
    let (name, prefix) = match &a.display_name {
        Some(n) => (n.as_str(), a.display_prefix),
        None => (a.name.as_str(), true),
    };
    let ps = format!(
        "{} | Sort-Object {{ $_.DisplayName -ne $n }} | ForEach-Object {{ 'copy:' + $_.PSChildName + [char]9 + $_.DisplayVersion + [char]9 + $_.DisplayName }}",
        listed(name, prefix)
    );
    powershell(sys, &ps)?.lines().find_map(|l| {
        let mut f = l
            .trim_end_matches('\r')
            .strip_prefix("copy:")?
            .splitn(3, '\t');
        let key = f.next()?;
        let version = f.next()?.trim().to_string();
        let name: String = f.next()?.trim().chars().take(100).collect();
        // An MSI that Windows lists only for one person isn't there for everyone.
        let o = scope::owners(sys, key);
        (o.everyone || (!o.system && o.people.is_empty())).then_some(Copy { name, version })
    })
}

fn powershell(sys: &dyn Sys, ps: &str) -> Option<String> {
    sys.run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", ps],
    )
    .ok()
    .map(|o| o.stdout)
}

/// The report for a copy that stays: in order, saying what is there and what the policy has.
pub(super) fn left_alone(copy: &Copy, target: Option<&str>, rec: Value) -> Applied {
    let mut r = Applied::ok(false, Some(rec));
    let version = match copy.version.as_str() {
        "" => String::new(),
        v => format!(" {v}"),
    };
    r.detail = Some(format!(
        "left alone: {}{version} wasn't installed by MyDM{}",
        copy.name,
        target
            .map(|t| format!(" (the policy has {t})"))
            .unwrap_or_default()
    ));
    r
}

#[cfg(test)]
mod tests {
    use super::super::{AppUpgrade, Applications};
    use super::*;
    use crate::plugins::Plugin;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;
    use serde_json::json;

    const APP: &str = "01a24a9b-2710-73f1-bc27-ad527e0dd10b";

    fn exe(leave: bool) -> Value {
        json!({"name": "Notepad++", "action": "install", "format": "exe", "version": "8.7",
               "display_name": "Notepad++", "display_name_match": "prefix", "install_args": ["/S"],
               "leave_manual_copies": leave,
               "mdm": {"app_id": APP, "sha256": "a".repeat(64), "local_path": r"C:\c\a.exe"}})
    }
    fn upgrade(leave: bool) -> Value {
        let mut v = exe(leave);
        v.as_object_mut().unwrap().remove("action");
        v["detect"] = json!({"display_names": ["Notepad++"], "match": "prefix"});
        v
    }
    fn pc(answer: &str) -> FakeSys {
        crate::app_origin::remember_own_for_test(&[]);
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 0, answer);
        sys
    }
    fn installs(sys: &FakeSys) -> bool {
        sys.ran()
            .iter()
            .any(|c| c.starts_with(r"C:\c\a.exe") || c.contains("msiexec.exe /i"))
    }

    #[test]
    fn a_copy_installed_by_hand_stays_only_where_the_setting_says_so() {
        for (leave, version) in [(false, "8.5"), (true, "8.5"), (false, "8.9"), (true, "8.9")] {
            let sys = pc(&format!("found:{version}\n"));
            let r = Applications.apply(&sys, "npp", &exe(leave), None);
            assert_eq!(installs(&sys), !leave, "{leave} {version}: {:?}", r.detail);
            if leave {
                assert_eq!(r.state, SettingState::Compliant);
                let d = r.detail.unwrap();
                assert!(
                    d.contains(&format!("Notepad++ {version} wasn't installed by MyDM")),
                    "{d}"
                );
                assert_eq!(r.record.unwrap()["installed_by_agent"], false);
            }
        }
        for leave in [false, true] {
            let sys = pc("found:8.5\n");
            AppUpgrade.apply(&sys, "npp", &upgrade(leave), None);
            assert_eq!(installs(&sys), !leave);
        }
    }

    #[test]
    fn a_missing_app_is_still_installed() {
        let sys = pc("");
        Applications.apply(&sys, "npp", &exe(true), None);
        assert!(installs(&sys));
    }

    #[test]
    fn copies_mydm_installed_follow_the_policy() {
        // By the setting's record, also after the app updated itself.
        let sys = pc("found:8.5\n");
        let prev = json!({"installed_by_agent": true, "installed_version": "8.4", "origin": null});
        Applications.apply(&sys, "npp", &exe(true), Some(&prev));
        assert!(installs(&sys));
        let sys = pc("found:8.5\n");
        AppUpgrade.apply(&sys, "npp", &upgrade(true), Some(&prev));
        assert!(installs(&sys));
        // Installed by another setting: the install origins know the app.
        let sys = pc("found:8.5\n");
        crate::app_origin::remember_own_for_test(&[APP.parse().unwrap()]);
        AppUpgrade.apply(&sys, "npp", &upgrade(true), None);
        assert!(installs(&sys));
        crate::app_origin::remember_own_for_test(&[]);
    }

    #[test]
    fn an_msi_finds_other_versions_by_name() {
        let mut v = exe(true);
        v["format"] = json!("msi");
        v["product_code"] = json!("{23170F69-40C1-2702-2408-000001000000}");
        v.as_object_mut().unwrap().remove("display_name");
        let sys = pc("copy:Notepad++\t8.5\tNotepad++ (64-bit x64)\n");
        let r = Applications.apply(&sys, "npp", &v, None);
        assert!(!installs(&sys), "{:?}", sys.ran());
        assert!(r.detail.unwrap().contains("Notepad++ (64-bit x64) 8.5"));
        // Nothing there: installed.
        let sys = pc("");
        Applications.apply(&sys, "npp", &v, None);
        assert!(installs(&sys), "{:?}", sys.ran());
    }

    #[test]
    fn a_linux_package_from_the_distribution_stays() {
        crate::app_origin::remember_own_for_test(&[]);
        let v = json!({"name": "htop", "action": "install", "format": "deb", "version": "3.4.0",
                       "package_name": "htop", "leave_manual_copies": true,
                       "mdm": {"sha256": "a".repeat(64), "local_path": "/c/a.deb"}});
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("dpkg-query", 0, "install ok installed\t3.3.0");
        let r = Applications.apply(&sys, "htop", &v, None);
        assert!(!sys
            .ran()
            .iter()
            .any(|c| c.contains("install -y") || c.contains("dpkg -i")));
        assert!(
            r.detail
                .unwrap()
                .contains("htop 3.3.0 wasn't installed by MyDM"),
            "{:?}",
            sys.ran()
        );
    }
}
