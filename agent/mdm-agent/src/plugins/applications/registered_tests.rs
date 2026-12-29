// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Tests of `registered`: catalog apps whose installer registers another name or version.

use super::super::{AppUpgrade, Applications};
use super::*;
use crate::plugins::Plugin;
use crate::sys::FakeSys;
use mdm_core::policy::SettingState;
use mdm_core::Platform;

const PS: &str = "powershell.exe -NoProfile -NonInteractive -Command";
const SETUP: &str = r"C:\cache\setup.exe";

fn e(name: &str, version: &str, msi: bool) -> ArpEntry {
    ArpEntry {
        name: name.into(),
        version: version.into(),
        msi,
    }
}

fn app(title: &str, version: &str) -> Value {
    json!({"name": title, "action": "install", "format": "exe", "version": version,
           "install_args": ["/S"], "display_name": title, "display_name_match": "prefix",
           "uninstall_on_removal": true,
           "mdm": {"sha256": "a".repeat(64), "local_path": SETUP}})
}

/// A PC with 7-Zip whose installer adds these entries (name, version).
fn pc(adds: &'static [(&'static str, &'static str)]) -> FakeSys {
    let sys = FakeSys::new(Platform::Windows);
    let list = "arp\t0\t24.08\t7-Zip 24.08 (x64)\n";
    sys.answer(&format!("{PS} Get-ItemProperty"), 0, list);
    sys.on(SETUP, move |s| {
        let mut all = list.to_string();
        for (name, version) in adds {
            all += &format!("arp\t0\t{version}\t{name}\n");
            s.answer(
                &format!("{PS} $n = '{name}'"),
                0,
                &format!("found:{version}\n"),
            );
        }
        s.answer(&format!("{PS} Get-ItemProperty"), 0, &all);
    });
    sys
}

fn runs(sys: &FakeSys) -> usize {
    sys.ran().iter().filter(|c| c.starts_with(SETUP)).count()
}

fn picked(app: &str, prefix: bool, new: &[ArpEntry]) -> Option<String> {
    let names = [app.to_string()];
    let t = Title {
        names: &names,
        prefix,
        app,
    };
    pick(&t, new).map(|e| e.name.clone())
}

#[test]
fn the_entry_of_an_app_is_told_from_what_came_with_it() {
    let firefox = [
        e("Mozilla Maintenance Service", "162.0.1", false),
        e("Mozilla Firefox (x64 en-US)", "162.0.1", false),
    ];
    assert_eq!(
        picked("Mozilla Firefox (en-US)", true, &firefox).as_deref(),
        Some("Mozilla Firefox (x64 en-US)")
    );
    // A bundle's own entry before its parts.
    let python = [
        e(
            "Python 3.14.11 Core Interpreter (64-bit)",
            "3.14.11150.0",
            true,
        ),
        e("Python 3.14.11 (64-bit)", "3.14.11150.0", false),
    ];
    assert_eq!(
        picked("Python 3.14", true, &python).as_deref(),
        Some("Python 3.14.11 (64-bit)")
    );
    // By the words they share.
    let code = [
        e("Acme Studio Code (User)", "1.2", false),
        e(
            "Microsoft Visual C++ 2022 Redistributable (x64)",
            "14.4",
            false,
        ),
    ];
    assert_eq!(
        picked("AcmeStudio by Acme", true, &code).as_deref(),
        Some("Acme Studio Code (User)")
    );
    // Something else that was installed at that moment, and two equally good names.
    let other = [e("Microsoft Edge WebView2 Runtime", "140.0", false)];
    assert_eq!(picked("Microsoft Whiteboard", true, &other), None);
    assert_eq!(
        picked("Acme Viewer", true, &[e("Contoso VPN", "1", false)]),
        None
    );
    let two = [e("Acme One", "1", false), e("Acme Two", "1", false)];
    assert_eq!(picked("Acme Tools", true, &two), None);
}

#[test]
fn an_app_registered_under_another_name_is_found_from_then_on() {
    let sys = pc(&[("Whizz Editor Pro", "5.0")]);
    let v = app("Whizz by Acme", "5.0");
    let r = Applications.apply(&sys, "w", &v, None);
    assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
    assert!(r.detail.unwrap().contains("\"Whizz Editor Pro\""));
    let rec = r.record.unwrap();
    assert_eq!(rec["registered"]["name"], "Whizz Editor Pro");
    assert_eq!(rec["display_name"], "Whizz Editor Pro");
    let r = Applications.apply(&sys, "w", &v, Some(&rec));
    assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
    assert_eq!(runs(&sys), 1);
}

#[test]
fn another_version_from_the_same_package_is_the_packages() {
    let sys = pc(&[("Whizz", "5.0.0.1234")]);
    let v = app("Whizz", "5.0");
    let r = Applications.apply(&sys, "w", &v, None);
    assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
    let rec = r.record.unwrap();
    // The stores show the catalog's version, and offer no update to it.
    assert_eq!(rec["installed_version"], "5.0");
    assert!(!super::super::upgrade_waiting(&rec, "5.0"));
    let r = Applications.apply(&sys, "w", &v, Some(&rec));
    assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
    assert_eq!(runs(&sys), 1);
    assert_eq!(super::super::due(&sys, &v, Some(&rec)), None);
    // Another package is installed.
    let mut newer = app("Whizz", "5.1");
    newer["mdm"]["sha256"] = json!("b".repeat(64));
    Applications.apply(&sys, "w", &newer, Some(&rec));
    assert_eq!(runs(&sys), 2);
}

#[test]
fn an_installer_that_does_nothing_runs_once_a_day() {
    let sys = pc(&[]);
    let v = app("Whizz", "5.0");
    let r = Applications.apply(&sys, "w", &v, None);
    assert_eq!(r.state, SettingState::Failed);
    let why = r.detail.unwrap();
    assert!(why.contains("not detected; it added nothing"), "{why}");
    let mut rec = r.record.unwrap();
    // It waited for an installer that works on.
    assert_eq!(sys.ran().iter().filter(|c| *c == "pause 5").count(), WAITS);
    let r = Applications.apply(&sys, "w", &v, Some(&rec));
    assert_eq!(r.detail.as_deref(), Some(why.as_str()));
    assert_eq!(runs(&sys), 1);
    assert_eq!(super::super::due(&sys, &v, Some(&rec)), None);
    // Other install options are tried at once, and so is a person's request.
    let mut other = v.clone();
    other["install_args"] = json!(["/quiet"]);
    Applications.apply(&sys, "w", &other, Some(&rec));
    assert_eq!(runs(&sys), 2);
    let mut asked = v.clone();
    asked["mdm"]["requested"] = json!(true);
    Applications.apply(&sys, "w", &asked, Some(&rec));
    assert_eq!(runs(&sys), 3);
    rec["tried"]["at"] = json!(rec["tried"]["at"].as_i64().unwrap() - RETRY_SECS);
    Applications.apply(&sys, "w", &v, Some(&rec));
    assert_eq!(runs(&sys), 4);
}

#[test]
fn an_unknown_entry_is_named_not_taken() {
    let sys = pc(&[("Contoso VPN", "1.0")]);
    let r = Applications.apply(&sys, "w", &app("Whizz", "5.0"), None);
    assert_eq!(r.state, SettingState::Failed);
    let why = r.detail.unwrap();
    assert!(why.contains("it added \"Contoso VPN\""), "{why}");
    assert!(r.record.unwrap()["registered"].is_null());
    assert_eq!(
        mdm_core::store_failure::reason(&why).unwrap().text,
        mdm_core::store_failure::reason("the installer finished but x is not detected")
            .unwrap()
            .text
    );
}

/// Taking away takes the entry MyDM's install added, and only where MyDM installed the app.
#[test]
fn removal_takes_the_entry_the_install_added() {
    let code = "{6A8E7A1B-0C3D-4E5F-8A9B-0123456789AB}";
    let sys = FakeSys::new(Platform::Windows);
    sys.answer(
        &format!("{PS} $n = 'Whizz 5.0.1 (x64)'"),
        0,
        &format!("found:5.0.1\ncode:{code}\n"),
    );
    let mut rec = json!({"format": "exe", "display_name": "Whizz 5.0", "display_name_match": "prefix",
        "installed_by_agent": true, "uninstall_on_removal": true,
        "registered": {"title": "Whizz 5.0", "sha256": "a".repeat(64),
                       "name": "Whizz 5.0.1 (x64)", "version": "5.0.1"}});
    let gone = |s: &FakeSys| {
        s.ran()
            .iter()
            .filter(|c| c.starts_with(&format!("msiexec.exe /x {code}")))
            .count()
    };
    Applications.remove(&sys, &rec).unwrap();
    assert_eq!(gone(&sys), 1);
    let mut v = app("Whizz 5.0", "5.0");
    v["action"] = json!("remove");
    Applications.apply(&sys, "w", &v, Some(&rec));
    assert_eq!(gone(&sys), 2);
    rec["installed_by_agent"] = json!(false);
    Applications.apply(&sys, "w", &v, Some(&rec));
    assert_eq!(gone(&sys), 2);
}

#[test]
fn an_upgrade_learns_the_version_its_package_registers() {
    let sys = FakeSys::new(Platform::Windows);
    let by_name = format!("{PS} $e = @($n = 'Whizz'");
    sys.answer(&by_name, 0, "found:4.0\n");
    sys.answer(&format!("{PS} Get-ItemProperty"), 0, "arp\t0\t4.0\tWhizz\n");
    sys.on(SETUP, move |s| {
        s.answer(&by_name, 0, "found:4.9.5\n");
        s.answer(
            &format!("{PS} Get-ItemProperty"),
            0,
            "arp\t0\t4.9.5\tWhizz\n",
        );
    });
    let v = json!({"name": "Whizz", "format": "exe", "version": "5.0", "install_args": ["/S"],
                   "detect": {"display_names": ["Whizz"], "match": "prefix"},
                   "mdm": {"sha256": "a".repeat(64), "local_path": SETUP}});
    let r = AppUpgrade.apply(&sys, "w", &v, None);
    assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
    let rec = r.record.unwrap();
    let r = AppUpgrade.apply(&sys, "w", &v, Some(&rec));
    assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
    assert_eq!(runs(&sys), 1);
}

/// The feed's registry key finds an app nobody's title matches, so it isn't installed again;
/// taking an app away never goes by it.
#[test]
fn a_registry_key_finds_the_app_whatever_it_is_called() {
    let sys = pc(&[]);
    sys.answer(&format!("{PS} $n = 'Fox_is1'"), 0, "found:2.0\n");
    let mut v = app("Fire Browser", "2.0");
    v["mdm"]["uninstall_key"] = json!("Fox_is1");
    let r = Applications.apply(&sys, "fox", &v, None);
    assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
    assert_eq!(runs(&sys), 0);
    let up = json!({"name": "Fire Browser", "format": "exe", "version": "2.0",
        "install_args": ["/S"], "detect": {"display_names": ["Fire Browser"]}, "mdm": v["mdm"]});
    let r = AppUpgrade.apply(&sys, "fox", &up, None);
    assert_eq!(r.record.unwrap()["installed_version"], "2.0");

    v["action"] = json!("remove");
    let seen = sys.ran().len();
    let r = Applications.apply(&sys, "fox", &v, None);
    assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
    assert!(!sys.ran()[seen..].iter().any(|c| c.contains("Fox_is1")));
}
