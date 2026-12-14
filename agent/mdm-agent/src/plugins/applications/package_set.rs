// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux apps that bring what they need (`mdm.package_sets`, docs/design/app-dependencies.md
//! "Linux packages"): the server sends, per distribution release, every package the app may need.
//! The device downloads those it lacks and installs them with the app in one transaction, without
//! asking a repository. Where that can't work (another set of packages is installed), the app is
//! installed the way it was before: alone, with the device's own repositories.

use super::{detect, has, opt, out_text, parse, App};
use crate::sys::Sys;
use mdm_core::linux_pkg::{self, PackageSet, Style};
use mdm_core::policy::MergedPolicy;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// One package installed together with the app.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct With {
    pub name: String,
    pub local_path: String,
    /// The device didn't have it in any version.
    pub new: bool,
}

/// The packages [`mark`] found lacking (agent-side only).
pub fn lacking(value: &Value) -> &[Value] {
    value
        .pointer("/mdm/lacking")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// The packages to install with the app; `None` while one isn't downloaded.
pub(super) fn with(value: &Value) -> Option<Vec<With>> {
    lacking(value)
        .iter()
        .map(|p| {
            Some(With {
                name: opt(&p["name"])?,
                local_path: opt(&p["mdm"]["local_path"])?,
                new: p["new"].as_bool() == Some(true),
            })
        })
        .collect()
}

/// This device's releases, its own name first.
pub fn releases(sys: &dyn Sys) -> Vec<String> {
    ["/etc/os-release", "/usr/lib/os-release"]
        .iter()
        .find_map(|p| sys.read_string(Path::new(p)).ok().flatten())
        .map(|t| linux_pkg::releases(&t))
        .unwrap_or_default()
}

/// Every installed package with its version.
fn installed(sys: &dyn Sys, style: Style) -> Option<BTreeMap<String, String>> {
    let o = match style {
        Style::Deb => sys.run(
            "dpkg-query",
            &["-W", "-f=${db:Status-Status}\t${Package}\t${Version}\n"],
        ),
        Style::Rpm => sys.run(
            "rpm",
            &[
                "-qa",
                "--qf",
                "installed\t%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n",
            ],
        ),
    }
    .ok()?;
    let all: BTreeMap<String, String> = o
        .stdout
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            (f.next()? == "installed").then_some(())?;
            Some((f.next()?.to_string(), f.next()?.trim().to_string()))
        })
        .collect();
    (!all.is_empty()).then_some(all)
}

/// Whether something installed is called `what` or provides it: a virtual package, a capability,
/// a file.
fn provided(sys: &dyn Sys, style: Style, what: &str, debs: &mut Option<BTreeSet<String>>) -> bool {
    if what.starts_with('-') {
        return false;
    }
    match style {
        Style::Rpm => sys
            .run("rpm", &["-q", "--whatprovides", what])
            .is_ok_and(|o| o.ok()),
        Style::Deb => debs
            .get_or_insert_with(|| {
                let format = "-f=${db:Status-Status}\t${Package}, ${Provides}\n";
                sys.run("dpkg-query", &["-W", format])
                    .map(|o| {
                        o.stdout
                            .lines()
                            .filter_map(|l| l.strip_prefix("installed\t"))
                            .flat_map(|l| l.split(','))
                            .filter_map(|p| p.split_whitespace().next())
                            .map(|p| p.split(':').next().unwrap_or(p).to_string())
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .contains(what),
    }
}

/// Before the downloads of a round: what each app to install or update lacks here.
pub fn mark(sys: &dyn Sys, merged: &mut MergedPolicy) {
    if sys.platform() != Platform::Linux {
        return;
    }
    let mut ours: Option<Vec<String>> = None;
    let mut have: Option<Option<BTreeMap<String, String>>> = None;
    let mut debs = None;
    for m in merged.settings.iter_mut() {
        let upgrade = m.setting.type_name() == "desktop.app_upgrade";
        let v = &mut m.setting.value;
        // Only this module says what is lacking.
        if let Some(o) = v.get_mut("mdm").and_then(Value::as_object_mut) {
            o.remove("lacking");
        }
        let Some(sets) = v
            .pointer("/mdm/package_sets")
            .and_then(Value::as_array)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(style) = v["format"].as_str().and_then(Style::of) else {
            continue;
        };
        let ours = ours.get_or_insert_with(|| releases(sys));
        let Some(set) = ours.iter().find_map(|r| {
            let s = sets.iter().find(|s| s["release"] == json!(r))?;
            serde_json::from_value::<PackageSet>(s.clone()).ok()
        }) else {
            continue;
        };
        let Ok(a) = parse(v) else { continue };
        if !a.install {
            continue;
        }
        let same = |have: &String| {
            a.version
                .as_deref()
                .is_none_or(|w| super::same_version(have, w))
        };
        match detect(sys, &a) {
            Some(v) if same(&v) => continue,
            None if upgrade => continue,
            _ => {}
        }
        let Some(have) = have.get_or_insert_with(|| installed(sys, style)) else {
            continue;
        };
        let app = a.package_name.clone().unwrap_or_default();
        let meets = |what: &str| provided(sys, style, what, &mut debs);
        let list: Vec<Value> = linux_pkg::lacking(style, &app, &set, have, meets)
            .into_iter()
            .map(|p| {
                json!({"name": p.name, "format": a.format, "new": !have.contains_key(&p.name),
                       "mdm": {"sha256": p.sha256, "size": p.size}})
            })
            .collect();
        if !list.is_empty() {
            v["mdm"]["lacking"] = json!(list);
        }
    }
}

/// Install the app and what it lacks in one transaction, with no repository.
pub(super) fn install(sys: &dyn Sys, a: &App, file: &str) -> Result<(), String> {
    let files: Vec<&str> = std::iter::once(file)
        .chain(a.with.iter().map(|w| w.local_path.as_str()))
        .collect();
    let run = |program: &str, options: &[&str]| {
        out_text(sys.run(program, &[options, files.as_slice()].concat()))
    };
    let (ok, code, text) = match a.format.as_str() {
        "deb" if has(sys, "apt-get") => run(
            "env",
            &[
                "DEBIAN_FRONTEND=noninteractive",
                "apt-get",
                "install",
                "-y",
                "-q",
                // Packages that are there win over what the server chose.
                "--no-remove",
                "-o",
                "Dir::Etc::sourcelist=/dev/null",
                "-o",
                "Dir::Etc::sourceparts=/dev/null",
            ],
        ),
        "deb" => run("dpkg", &["-i"]),
        _ if has(sys, "dnf") => run("dnf", &["install", "-y", "-q", "--disablerepo=*"]),
        _ if has(sys, "yum") => run("yum", &["install", "-y", "-q", "--disablerepo=*"]),
        _ => run("rpm", &["-U", "--replacepkgs"]),
    };
    if !ok {
        return Err(format!("installer exited {code}: {text}"));
    }
    // They go when nothing needs them any more, as if apt had fetched them.
    let new: Vec<&str> = a
        .with
        .iter()
        .filter(|w| w.new)
        .map(|w| w.name.as_str())
        .collect();
    if a.format == "deb" && !new.is_empty() && has(sys, "apt-mark") {
        let _ = sys.run("apt-mark", &[&["auto"], new.as_slice()].concat());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{Applications, Plugin};
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;

    const OFFLINE: &str = "env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-remove -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=/dev/null /c/app.deb /c/lib.deb /c/old.deb";

    fn merged() -> MergedPolicy {
        let member = |n: &str, at_least: Value, c: &str| json!({"name": n, "version": "2-1", "needed_by": {"app": {"at_least": at_least}}, "sha256": c.repeat(64), "size": 1});
        let mut value = json!({
            "name": "App", "format": "deb", "version": "1.0-1", "package_name": "app",
            "mdm": {"sha256": "a".repeat(64), "package_sets": [
                {"release": "bookworm", "packages": [member("other", Value::Null, "e")]},
                {"release": "noble", "packages": [
                    member("lib", Value::Null, "b"), member("old", json!("2"), "c"),
                    member("there", json!("1"), "d"), member("exim", Value::Null, "f")]}]}
        });
        let noble = &mut value["mdm"]["package_sets"][1]["packages"];
        noble[3]["needed_by"] = json!({"app": {"or": ["mta"]}, "lib": {"or": ["mta"]}});
        let id = "11111111-1111-1111-1111-111111111111";
        MergedPolicy {
            settings: vec![serde_json::from_value(json!({
                "type": "desktop.applications@1", "id": "app", "value": value,
                "policy_id": id, "policy_version": 1, "priority": 1
            }))
            .unwrap()],
            overridden: vec![],
        }
    }

    fn ubuntu() -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/os-release", "ID=ubuntu\nVERSION_CODENAME=noble\n");
        sys.answer(
            "dpkg-query -W -f=${db:Status-Status}",
            0,
            "installed\told\t1-1\ninstalled\tthere\t1-1\nconfig-files\tlib\t1-1\n",
        );
        sys.answer(
            "dpkg-query -W -f=${db:Status-Status}\t${Package}, ${Provides}",
            0,
            "installed\tpostfix, mta, mail-reader (= 1)\ndeinstall\tgone, x\n",
        );
        sys.answer("dpkg-query -W -f=${Status}", 1, "");
        sys
    }

    fn downloaded(m: &mut MergedPolicy) -> Value {
        let v = &mut m.settings[0].setting.value;
        v["mdm"]["local_path"] = json!("/c/app.deb");
        for (i, f) in ["/c/lib.deb", "/c/old.deb"].iter().enumerate() {
            v["mdm"]["lacking"][i]["mdm"]["local_path"] = json!(f);
        }
        v.clone()
    }

    #[test]
    fn installs_what_is_lacking_in_one_go_without_repositories() {
        let sys = ubuntu();
        let mut m = merged();
        mark(&sys, &mut m);
        let names: Vec<_> = lacking(&m.settings[0].setting.value)
            .iter()
            .map(|p| (p["name"].as_str().unwrap(), p["new"].as_bool().unwrap()))
            .collect();
        assert_eq!(names, [("lib", true), ("old", false)]);
        // Not before all of them are there.
        let mut early = m.settings[0].setting.value.clone();
        early["mdm"]["local_path"] = json!("/c/app.deb");
        let r = Applications.apply(&sys, "app", &early, None);
        assert_ne!(r.state, SettingState::Compliant);
        assert!(r.detail.unwrap().contains("waiting for the package"));
        assert!(!sys.ran().iter().any(|c| c.contains("install -y")));
        let v = downloaded(&mut m);
        Applications.apply(&sys, "app", &v, None);
        let ran = sys.ran();
        assert_eq!(
            ran.iter().filter(|c| c.contains("apt-get install")).count(),
            1
        );
        assert!(ran.iter().any(|c| c == OFFLINE), "{ran:?}");
        assert!(ran.iter().any(|c| c == "apt-mark auto lib"), "{ran:?}");
    }

    #[test]
    fn falls_back_to_the_devices_repositories() {
        let sys = ubuntu();
        sys.answer(OFFLINE, 100, "unmet dependencies");
        let mut m = merged();
        mark(&sys, &mut m);
        let v = downloaded(&mut m);
        Applications.apply(&sys, "app", &v, None);
        let ran = sys.ran();
        assert!(
            ran.iter().any(|c| c
                == "env DEBIAN_FRONTEND=noninteractive apt-get install -y -q /c/app.deb"),
            "{ran:?}"
        );
        assert!(!ran.iter().any(|c| c.starts_with("apt-mark auto")));
    }

    #[test]
    fn an_installed_app_downloads_nothing() {
        let sys = ubuntu();
        sys.answer(
            "dpkg-query -W -f=${Status}",
            0,
            "install ok installed\t1.0-1",
        );
        let mut m = merged();
        mark(&sys, &mut m);
        assert!(lacking(&m.settings[0].setting.value).is_empty());
        // Another release: the app alone, as before.
        let sys = ubuntu();
        sys.put("/etc/os-release", "ID=ubuntu\nVERSION_CODENAME=jammy\n");
        mark(&sys, &mut m);
        assert!(lacking(&m.settings[0].setting.value).is_empty());
    }
}
