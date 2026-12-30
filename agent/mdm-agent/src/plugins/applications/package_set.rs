// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux apps that bring what they need (`mdm.package_sets`, docs/design/app-dependencies.md
//! "Linux packages"): the server sends, per distribution release, every package the app may need.
//! The device downloads those it lacks and installs them with the app in one transaction, without
//! asking a repository. Where that can't work (another set of packages is installed), the app is
//! installed the way it was before: alone, with the device's own repositories.
//!
//! On Alpine (`linux.apk_package@1`) apk writes every file it is given into `/etc/apk/world` as
//! something this device wants for good, in exactly that build. That is right for the app and
//! wrong for its libraries, which the device's own updates have to move and which must go with the
//! last app that needs them. So what is about to be installed is written down first
//! ([`RECORD`]), and afterwards those packages are taken off the list again, or get the entry
//! they had. A round that was interrupted is finished by the next one.

use super::{detect, has, opt, out_text, parse, App};
use crate::sys::Sys;
use mdm_core::apk_pkg::{Dep, Installed};
use mdm_core::linux_pkg::{self, PackageSet, Style};
use mdm_core::policy::MergedPolicy;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// What is being installed beside an Alpine app, in the agent's folder: each package's entry in
/// `/etc/apk/world` before, if it had one.
const RECORD: &str = "apk-members.json";
const WORLD: &str = "/etc/apk/world";
/// apk without any repository, network or cache: only the files it is given and what is there.
const APK_OFFLINE: [&str; 4] = [
    "--quiet",
    "--no-network",
    "--repositories-file",
    "/dev/null",
];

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
        // [`alpine_installed`], with what the packages provide.
        Style::Apk => return None,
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
        Style::Apk => false,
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

/// Alpine's list of installed packages; `None` where it can't be read (then no set is used).
fn alpine_installed(sys: &dyn Sys) -> Option<Installed> {
    ["/lib/apk/db/installed", "/usr/lib/apk/db/installed"]
        .iter()
        .find_map(|p| sys.read_string(Path::new(p)).ok().flatten())
        .map(|t| Installed::parse(&t))
        .filter(|i| !i.packages.is_empty())
}

/// The processor apk installs for, by Alpine's name (`x86_64`, `armv7`).
fn alpine_architecture(sys: &dyn Sys) -> String {
    let (ok, _, text) = out_text(sys.run("apk", &["--print-arch"]));
    let name = text.lines().next().filter(|_| ok);
    name.unwrap_or_default().trim().to_string()
}

/// `/etc/apk/world`: what this device wants, by package name.
fn world(sys: &dyn Sys) -> BTreeMap<String, String> {
    let text = sys.read_string(Path::new(WORLD)).ok().flatten();
    text.unwrap_or_default()
        .split_whitespace()
        .filter_map(|e| Some((Dep::parse(e)?.name.to_string(), e.to_string())))
        .collect()
}

/// What an Alpine device lacks of a set. `None` when the set can't be used here: it would put an
/// older package in place of a newer one, or change one that this device (or another setting)
/// holds at a version of its own.
fn alpine_lacking<'a>(
    app: &str,
    set: &'a PackageSet,
    have: &Installed,
    world: &BTreeMap<String, String>,
) -> Option<Vec<&'a linux_pkg::Member>> {
    let meets = |dep: &str| have.meets(dep);
    let list = linux_pkg::lacking(Style::Apk, app, set, &have.packages, meets);
    let usable = list.iter().all(|m| {
        let newer = |v: &String| linux_pkg::compare(Style::Apk, &m.version, v).is_gt();
        let wanted = world.get(&m.name).and_then(|e| Dep::parse(e));
        have.packages.get(&m.name).is_none_or(newer)
            && wanted.is_none_or(|d| d.takes(Some(&m.version)))
    });
    usable.then_some(list)
}

/// Before the downloads of a round: what each app to install or update lacks here.
pub fn mark(sys: &dyn Sys, merged: &mut MergedPolicy) {
    if sys.platform() != Platform::Linux {
        return;
    }
    settle(sys);
    let mut ours: Option<Vec<String>> = None;
    let mut alpine: Option<(Option<Installed>, BTreeMap<String, String>, String)> = None;
    let mut have: Option<Option<BTreeMap<String, String>>> = None;
    let mut debs = None;
    for m in merged.settings.iter_mut() {
        let upgrade = m.setting.type_name() == "desktop.app_upgrade";
        let apk = m.setting.type_name() == super::APK_TYPE;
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
        let style = match apk {
            true => Some(Style::Apk),
            // No desktop package is an Alpine one.
            false => v["format"]
                .as_str()
                .and_then(Style::of)
                .filter(|s| *s != Style::Apk),
        };
        let Some(style) = style else {
            continue;
        };
        if apk && !has(sys, "apk") {
            continue;
        }
        if apk {
            alpine.get_or_insert_with(|| {
                (alpine_installed(sys), world(sys), alpine_architecture(sys))
            });
        }
        let arch = alpine.as_ref().map(|a| a.2.as_str());
        let for_this = |s: &Value| match s["architecture"].as_str() {
            Some(a) => arch == Some(a),
            None => true,
        };
        let ours = ours.get_or_insert_with(|| releases(sys));
        let Some(set) = ours.iter().find_map(|r| {
            let mut fits = sets.iter().filter(|s| for_this(s));
            let s = fits.find(|s| s["release"] == json!(r))?;
            serde_json::from_value::<PackageSet>(s.clone()).ok()
        }) else {
            continue;
        };
        let parsed = match apk {
            true => {
                let mut v = v.clone();
                v["format"] = json!("apk");
                parse(&v)
            }
            false => parse(v),
        };
        let Ok(a) = parsed else { continue };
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
        let app = a.package_name.clone().unwrap_or_default();
        let (list, have) = match (&alpine, apk) {
            (Some((Some(have), world, _)), true) => match alpine_lacking(&app, &set, have, world) {
                Some(l) => (l, &have.packages),
                None => continue,
            },
            (_, true) => continue,
            _ => {
                let Some(have) = have.get_or_insert_with(|| installed(sys, style)) else {
                    continue;
                };
                let meets = |what: &str| provided(sys, style, what, &mut debs);
                let have = &*have;
                (linux_pkg::lacking(style, &app, &set, have, meets), have)
            }
        };
        let list: Vec<Value> = list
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

fn record_path() -> PathBuf {
    crate::state::machine_dir().join(RECORD)
}

/// Take the packages of the last Alpine install off the list of what the device wants, or put
/// back the entry each had. apk keeps those something needs and removes none that were there
/// before the install for another reason.
fn settle(sys: &dyn Sys) {
    let path = record_path();
    let Some(text) = sys.read_string(&path).ok().flatten() else {
        return;
    };
    let members: BTreeMap<String, Option<String>> = serde_json::from_str(&text).unwrap_or_default();
    // Only entries the install made; it may not have come that far.
    let ours: BTreeSet<String> = world(sys)
        .into_iter()
        .filter(|(_, e)| Dep::parse(e).is_some_and(|d| d.bound.is_some_and(|b| b.0 == "><")))
        .map(|(n, _)| n)
        .collect();
    let (mut drop, mut back) = (vec![], vec![]);
    for (name, before) in members.iter().filter(|(n, _)| ours.contains(*n)) {
        match before {
            Some(e) => back.push(e.as_str()),
            None => drop.push(name.as_str()),
        }
    }
    for (verb, names) in [("add", back), ("del", drop)] {
        if names.is_empty() {
            continue;
        }
        let args = [&[verb][..], &APK_OFFLINE, names.as_slice()].concat();
        let (ok, code, text) = out_text(sys.run("apk", &args));
        if !ok {
            tracing::warn!(
                code,
                "apk {verb} after an install with its packages: {text}"
            );
        }
    }
    let _ = sys.remove(&path);
}

/// The Alpine side of [`install`].
fn install_alpine(sys: &dyn Sys, a: &App, files: &[&str]) -> Result<(), String> {
    let before = world(sys);
    let members: BTreeMap<&str, Option<&String>> = a
        .with
        .iter()
        .map(|w| (w.name.as_str(), before.get(&w.name)))
        .collect();
    sys.write(&record_path(), json!(members).to_string().as_bytes(), 0o600)
        .map_err(|e| format!("can't note the packages first: {e}"))?;
    let add = |more: &[&str]| {
        let args = [&["add"][..], &APK_OFFLINE, more, files].concat();
        out_text(sys.run("apk", &args))
    };
    let mut r = add(&[]);
    // As for an app alone: a key the device doesn't hold. The hashes came in the signed policy.
    if !r.0 && r.2.to_ascii_uppercase().contains("UNTRUSTED") {
        r = add(&["--allow-untrusted"]);
    }
    settle(sys);
    match r {
        (true, ..) => Ok(()),
        (_, code, text) => Err(format!("installer exited {code}: {text}")),
    }
}

/// Install the app and what it lacks in one transaction, with no repository.
pub(super) fn install(sys: &dyn Sys, a: &App, file: &str) -> Result<(), String> {
    let files: Vec<&str> = std::iter::once(file)
        .chain(a.with.iter().map(|w| w.local_path.as_str()))
        .collect();
    if a.format == "apk" {
        return install_alpine(sys, a, &files);
    }
    // Package managers want to be told that an older version is meant (super::choice).
    let back = |option: &'static str| a.back.then_some(option);
    let run = |program: &str, options: &[&str], more: Option<&'static str>| {
        let more: Vec<&str> = more.into_iter().collect();
        out_text(sys.run(
            program,
            &[options, more.as_slice(), files.as_slice()].concat(),
        ))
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
            back("--allow-downgrades"),
        ),
        "deb" => run("dpkg", &["-i"], None),
        _ if has(sys, "dnf") => run("dnf", &["install", "-y", "-q", "--disablerepo=*"], None),
        _ if has(sys, "yum") => {
            let verb = if a.back { "downgrade" } else { "install" };
            run("yum", &[verb, "-y", "-q", "--disablerepo=*"], None)
        }
        _ => run("rpm", &["-U", "--replacepkgs"], back("--oldpackage")),
    };
    if !ok {
        return Err(super::exited("installer", code, &text));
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
    use super::super::{ApkPackages, Applications, Plugin, APK_TYPE};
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

    const DB: &str = "P:musl\nV:1.2.5-r21\np:so:libc.musl-x86_64.so.1=1\n\nP:old\nV:1.0-r0\np:so:libold.so.1=1.0\n\nP:there\nV:1.5-r0\np:so:libthere.so.1=1.5\n";
    const ADD: &str = "apk add --quiet --no-network --repositories-file /dev/null";
    const DEL: &str = "apk del --quiet --no-network --repositories-file /dev/null";

    fn alpine_policy() -> MergedPolicy {
        let member = |n: &str, ask: &str, c: &str| json!({"name": n, "version": "2.0-r0", "needed_by": {"app": {"asks": [ask]}}, "sha256": c.repeat(64), "size": 1});
        let mut service = member("app-openrc", "app-openrc=2.0-r0", "f");
        service["only_with"] = json!(["openrc"]);
        let set = |release: &str, arch: &str, packages: Value| json!({"release": release, "architecture": arch, "packages": packages});
        let other = json!([member("other", "other", "e")]);
        let value = json!({
            "name": "App", "version": "1.0-r0", "package_name": "app",
            "mdm": {"sha256": "a".repeat(64), "package_sets": [
                set("alpine3.22", "x86_64", other.clone()),
                set("alpine3.23", "aarch64", other),
                set("alpine3.23", "x86_64", json!([
                    member("lib", "so:libnew.so.1", "b"), member("old", "so:libold.so.2", "c"),
                    member("there", "so:libthere.so.1", "d"), service]))]}
        });
        let id = "11111111-1111-1111-1111-111111111111";
        MergedPolicy {
            settings: vec![serde_json::from_value(json!({
                "type": format!("{APK_TYPE}@1"), "id": "app", "value": value,
                "policy_id": id, "policy_version": 1, "priority": 1
            }))
            .unwrap()],
            overridden: vec![],
        }
    }

    fn alpine() -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/os-release", "ID=alpine\nVERSION_ID=3.23.2\n");
        sys.put("/lib/apk/db/installed", DB);
        sys.put(WORLD, "alpine-base\nold>=1.0\n");
        sys.answer("apk --print-arch", 0, "x86_64\n");
        sys.answer("apk info", 1, "");
        sys
    }

    fn names(m: &MergedPolicy) -> Vec<String> {
        lacking(&m.settings[0].setting.value)
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_string())
            .collect()
    }

    fn alpine_downloaded(m: &mut MergedPolicy) -> Value {
        let v = &mut m.settings[0].setting.value;
        v["mdm"]["local_path"] = json!("/c/app.apk");
        for (i, f) in ["/c/lib.apk", "/c/old.apk"].iter().enumerate() {
            assert_eq!(v["mdm"]["lacking"][i]["format"], "apk");
            v["mdm"]["lacking"][i]["mdm"]["local_path"] = json!(f);
        }
        v.clone()
    }

    #[test]
    fn alpine_installs_offline_and_keeps_only_the_app_on_its_list() {
        let sys = alpine();
        let mut m = alpine_policy();
        mark(&sys, &mut m);
        // `old` is there without the library asked for; there is no OpenRC for the start script.
        assert_eq!(names(&m), ["lib", "old"]);
        let v = alpine_downloaded(&mut m);
        // As apk leaves it: every file pinned.
        sys.on("apk add --quiet --no-network", |s| {
            s.put(WORLD, "alpine-base\napp><Q1a=\nlib><Q1b=\nold><Q1c=\n")
        });
        ApkPackages.apply(&sys, "app", &v, None);
        let ran = sys.ran();
        let want = format!("{ADD} /c/app.apk /c/lib.apk /c/old.apk");
        assert!(ran.contains(&want), "{ran:?}");
        // The libraries stay as what the app needs; `old` gets back the entry it had.
        assert!(ran.contains(&format!("{DEL} lib")), "{ran:?}");
        assert!(ran.contains(&format!("{ADD} old>=1.0")), "{ran:?}");
        assert!(!ran.iter().any(|c| c.starts_with("apk add --quiet /c")));
        assert!(!sys.exists(&record_path()));
    }

    #[test]
    fn alpine_finishes_what_an_interrupted_round_left() {
        let sys = alpine();
        let note = json!({"lib": null, "old": "old>=1.0", "never": null}).to_string();
        sys.write(&record_path(), note.as_bytes(), 0o600).unwrap();
        sys.put(WORLD, "alpine-base\napp><Q1a=\nlib><Q1b=\nold><Q1c=\n");
        mark(&sys, &mut alpine_policy());
        let ran = sys.ran();
        assert!(ran.contains(&format!("{DEL} lib")), "{ran:?}");
        assert!(ran.contains(&format!("{ADD} old>=1.0")), "{ran:?}");
        assert!(!sys.exists(&record_path()));
    }

    #[test]
    fn alpine_falls_back_to_the_devices_repositories() {
        let sys = alpine();
        sys.answer(ADD, 1, "ERROR: unable to select packages");
        let mut m = alpine_policy();
        mark(&sys, &mut m);
        let v = alpine_downloaded(&mut m);
        ApkPackages.apply(&sys, "app", &v, None);
        let ran = sys.ran();
        let alone = "apk add --quiet /c/app.apk".to_string();
        assert!(ran.contains(&alone), "{ran:?}");
        assert!(!ran.iter().any(|c| c.starts_with("apk del")), "{ran:?}");
        assert!(!sys.exists(&record_path()));
    }

    #[test]
    fn alpine_sets_that_do_not_fit_are_left_alone() {
        let marked = |f: &dyn Fn(&FakeSys)| {
            let sys = alpine();
            f(&sys);
            let mut m = alpine_policy();
            mark(&sys, &mut m);
            names(&m)
        };
        // Another release, another processor, no list of packages.
        let edge = "ID=alpine\nVERSION_ID=3.24.0_alpha20260127\n";
        assert!(marked(&|s| s.put("/etc/os-release", edge)).is_empty());
        assert!(marked(&|s| s.answer("apk --print-arch", 0, "armv7\n")).is_empty());
        assert!(marked(&|s| s.put("/lib/apk/db/installed", "")).is_empty());
        // A newer package that dropped the library is never replaced by an older one.
        let newer = DB.replace(
            "V:1.0-r0\np:so:libold.so.1=1.0",
            "V:3.0-r0\np:so:libold.so.3=3.0",
        );
        assert!(marked(&|s| s.put("/lib/apk/db/installed", &newer)).is_empty());
        // Nor one this device holds at its version, or that another setting installed.
        assert!(marked(&|s| s.put(WORLD, "old<2\n")).is_empty());
        assert!(marked(&|s| s.put(WORLD, "old><Q1c=\n")).is_empty());
        // With OpenRC the start script comes along.
        let served = format!("{DB}\nP:openrc\nV:0.60-r0\n");
        assert_eq!(
            marked(&|s| s.put("/lib/apk/db/installed", &served)),
            ["lib", "old", "app-openrc"]
        );
    }
}
