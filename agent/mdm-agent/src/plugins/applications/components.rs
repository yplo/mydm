// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What an app needs, installed before it (`mdm.components` of the app setting types,
//! docs/design/app-dependencies.md): the Visual C++ runtime, .NET and other packages the server
//! put into the app's own signed setting, in the order to install them.
//!
//! A component counts as there when the PC lists it at `at_least` or later, whoever installed it,
//! so it is never downloaded or replaced without need. Components are only ever added or brought
//! up to date: another app may use them too, so dropping the app leaves them.

use super::{
    carried, detect, fits, install, msi_version, opt, origin, origin_now, parse, strings,
    version_older, App, Installed,
};
use crate::sys::Sys;
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::Platform;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// More than the server ever sends.
const MAX: usize = 64;

/// What the PC has of a component.
#[derive(Debug, Clone, PartialEq)]
enum Found {
    Enough(String),
    Older(String),
    No,
}

/// The components of a setting value.
pub fn of(value: &Value) -> &[Value] {
    let all = value
        .pointer("/mdm/components")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    &all[..all.len().min(MAX)]
}

/// Its key in the record: the catalog app, so a newer package of it keeps the history.
fn key(c: &Value) -> String {
    ["/mdm/app_id", "/mdm/sha256"]
        .iter()
        .find_map(|p| c.pointer(p).and_then(Value::as_str))
        .unwrap_or_default()
        .to_string()
}

fn name(c: &Value) -> &str {
    c["name"].as_str().unwrap_or("a component")
}

/// Every entry of Apps and features with its version, in one go.
fn listed(sys: &dyn Sys) -> Vec<(String, String)> {
    if sys.platform() != Platform::Windows {
        return vec![];
    }
    let ps = "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object { 'listed:' + $_.DisplayVersion + '|' + $_.DisplayName }";
    let Ok(o) = sys.run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", ps],
    ) else {
        return vec![];
    };
    o.stdout
        .lines()
        .filter_map(|l| l.trim().strip_prefix("listed:")?.split_once('|'))
        .map(|(v, n)| (n.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// Whether the PC has a component: the newest copy counts, under any of its names.
fn component_present(sys: &dyn Sys, c: &Value, apps: &[(String, String)]) -> Found {
    // Windows takes these with the app itself, and lists them nowhere people see.
    if windows_adds(c) {
        return Found::No;
    }
    if let Some(found) = runtime_present(sys, c) {
        return found;
    }
    let mut versions = vec![];
    match sys.platform() {
        Platform::Windows => {
            if let Some(code) = c["product_code"].as_str() {
                versions.extend(msi_version(sys, &code.to_ascii_uppercase()));
            }
            let names = Installed {
                display_names: strings(&c["detect"]["display_names"]),
                display_prefix: c["detect"]["match"].as_str() != Some("exact"),
                ..Default::default()
            };
            versions.extend(
                apps.iter()
                    .filter(|(n, _)| names.named(n))
                    .map(|(_, v)| v.clone()),
            );
        }
        _ => versions.extend(app(c).ok().and_then(|a| detect(sys, &a))),
    }
    let newest = versions
        .into_iter()
        .reduce(|a, b| if version_older(&a, &b) { b } else { a });
    match (newest, c["at_least"].as_str()) {
        (None, _) => Found::No,
        // Listed without a version: there, and nothing says it is too old.
        (Some(v), Some(min)) if !v.is_empty() && version_older(&v, min) => Found::Older(v),
        (Some(v), _) => Found::Enough(v),
    }
}

/// A component that is a `desktop.runtime@1` package, looked for as that plugin does: by the
/// runtime's own registry entries, so a copy installed under another name still counts. `None`
/// for other components, or where the runtime isn't read from the registry.
fn runtime_present(sys: &dyn Sys, c: &Value) -> Option<Found> {
    use mdm_core::runtimes::{Kind, Runtime};
    let r = Runtime::of(c).ok().filter(|r| r.runtime != Kind::Unknown)?;
    if sys.platform() != Platform::Windows {
        return None;
    }
    let wanted = c["at_least"].as_str().or(c["version"].as_str())?;
    Some(
        match crate::runtimes::installed(sys, r.runtime, &r.arch, wanted) {
            None => Found::No,
            Some(v) if crate::runtimes::enough(&r, &v, wanted) => Found::Enough(v),
            Some(v) => Found::Older(v),
        },
    )
}

fn app(c: &Value) -> Result<App, String> {
    let mut v = c.clone();
    let names = strings(&c["detect"]["display_names"]);
    if let Some(o) = v.as_object_mut() {
        o.insert("action".into(), json!("install"));
        o.insert("install_scope".into(), json!("machine"));
        if let Some(n) = names.first() {
            o.entry("display_name").or_insert_with(|| json!(n));
        }
    }
    let mut a = parse(&v)?;
    a.display_prefix = c["detect"]["match"].as_str() != Some("exact");
    Ok(a)
}

/// An installer that ran through but left nothing the PC lists: not run again for this package.
fn done(record: &Value, c: &Value) -> bool {
    record["done"].as_str().is_some() && record["done"] == c["mdm"]["sha256"]
}

/// An MSIX package an MSIX app needs: installed together with the app
/// (`plugins::msix_apps`), not one by one.
fn windows_adds(c: &Value) -> bool {
    c["format"] == mdm_core::msix_app::FORMAT
}

/// Before the downloads of a round: marks the components the PC has (`present`, agent-side
/// only), so the content cache leaves them out and the plugins don't look again.
pub fn mark(sys: &dyn Sys, merged: &mut MergedPolicy, applied: &BTreeMap<String, Value>) {
    let mut apps: Option<Vec<(String, String)>> = None;
    for m in merged.settings.iter_mut() {
        let s = &mut m.setting;
        if of(&s.value).is_empty() {
            continue;
        }
        let record = applied
            .get(&format!("{}#{}", s.type_name(), s.id))
            .cloned()
            .unwrap_or_default();
        let Some(Value::Array(list)) = s.value.pointer_mut("/mdm/components") else {
            continue;
        };
        let apps = apps.get_or_insert_with(|| listed(sys));
        for c in list.iter_mut() {
            let present = match component_present(sys, c, apps) {
                Found::Enough(v) => Some(v),
                Found::No if done(&record["components"][key(c)], c) => Some(String::new()),
                _ => None,
            };
            if let (Some(v), Some(o)) = (present, c.as_object_mut()) {
                o.insert("present".into(), json!(v));
            }
        }
    }
}

/// Whether the content cache should fetch a component's package ([`mark`] ran before).
pub fn wanted(c: &Value) -> bool {
    c.get("present").is_none() && crate::cpu::fits_here(c)
}

/// What [`ensure`] did.
#[derive(Debug, Default)]
pub struct Ensured {
    /// `components` of the setting's record.
    pub record: Map<String, Value>,
    pub changed: bool,
    /// A restart finishes one of them.
    pub note: Option<String>,
    /// The app waits: what the setting reports.
    pub stop: Option<(SettingState, String)>,
}

/// Install what is missing, in order. The first one that can't be installed now stops the rest
/// and the app.
pub fn ensure(sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Ensured {
    let mut out = Ensured::default();
    let before = prev.map(|p| p["components"].clone()).unwrap_or_default();
    for (k, r) in before.as_object().into_iter().flatten() {
        if of(value).iter().any(|c| key(c) == *k) {
            out.record.insert(k.clone(), r.clone());
        }
    }
    for c in of(value) {
        // Another processor's copy isn't for this PC.
        if windows_adds(c) || crate::cpu::mismatch(sys, c).is_some() {
            continue;
        }
        let k = key(c);
        let old = before[&k].clone();
        if let Err(stop) = one(sys, id, c, &old, &k, &mut out) {
            out.stop = Some(stop);
            break;
        }
    }
    out
}

fn one(
    sys: &dyn Sys,
    id: &str,
    c: &Value,
    old: &Value,
    k: &str,
    out: &mut Ensured,
) -> Result<(), (SettingState, String)> {
    let fail = |e: String| (SettingState::Failed, format!("needs {}: {e}", name(c)));
    let found = match c["present"].as_str() {
        Some("") if done(old, c) => return Ok(()),
        Some(v) => Found::Enough(v.to_string()),
        // Looked up again: an earlier app of this round may have installed it.
        None => component_present(sys, c, &listed(sys)),
    };
    let record = |origin: Value, version: &str| json!({"version": version, "origin": origin});
    let from = match found {
        Found::Enough(v) => {
            out.record
                .insert(k.into(), record(carried(Some(old), Some(&v), None), &v));
            return Ok(());
        }
        Found::No if done(old, c) => return Ok(()),
        Found::Older(v) => Some(v),
        Found::No => None,
    };
    let a = app(c).map_err(fail)?;
    fits(sys, &a.format).map_err(fail)?;
    if a.local_path.is_none() {
        return Err((
            SettingState::Pending,
            format!("needs {}: waiting for it to download", name(c)),
        ));
    }
    // Bringing up one that programs may be using waits for business hours, like any update.
    if let Some(v) = &from {
        let item = format!("{id}+{k}");
        if let Some(r) = super::held(&item, v, a.version.as_deref(), Value::Null) {
            return Err((
                SettingState::Pending,
                format!("needs {}: {}", name(c), r.detail.unwrap_or_default()),
            ));
        }
    }
    let note = match install(sys, &a) {
        Ok(n) => n,
        // The Visual C++ installers: a newer one is there already.
        Err(e) if a.format == "exe" && e.starts_with("installer exited 1638") => None,
        Err(e) => return Err(fail(e)),
    };
    out.changed = true;
    let names = strings(&c["detect"]["display_names"]);
    let origin = origin(c, &a).map(|o| Installed {
        display_names: names,
        display_prefix: a.display_prefix,
        ..o
    });
    match component_present(sys, c, &listed(sys)) {
        Found::Enough(v) => {
            // Another version than the package's was there already, or came another way.
            let ours = a
                .version
                .as_deref()
                .is_none_or(|w| super::same_version(&v, w));
            let o = if ours {
                origin_now(origin, Some(&v))
            } else {
                Value::Null
            };
            out.record.insert(k.into(), record(o, &v));
        }
        Found::Older(v) if note.is_none() => {
            return Err(fail(format!(
                "installed, but the version is still {v} (needs {})",
                opt(&c["at_least"]).unwrap_or_default()
            )))
        }
        _ => {
            out.record.insert(
                k.into(),
                json!({"done": c["mdm"]["sha256"], "origin": origin_now(origin, None)}),
            );
        }
    }
    if note.is_some() {
        out.note = Some(format!("{} is installed; a restart completes it", name(c)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{Applications, Plugin};
    use super::*;
    use crate::sys::FakeSys;

    const APP: &str = "11111111-1111-1111-1111-111111111111";
    const VC: &str = "22222222-2222-2222-2222-222222222222";
    const LIST: &str = "powershell.exe -NoProfile -NonInteractive -Command Get-ItemProperty";
    const FIND: &str = "powershell.exe -NoProfile -NonInteractive -Command $n = 'Tool'";

    fn tool() -> Value {
        json!({"name": "Tool", "action": "install", "format": "exe", "version": "2.0",
        "display_name": "Tool", "install_args": ["/S"],
        "mdm": {"app_id": APP, "sha256": "a".repeat(64), "local_path": r"C:\c\tool.exe",
                "components": [{
             "name": "Visual C++ runtime", "format": "exe", "version": "14.44",
             "install_args": ["/quiet"], "at_least": "14.30",
             "detect": {"display_names": ["Microsoft Visual C++ v14 Redistributable (x64)",
                 "Microsoft Visual C++ 2015-2022 Redistributable (x64)"], "match": "prefix"},
             "mdm": {"app_id": VC, "sha256": "b".repeat(64), "local_path": r"C:\c\vc.exe"}
        }]}})
    }

    fn has_vc(sys: &FakeSys, version: &str) {
        sys.answer(
            LIST,
            0,
            &format!("listed:{version}|Microsoft Visual C++ 2015-2022 Redistributable (x64) - {version}\r\n"),
        );
    }

    #[test]
    fn installs_before_the_app() {
        let sys = FakeSys::new(Platform::Windows);
        let r = Applications.apply(&sys, "tool", &tool(), None);
        let ran = sys.ran();
        let at = |p: &str| ran.iter().position(|c| c.starts_with(p));
        assert!(at(r"C:\c\vc.exe /quiet").unwrap() < at(r"C:\c\tool.exe /S").unwrap());
        // The PC lists nothing afterwards: not run again for this package, also when marked.
        let rec = r.record.unwrap();
        assert_eq!(rec["components"][VC]["done"], "b".repeat(64));
        let sys = FakeSys::new(Platform::Windows);
        Applications.apply(&sys, "tool", &tool(), Some(&rec));
        assert!(!sys.ran().iter().any(|c| c.starts_with(r"C:\c\vc.exe")));
    }

    #[test]
    fn a_newer_one_is_left_alone_and_an_older_one_is_updated() {
        let sys = FakeSys::new(Platform::Windows);
        has_vc(&sys, "14.50.1");
        sys.answer(FIND, 0, "found:2.0");
        let r = Applications.apply(&sys, "tool", &tool(), None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(!sys.ran().iter().any(|c| c.starts_with(r"C:\c\")));
        // An app that is there already still gets what it lacks.
        let sys = FakeSys::new(Platform::Windows);
        has_vc(&sys, "14.20");
        sys.answer(FIND, 0, "found:2.0");
        let r = Applications.apply(&sys, "tool", &tool(), None);
        assert!(sys.ran().iter().any(|c| c.starts_with(r"C:\c\vc.exe")));
        assert_eq!(r.state, SettingState::Failed, "{:?}", r.detail);
        assert!(r.detail.unwrap().contains("still 14.20 (needs 14.30)"));
    }

    #[test]
    fn the_app_waits_for_what_it_needs() {
        let sys = FakeSys::new(Platform::Windows);
        let mut v = tool();
        v["mdm"]["components"][0]["mdm"]
            .as_object_mut()
            .unwrap()
            .remove("local_path");
        let r = Applications.apply(&sys, "tool", &v, None);
        assert_eq!(r.state, SettingState::Pending);
        assert!(!sys.ran().iter().any(|c| c.starts_with(r"C:\c\")));
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(r"C:\c\vc.exe", 5, "");
        let r = Applications.apply(&sys, "tool", &tool(), None);
        assert_eq!(r.state, SettingState::Failed);
        assert!(r.detail.unwrap().starts_with("needs Visual C++ runtime:"));
        assert!(!sys.ran().iter().any(|c| c.starts_with(r"C:\c\tool")));
        // "A newer one is there" is no failure.
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(r"C:\c\vc.exe", 1638, "");
        Applications.apply(&sys, "tool", &tool(), None);
        assert!(sys.ran().iter().any(|c| c.starts_with(r"C:\c\tool")));
    }

    #[test]
    fn only_missing_ones_are_downloaded() {
        let sys = FakeSys::new(Platform::Windows);
        has_vc(&sys, "14.44");
        let mut m = MergedPolicy {
            settings: vec![serde_json::from_value(json!({
                "type": "desktop.applications@1", "id": "tool", "value": tool(),
                "policy_id": APP, "policy_version": 1, "priority": 1
            }))
            .unwrap()],
            overridden: vec![],
        };
        mark(&sys, &mut m, &Default::default());
        let c = of(&m.settings[0].setting.value)[0].clone();
        assert_eq!(c["present"], "14.44");
        assert!(!wanted(&c));
        assert!(wanted(&of(&tool())[0]));
    }

    #[test]
    fn a_runtime_component_is_found_by_its_registry_entries() {
        let sys = FakeSys::new(Platform::Windows);
        let mut c = of(&tool())[0].clone();
        c["runtime"] = json!("vcredist");
        c["arch"] = json!("x64");
        let none: &[(String, String)] = &[];
        assert_eq!(component_present(&sys, &c, none), Found::No);
        // Installed under a name the listing would miss: the registry still says so.
        crate::runtimes::tests::vcredist(&sys, r"HKLM\SOFTWARE", "X64", "v14.20.27508.01");
        assert_eq!(
            component_present(&sys, &c, none),
            Found::Older("14.20.27508.01".into())
        );
        crate::runtimes::tests::vcredist(&sys, r"HKLM\SOFTWARE", "X64", "v14.52.37029.00");
        assert_eq!(
            component_present(&sys, &c, none),
            Found::Enough("14.52.37029.00".into())
        );
        // Not a runtime: found by its names as before.
        has_vc(&sys, "14.44");
        let plain = of(&tool())[0].clone();
        assert_eq!(
            component_present(&sys, &plain, &listed(&sys)),
            Found::Enough("14.44".into())
        );
    }
}
