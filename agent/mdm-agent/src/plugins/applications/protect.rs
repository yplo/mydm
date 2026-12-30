// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Uninstalling an app is blocked where the policy says so (`when_uninstalled: block`,
//! docs/design/app-version-choices.md, contract §81).
//!
//! Only the usual ways are closed. Windows: no Uninstall and Change button (`NoRemove`,
//! `NoModify`); apt, dnf and yum: the package is protected; pkg: it is locked. Alpine and SUSE
//! have nothing that blocks removing without blocking updates too. An administrator can get round
//! each of these, and the next round installs the app again. The block is looked at in every
//! round, since an update writes the app's entry anew, and it goes when the setting does.

use super::{entries, has, listed, opt, out_text, App};
use crate::plugins::Applied;
use crate::sys::{RegValue, Sys};
use mdm_core::app_choices::WHEN_UNINSTALLED;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// In a setting's record: what the agent wrote for the block.
const PROTECTED: &str = "protected";
const UNINSTALL: [&str; 2] = [
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];
const BUTTONS: [&str; 2] = ["NoRemove", "NoModify"];
const CANT: &str =
    "uninstalling can't be blocked here; it is installed again if someone removes it";

/// After a round of the setting: set the block, or take away one an earlier round set.
pub(super) fn settle(
    sys: &dyn Sys,
    value: &Value,
    a: Option<&App>,
    prev: Option<&Value>,
    mut r: Applied,
) -> Applied {
    let had = prev.map(|p| &p[PROTECTED]).filter(|p| !p.is_null());
    let there = r
        .record
        .as_ref()
        .is_some_and(|x| x["installed_version"].is_string());
    let wanted = a.filter(|a| a.install && !a.offer && value[WHEN_UNINSTALLED] == "block" && there);
    let Some(a) = wanted else {
        if let Some(p) = had {
            let left = lift(sys, p);
            if let Some(rec) = r.record.as_mut() {
                rec[PROTECTED] = match &left {
                    Ok(()) => Value::Null,
                    Err(_) => p.clone(),
                };
            }
        }
        return r;
    };
    let set = set(sys, a, r.record.as_ref().unwrap_or(&Value::Null), had);
    let note = match set {
        Ok(p) => {
            if let Some(rec) = r.record.as_mut() {
                rec[PROTECTED] = p;
            }
            return r;
        }
        Err(e) => e,
    };
    if let (Some(rec), Some(p)) = (r.record.as_mut(), had) {
        rec[PROTECTED] = p.clone();
    }
    r.detail = Some(match r.detail.take() {
        Some(d) => format!("{d}; {note}"),
        None => note,
    });
    r
}

/// Before MyDM itself removes the app, and once the setting is gone.
pub(super) fn lift_record(sys: &dyn Sys, record: &Value) -> Result<(), String> {
    match &record[PROTECTED] {
        Value::Null => Ok(()),
        p => lift(sys, p),
    }
}

/// Before MyDM removes a package: whichever setting blocked it.
pub(super) fn open(sys: &dyn Sys, a: &App) {
    if let (Some(p), "deb" | "rpm") = (a.package_name.as_deref(), a.format.as_str()) {
        for (f, _) in files(sys, &a.format, p) {
            if sys.exists(&f) {
                let _ = sys.remove(&f);
                let _ = apt_reads_again(sys, &f);
            }
        }
    }
}

/// apt notes which packages it must not remove when it builds its cache, not when it runs: without
/// the cache the next run builds it again, with the files as they are now.
fn apt_reads_again(sys: &dyn Sys, file: &Path) -> Result<(), String> {
    if !file.starts_with("/etc/apt") {
        return Ok(());
    }
    for name in ["pkgcache.bin", "srcpkgcache.bin"] {
        let cache = Path::new("/var/cache/apt").join(name);
        if sys.exists(&cache) {
            sys.remove(&cache)
                .map_err(|e| format!("{}: {e}", cache.display()))?;
        }
    }
    Ok(())
}

fn lift(sys: &dyn Sys, p: &Value) -> Result<(), String> {
    let mut errors = vec![];
    for f in p["files"].as_array().into_iter().flatten() {
        let Some(f) = f.as_str().map(PathBuf::from) else {
            continue;
        };
        if sys.exists(&f) {
            if let Err(e) = sys.remove(&f) {
                errors.push(format!("{}: {e}", f.display()));
            }
        }
        // Also when the file is gone already: an earlier try may have stopped in between.
        if let Err(e) = apt_reads_again(sys, &f) {
            errors.push(e);
        }
    }
    for v in p["values"].as_array().into_iter().flatten() {
        let (Some(k), Some(n)) = (v["key"].as_str(), v["name"].as_str()) else {
            continue;
        };
        // An update may have taken the entry with it.
        if matches!(sys.reg_get(k, n), Ok(Some(_))) {
            if let Err(e) = sys.reg_delete(k, n) {
                errors.push(format!("{k}: {e}"));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// The files that protect a package, with their content.
fn files(sys: &dyn Sys, format: &str, package: &str) -> Vec<(PathBuf, String)> {
    // apt skips files with other characters in their name.
    let safe: String = package
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    match format {
        "deb" if has(sys, "apt-get") => vec![(
            format!("/etc/apt/apt.conf.d/90mydm-protected-{safe}").into(),
            format!(
                "// MyDM: the policy blocks uninstalling this package.\n\
                 pkgCacheGen::ForceImportant {{ \"{package}\"; }};\n"
            ),
        )],
        "rpm" => {
            let dir = if has(sys, "dnf") {
                "/etc/dnf/protected.d"
            } else if has(sys, "yum") {
                "/etc/yum/protected.d"
            } else {
                return vec![];
            };
            vec![(
                format!("{dir}/mydm-{safe}.conf").into(),
                format!("{package}\n"),
            )]
        }
        _ => vec![],
    }
}

fn set(sys: &dyn Sys, a: &App, rec: &Value, had: Option<&Value>) -> Result<Value, String> {
    if sys.platform() == Platform::Windows {
        return hide(sys, a, rec, had);
    }
    let package = a.package_name.as_deref().unwrap_or_default();
    if a.format == "pkg" {
        let (_, _, locked) = out_text(sys.run("pkg", &["query", "%k", package]));
        if locked.trim() != "1" {
            let _ = sys.run("pkg", &["lock", "-y", "-q", package]);
        }
        // Packages MyDM installs are locked anyway, also without a block.
        return Ok(Value::Null);
    }
    let files = files(sys, &a.format, package);
    if files.is_empty() {
        return Err(CANT.into());
    }
    for (path, text) in &files {
        if sys.read(path).ok().flatten().as_deref() != Some(text.as_bytes()) {
            sys.write(path, text.as_bytes(), 0o644)
                .map_err(|e| format!("uninstalling isn't blocked: {}: {e}", path.display()))?;
            if let Err(e) = apt_reads_again(sys, path) {
                // Tried again in the next round, which finds no file.
                let _ = sys.remove(path);
                return Err(format!("uninstalling isn't blocked: {e}"));
            }
        }
    }
    let names: Vec<String> = files.iter().map(|(p, _)| p.display().to_string()).collect();
    Ok(json!({ "files": names }))
}

/// The app's entries under Apps and features, as the registry names them.
fn keys(sys: &dyn Sys, a: &App, rec: &Value) -> Vec<String> {
    if let Some(code) = a.product_code.as_deref().filter(|_| a.format == "msi") {
        let own: Vec<String> = UNINSTALL
            .iter()
            .map(|u| format!(r"{u}\{code}"))
            .filter(|k| sys.reg_key_exists(k).unwrap_or(false))
            .collect();
        if !own.is_empty() {
            return own;
        }
    }
    let exact = opt(&rec["registered"]["name"]);
    let prefix = exact.is_none() && (a.display_name.is_none() || a.display_prefix);
    let name = exact
        .or_else(|| a.display_name.clone())
        .unwrap_or_else(|| a.name.clone());
    let mut asks = vec![listed(&name, prefix)];
    if let Some(k) = &a.uninstall_key {
        asks.push(entries(k, "$d -and $_.PSChildName -eq $n"));
    }
    asks.iter()
        .find_map(|list| {
            let ps = format!(
                "{list} | Sort-Object {{ $_.DisplayName -ne $n }}, {{ $_.SystemComponent -eq 1 }} | Select-Object -First 1 | ForEach-Object {{ 'key:' + $_.PSPath }}"
            );
            let (_, _, text) = out_text(sys.run(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &ps],
            ));
            text.lines().find_map(entry)
        })
        .into_iter()
        .collect()
}

/// `key:Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\...\Uninstall\<app>`, and nothing
/// outside of the two lists.
fn entry(line: &str) -> Option<String> {
    let path = line.trim().strip_prefix("key:")?.split_once("::")?.1;
    let key = format!("HKLM{}", path.strip_prefix("HKEY_LOCAL_MACHINE")?);
    UNINSTALL
        .iter()
        .any(|u| {
            key.len() > u.len() + 1
                && key.is_char_boundary(u.len())
                && key[..u.len()].eq_ignore_ascii_case(u)
                && key[u.len()..].starts_with('\\')
                && !key[u.len() + 1..].contains('\\')
        })
        .then_some(key)
}

/// Windows: takes the buttons away. A value that is there already is the app's own and stays.
fn hide(sys: &dyn Sys, a: &App, rec: &Value, had: Option<&Value>) -> Result<Value, String> {
    let keys = keys(sys, a, rec);
    if keys.is_empty() {
        return Err("uninstalling isn't blocked: Windows doesn't list the app".into());
    }
    let ours = |k: &str, n: &str| {
        had.and_then(|h| h["values"].as_array())
            .into_iter()
            .flatten()
            .any(|v| v["key"] == k && v["name"] == n)
    };
    let mut values = vec![];
    for k in &keys {
        for n in BUTTONS {
            let now = sys.reg_get(k, n).ok().flatten();
            if now == Some(RegValue::Dword(1)) {
                if ours(k, n) {
                    values.push(json!({"key": k, "name": n}));
                }
                continue;
            }
            sys.reg_set(k, n, &RegValue::Dword(1))
                .map_err(|e| format!("uninstalling isn't blocked: {k}: {e}"))?;
            values.push(json!({"key": k, "name": n}));
        }
    }
    Ok(json!({ "values": values }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const CODE: &str = "{23170F69-40C1-2702-2301-000001000000}";

    fn parsed(v: &Value) -> App {
        super::super::parse(v).unwrap()
    }

    fn there(rec: Value) -> Applied {
        Applied::ok(false, Some(rec))
    }

    #[test]
    fn windows_takes_the_uninstall_button_away_and_gives_it_back() {
        let sys = FakeSys::new(Platform::Windows);
        let key = format!(r"{}\{CODE}", UNINSTALL[0]);
        sys.reg_set(&key, "DisplayName", &RegValue::String("7-Zip".into()))
            .unwrap();
        // The app's own value: never taken away.
        sys.reg_set(&key, "NoModify", &RegValue::Dword(1)).unwrap();
        let mut v = json!({"name": "7-Zip", "action": "install", "format": "msi", "version": "23.01",
            "product_code": CODE, "when_uninstalled": "block",
            "mdm": {"sha256": "a".repeat(64)}});
        let rec = settle(
            &sys,
            &v,
            Some(&parsed(&v)),
            None,
            there(json!({"installed_version": "23.01"})),
        );
        let rec = rec.record.unwrap();
        assert_eq!(
            sys.reg_get(&key, "NoRemove").unwrap(),
            Some(RegValue::Dword(1))
        );
        v["when_uninstalled"] = json!("reinstall");
        let after = settle(
            &sys,
            &v,
            Some(&parsed(&v)),
            Some(&rec),
            there(json!({"installed_version": "23.01"})),
        );
        assert!(after.record.unwrap()[PROTECTED].is_null());
        assert_eq!(sys.reg_get(&key, "NoRemove").unwrap(), None);
        assert_eq!(
            sys.reg_get(&key, "NoModify").unwrap(),
            Some(RegValue::Dword(1))
        );
    }

    #[test]
    fn linux_protects_the_package_and_says_where_it_cant() {
        let v = json!({"name": "GIMP", "action": "install", "format": "deb", "version": "3.0",
            "package_name": "gimp", "when_uninstalled": "block", "mdm": {"sha256": "a".repeat(64)}});
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("apt-get --version", 0, "apt 2.9");
        let cache = PathBuf::from("/var/cache/apt/pkgcache.bin");
        sys.write(&cache, b"old", 0o644).unwrap();
        let r = settle(
            &sys,
            &v,
            Some(&parsed(&v)),
            None,
            there(json!({"installed_version": "3.0"})),
        );
        let file = PathBuf::from("/etc/apt/apt.conf.d/90mydm-protected-gimp");
        assert!(sys.exists(&file), "{:?}", r.detail);
        assert!(!sys.exists(&cache), "apt must read the file");
        sys.write(&cache, b"built with the block", 0o644).unwrap();
        // The next round changes nothing, so apt keeps its cache.
        let again = settle(
            &sys,
            &v,
            Some(&parsed(&v)),
            r.record.as_ref(),
            there(json!({"installed_version": "3.0"})),
        );
        assert!(sys.exists(&cache));
        lift_record(&sys, &again.record.unwrap()).unwrap();
        assert!(!sys.exists(&file));
        assert!(!sys.exists(&cache), "apt must forget the block");
        // Not installed: nothing to protect.
        settle(&sys, &v, Some(&parsed(&v)), None, there(json!({})));
        assert!(!sys.exists(&file));
        // SUSE: neither dnf nor yum.
        let mut rpm = v.clone();
        rpm["format"] = json!("rpm");
        let suse = FakeSys::new(Platform::Linux);
        suse.answer("dnf --version", 127, "");
        suse.answer("yum --version", 127, "");
        let r = settle(
            &suse,
            &rpm,
            Some(&parsed(&rpm)),
            None,
            there(json!({"installed_version": "3.0"})),
        );
        assert_eq!(r.detail.as_deref(), Some(CANT));
    }

    #[test]
    fn only_entries_of_the_two_lists_are_touched() {
        let hk = r"key:Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE";
        let good = r"\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Notepad++";
        assert!(entry(&format!("{hk}{good}")).is_some());
        assert_eq!(entry(&format!(r"{hk}\SOFTWARE\Contoso\App")), None);
        assert_eq!(entry(&format!(r"{hk}{good}\sub")), None);
    }
}
