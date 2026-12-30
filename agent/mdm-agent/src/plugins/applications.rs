// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.applications@1`: install, update or remove one application from a package in the
//! content store (PLAN.md, Plugins: apps; README phase 5 exit test "install a catalog app").
//!
//! The package arrives through the content cache (`crate::content`): `value.mdm.local_path` is the
//! hash-checked local copy. Detection decides whether anything runs:
//! - MSI: the product code's Uninstall key (64- and 32-bit views) and its DisplayVersion;
//! - EXE: an Uninstall entry whose DisplayName matches, and its DisplayVersion;
//! - .deb / .rpm: `dpkg-query` / `rpm -q` for the package name and its version;
//! - Alpine (`linux.apk_package@1`, [`ApkPackages`]): `apk info -e -v` for the package name;
//! - FreeBSD (`freebsd.pkg_package@1`, [`PkgPackages`]): `pkg query %v` for the package name.
//!
//! Installs are silent (`msiexec /i … /qn`, the EXE's own switches, `apt-get install` or `dnf`,
//! `yum`, `zypper install` of the local file, so dependencies come from the device's
//! repositories, falling back to `dpkg -i` / `rpm -U`). The record notes whether the
//! agent installed it, so `uninstall_on_removal` only ever removes what the agent put there.

mod by_hand;
pub(crate) mod choice;
pub(crate) mod components;
pub(crate) mod package_set;
mod protect;
mod registered;
pub(crate) mod scope;

use super::{Applied, Plugin};
use crate::app_origin::{carried, Installed};
use crate::sys::{Output, Sys};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};

pub struct Applications;

/// `desktop.store_app@1`: the same package fields, offered in the app store and installed only
/// when someone on the device asks for it (`crate::appstore`).
pub struct StoreApps;

/// `desktop.app_upgrade@1`: the same package fields, installed only where an older version of
/// the application is already installed (PLAN.md, "Installed apps linked to feed packages").
/// Never installs it fresh, never downgrades, never uninstalls.
pub struct AppUpgrade;

/// `linux.apk_package@1`: one Alpine package, installed with `apk add` (PLAN.md, "Upstream
/// updates", Alpine sources). A setting type of its own rather than a new `format` of
/// `desktop.applications@1`, so older agents report it unsupported instead of failing on an
/// unknown format (AGENTS.md rule 5). Handled as an application of the internal format `apk`.
pub struct ApkPackages;

/// The setting type name of [`ApkPackages`].
pub const APK_TYPE: &str = "linux.apk_package";

/// `freebsd.pkg_package@1`: one FreeBSD package, installed with `pkg add` and locked so
/// `pkg upgrade` leaves it to the MDM (docs/design/freebsd-agent.md). Handled as an application
/// of the internal format `pkg`.
pub struct PkgPackages;

/// The setting type name of [`PkgPackages`].
pub const PKG_TYPE: &str = "freebsd.pkg_package";

const UNINSTALL: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL32: &str = r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

#[derive(Debug, Clone)]
pub(super) struct App {
    pub(super) name: String,
    install: bool,
    /// Offered in the app store (`action: available`); installed only when `requested`.
    offer: bool,
    requested: bool,
    pub(super) format: String,
    pub(super) version: Option<String>,
    product_code: Option<String>,
    msi_properties: Vec<String>,
    install_args: Vec<String>,
    display_name: Option<String>,
    /// EXE: the installed name only has to start with `display_name`.
    display_prefix: bool,
    /// EXE: the registry key of its Apps and features entry, where the feed says it. Looked for
    /// when no entry has the app's name; never for an app to be taken away.
    uninstall_key: Option<String>,
    /// The app is to be taken away: its name is compared as
    /// `mdm_core::installed_name::is_to_remove` does.
    to_remove: bool,
    /// MSI: install per machine (ALLUSERS=1).
    machine: bool,
    /// Windows: delete the Public desktop shortcuts an install adds.
    remove_shortcuts: bool,
    package_name: Option<String>,
    pub(super) local_path: Option<String>,
    /// The package's SHA-256, for the install progress the user's apps show.
    pub(super) sha256: Option<String>,
    /// Linux: packages installed in the same transaction ([`package_set`]).
    with: Vec<package_set::With>,
    /// The package is older than the version that is there: package managers want to be told.
    back: bool,
}

/// What [`detect`] needs to find an installed app, for records of earlier rounds.
pub(super) fn probe(
    format: &str,
    product_code: Option<String>,
    package_name: Option<String>,
    display_name: Option<String>,
    display_prefix: bool,
) -> App {
    App {
        name: String::new(),
        install: false,
        offer: false,
        requested: false,
        format: format.to_string(),
        version: None,
        product_code,
        msi_properties: vec![],
        install_args: vec![],
        display_name,
        display_prefix,
        uninstall_key: None,
        to_remove: false,
        machine: false,
        remove_shortcuts: false,
        package_name,
        local_path: None,
        sha256: None,
        with: vec![],
        back: false,
    }
}

/// The version installed now of an app this agent installed earlier (crate::app_origin).
pub(crate) fn installed_version(sys: &dyn Sys, o: &Installed) -> Option<String> {
    if o.format == "archive" {
        return super::archive_apps::installed(sys, o.product_code.as_deref()?);
    }
    if o.format == mdm_core::msix_app::FORMAT {
        return super::msix_apps::installed(sys, o.product_code.as_deref()?);
    }
    // An MSI that registered no product (Mozilla's runs its EXE installer) is found by the
    // installed name its install added, after its product code.
    let msi = o.format == "msi" && o.product_code.is_some();
    if let Some(v) = o
        .product_code
        .as_deref()
        .filter(|_| msi)
        .and_then(|c| msi_version(sys, c))
    {
        return Some(v);
    }
    if !msi || !o.display_names.is_empty() {
        if let Some(v) = newest_listed(sys, &o.display_names, o.display_prefix) {
            return Some(v);
        }
    }
    let a = probe(
        &o.format,
        o.product_code.clone(),
        o.package_name.clone(),
        None,
        false,
    );
    detect(sys, &a)
}

/// What to remember when this agent's installer ran for a catalog app (crate::app_origin);
/// `None` for a setting that names no catalog app.
pub(super) fn origin(value: &Value, a: &App) -> Option<Installed> {
    Some(Installed {
        app_id: crate::app_origin::catalog_app(value)?,
        format: a.format.clone(),
        version: None,
        sha256: a.sha256.clone(),
        product_code: a.product_code.clone(),
        package_name: a.package_name.clone(),
        display_names: a.display_name.iter().cloned().collect(),
        display_prefix: a.display_prefix,
        at: Some(chrono::Utc::now()),
        folders: vec![],
        helpers: vec![],
        started: None,
    })
}

pub(super) fn origin_now(o: Option<Installed>, version: Option<&String>) -> Value {
    json!(o.map(|o| Installed {
        version: version.cloned(),
        ..o
    }))
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(String::from))
        .collect()
}

fn opt(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(String::from)
}

pub(super) fn parse(v: &Value) -> Result<App, String> {
    let with = package_set::with(v);
    let a = App {
        name: opt(&v["name"]).ok_or("`name` is required")?,
        install: match v["action"].as_str() {
            None | Some("install") | Some("available") => true,
            Some("remove") => false,
            Some(o) => return Err(format!("unknown action {o:?}")),
        },
        offer: v["action"].as_str() == Some("available"),
        requested: v.pointer("/mdm/requested").and_then(Value::as_bool) == Some(true),
        format: opt(&v["format"]).ok_or("`format` is required")?,
        version: opt(&v["version"]),
        product_code: opt(&v["product_code"]).map(|c| c.to_ascii_uppercase()),
        msi_properties: strings(&v["msi_properties"]),
        install_args: strings(&v["install_args"]),
        display_name: opt(&v["display_name"]),
        display_prefix: v["display_name_match"].as_str() == Some("prefix"),
        uninstall_key: v.pointer("/mdm/uninstall_key").and_then(opt),
        to_remove: v["action"].as_str() == Some("remove"),
        machine: v["install_scope"].as_str() == Some("machine"),
        remove_shortcuts: v["remove_desktop_shortcuts"].as_bool() == Some(true),
        package_name: opt(&v["package_name"]),
        // The app waits for the packages that go with it.
        local_path: v
            .pointer("/mdm/local_path")
            .and_then(opt)
            .filter(|_| with.is_some()),
        sha256: v.pointer("/mdm/sha256").and_then(opt),
        with: with.unwrap_or_default(),
        back: false,
    };
    // The schema checks these; checked again because they reach command lines.
    let guid = |c: &str| {
        c.len() == 38
            && c.starts_with('{')
            && c.ends_with('}')
            && c[1..37].chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    };
    let pkg = |p: &str| {
        !p.starts_with('-')
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+._-".contains(c))
    };
    // Taking away the agent ends the device's management: unenrolling does that, never a policy.
    if !a.install
        && a.package_name
            .as_deref()
            .is_some_and(|p| p.starts_with("mydm-agent"))
    {
        return Err("MyDM's own agent can't be removed by a policy; unenroll the device".into());
    }
    match a.format.as_str() {
        "msi" if !a.product_code.as_deref().is_some_and(guid) => {
            Err("MSI needs its product code".into())
        }
        "exe" if a.display_name.is_none() => {
            Err("EXE needs the installed name (display_name) to detect it".into())
        }
        "deb" | "rpm" | "apk" | "pkg" if !a.package_name.as_deref().is_some_and(pkg) => {
            Err(format!("{} needs the package name", a.format))
        }
        "msi" | "exe" | "deb" | "rpm" | "apk" | "pkg" => Ok(a),
        f => Err(format!("unknown format {f:?}")),
    }
}

/// The inside of a single-quoted PowerShell string: PowerShell also ends such a string at the
/// typographic quotes U+2018 to U+201B, so each of those is doubled like `'`.
pub(super) fn ps_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out
}

/// The shared desktop, where per-machine installs put their shortcuts.
fn public_desktop(sys: &dyn Sys) -> String {
    match sys.reg_get(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
        "Common Desktop",
    ) {
        Ok(Some(crate::sys::RegValue::String(p))) if !p.is_empty() => p,
        _ => r"C:\Users\Public\Desktop".into(),
    }
}

fn shortcuts(sys: &dyn Sys, dir: &str) -> Vec<String> {
    sys.list_dir(std::path::Path::new(dir))
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n.to_ascii_lowercase().ends_with(".lnk"))
        .collect()
}

fn out_text(r: std::io::Result<crate::sys::Output>) -> (bool, i32, String) {
    match r {
        Ok(o) => (o.ok(), o.code, o.text()),
        Err(e) => (false, -1, e.to_string()),
    }
}

/// What a failed (un)installer says; most Windows installers print nothing. The store tells the
/// common ones apart by this text (`mdm_core::store_failure`).
fn exited(what: &str, code: i32, text: &str) -> String {
    match text.trim() {
        "" => format!("{what} exited {code}"),
        t => format!("{what} exited {code}: {t}"),
    }
}

/// Installed version, `Some("")` when installed with no version known, `None` when absent.
/// The installed version of an MSI product, by product code (`None`: not installed).
fn msi_version(sys: &dyn Sys, code: &str) -> Option<String> {
    [UNINSTALL, UNINSTALL32].iter().find_map(|base| {
        let key = format!(r"{base}\{code}");
        sys.reg_get(&key, "DisplayName").ok().flatten()?;
        Some(match sys.reg_get(&key, "DisplayVersion").ok().flatten() {
            Some(crate::sys::RegValue::String(v)) => v,
            _ => String::new(),
        })
    })
}

/// An MSI update usually has a new product code, so the new version isn't found while the old
/// one is installed: the version installed under the product code of an earlier round is the one
/// being updated from (crate::schedule holds that update like any other). Returns that version
/// and product code; a held round keeps the code in its record as `updating_from_product_code`.
fn msi_updating_from(sys: &dyn Sys, a: &App, prev: Option<&Value>) -> Option<(String, String)> {
    if a.format != "msi" {
        return None;
    }
    let p = prev?;
    [&p["updating_from_product_code"], &p["product_code"]]
        .iter()
        .filter_map(|v| v.as_str())
        .filter(|c| a.product_code.as_deref() != Some(*c))
        .find_map(|c| msi_version(sys, c).map(|v| (v, c.to_string())))
}

/// PowerShell that yields the Apps and features entry of an EXE-installed app, found by its
/// display name: the exact name, or with `display_prefix` one that `mdm_core::installed_name`
/// takes for it ("Notepad++ (64-bit x64)", "WinMerge 2.16.60.2 x64"); the exact name before
/// longer ones ("Git" before "Git LFS"), and what Windows doesn't show last (the parts of a
/// bundle such as Python's). For an app to be taken away, only [`listed_to_remove`] counts.
fn exe_entry(a: &App) -> Option<String> {
    let name = a.display_name.as_deref()?;
    if a.to_remove {
        return Some(format!(
            "{} | Sort-Object {{ $_.DisplayName -ne $n }} | Select-Object -First 1",
            listed_to_remove(name, a.display_prefix)
        ));
    }
    Some(format!(
        "{} | Sort-Object {{ $_.DisplayName -ne $n }}, {{ $_.SystemComponent -eq 1 }} | Select-Object -First 1",
        listed(name, a.display_prefix)
    ))
}

/// The version of the entry under Apps and features whose registry key has this name.
fn listed_by_key(sys: &dyn Sys, a: &App) -> Option<String> {
    let key = a.uninstall_key.as_deref().filter(|_| !a.to_remove)?;
    let ps = format!(
        "{} | Select-Object -First 1 | ForEach-Object {{ 'found:' + $_.DisplayVersion }}",
        entries(key, "$d -and $_.PSChildName -eq $n")
    );
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &ps],
        )
        .ok()?;
    o.stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("found:"))
        .map(|v| v.trim().to_string())
}

/// PowerShell that sets `$n` and yields every Apps and features entry with this name.
fn listed(name: &str, prefix: bool) -> String {
    match mdm_core::installed_name::pattern(name).filter(|_| prefix) {
        Some(p) => entries(
            name,
            &format!("$d -and ($d -eq $n -or $d -match '{}')", ps_quote(&p)),
        ),
        None => entries(name, "$d -eq $n"),
    }
}

/// [`listed`] for an app to be taken away: `mdm_core::installed_name::is_to_remove`.
fn listed_to_remove(name: &str, prefix: bool) -> String {
    entries(
        name,
        if prefix {
            "$d -and ($d -eq $n -or ($d.StartsWith($n, [StringComparison]::OrdinalIgnoreCase) -and ' ([-'.Contains([string]$d[$n.Length])))"
        } else {
            "$d -eq $n"
        },
    )
}

/// Why an app to be taken away counts as still here although no entry has its name: one that
/// [`listed`] finds as this app does. It is only named, never removed, since it can be another
/// version or edition that somebody else installed.
fn similar_left(sys: &dyn Sys, a: &App) -> Option<String> {
    if !a.to_remove || !a.display_prefix || !matches!(a.format.as_str(), "msi" | "exe") {
        return None;
    }
    let name = a.display_name.as_deref()?;
    let ps = format!(
        "{} | Sort-Object {{ $_.SystemComponent -eq 1 }} | Select-Object -First 1 | ForEach-Object {{ 'similar:' + $_.DisplayName }}",
        listed(name, true)
    );
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &ps],
        )
        .ok()?;
    let found = o
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("similar:"))?
        .trim();
    Some(format!(
        "found under a similar name, not removed: {found}; to remove it, set the installed name to exactly that"
    ))
}

/// PowerShell that sets `$n` and yields the Apps and features entries whose name `$d` passes
/// `filter`.
fn entries(name: &str, filter: &str) -> String {
    let name = ps_quote(name);
    format!(
        "$n = '{name}'; Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object {{ $d = $_.DisplayName; {filter} }}"
    )
}

/// The MSI product code behind an EXE-installed app: many EXE installers (VMware Tools, most
/// WiX and InstallShield bundles of one MSI) only wrap a Windows Installer package, and their
/// Apps and features entry is then the MSI's own, keyed by its product code with
/// `WindowsInstaller` = 1. Only a well-formed product code is returned, so nothing read from the
/// registry ever reaches msiexec but `{8-4-4-4-12 hex}`.
fn exe_msi_code(sys: &dyn Sys, a: &App) -> Option<String> {
    let ps = format!(
        "{} | Where-Object {{ $_.WindowsInstaller -eq 1 }} | ForEach-Object {{ 'code:' + $_.PSChildName }}",
        exe_entry(a)?
    );
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &ps],
        )
        .ok()?;
    o.stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("code:"))
        .map(str::trim)
        .filter(|c| is_product_code(c))
        .map(str::to_string)
}

fn is_product_code(c: &str) -> bool {
    let Some(inner) = c.strip_prefix('{').and_then(|c| c.strip_suffix('}')) else {
        return false;
    };
    let parts: Vec<&str> = inner.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.chars().all(|ch| ch.is_ascii_hexdigit()))
}

/// One entry under Apps and features: its name, version and whether Windows Installer wrote it or
/// Windows hides it (the parts of a bundle).
#[derive(Debug, Clone, PartialEq)]
struct ArpEntry {
    name: String,
    version: String,
    msi: bool,
}

/// Every entry under Apps and features (both registry views); `None` when it can't be read.
fn arp_entries(sys: &dyn Sys) -> Option<Vec<ArpEntry>> {
    let ps = "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object { 'arp' + [char]9 + [int]($_.WindowsInstaller -eq 1 -or $_.SystemComponent -eq 1) + [char]9 + $_.DisplayVersion + [char]9 + $_.DisplayName }";
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", ps],
        )
        .ok()
        .filter(|o| o.ok())?;
    let all: Vec<ArpEntry> = o
        .stdout
        .lines()
        .filter_map(|l| {
            let mut f = l.trim_end_matches('\r').splitn(4, '\t');
            (f.next()? == "arp").then_some(())?;
            let msi = f.next()? == "1";
            let version = f.next()?.trim().to_string();
            let name = f.next()?.trim().to_string();
            (!name.is_empty() && name.chars().count() <= 200).then_some(ArpEntry {
                name,
                version,
                msi,
            })
        })
        .collect();
    // A machine always lists something: an empty answer is a failed read, not an empty list.
    (!all.is_empty()).then_some(all)
}

/// The installed name an MSI's install added under Apps and features when the MSI itself
/// registered no product (Mozilla's Firefox MSI only runs the EXE installer, which adds
/// "Mozilla Firefox (x64 en-US)" and "Mozilla Maintenance Service"). Among the entries that are
/// new or have a new version, the one sharing the most words with the app's name, or the only
/// one; `None` when that doesn't single one out.
fn learned_msi_name(app: &str, before: &[ArpEntry], after: &[ArpEntry]) -> Option<String> {
    let words = |s: &str| -> Vec<String> {
        s.split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.chars().count() >= 3)
            .map(str::to_lowercase)
            .collect()
    };
    let mut new: Vec<&ArpEntry> = after
        .iter()
        .filter(|e| {
            !before
                .iter()
                .any(|b| b.name == e.name && b.version == e.version)
        })
        .collect();
    // What Windows Installer wrote has a product code of its own: the EXE's entry comes first.
    if new.iter().any(|e| !e.msi) {
        new.retain(|e| !e.msi);
    }
    new.dedup_by(|a, b| a.name == b.name);
    if let [only] = new.as_slice() {
        return Some(only.name.clone());
    }
    let want = words(app);
    let score = |e: &ArpEntry| words(&e.name).iter().filter(|w| want.contains(w)).count();
    let best = new.iter().map(|e| score(e)).max().filter(|&n| n > 0)?;
    let mut top = new.iter().filter(|e| score(e) == best);
    let first = top.next()?;
    top.next().is_none().then(|| first.name.clone())
}

/// The report for an MSI that registered no product and whose installed name isn't known.
fn unregistered(a: &App) -> String {
    format!(
        "the installer finished, but the MSI registered no product under {} (it may only run \
         another installer, like Mozilla's Firefox MSI) and its entry under Apps and features \
         couldn't be told; it isn't run again for this package. Set the installed name \
         (display_name) so {} is found by it",
        a.product_code.as_deref().unwrap_or_default(),
        a.name
    )
}

/// The newest version Windows lists under one of these names; `Some("")` when no entry gives a
/// version. An app can be listed twice: an MSI installed over a copy from the vendor's EXE leaves
/// the EXE's entry, with its old version, beside its own (LLVM, Notepad++). For each name the
/// exact one counts before longer ones ("Git" before "Git LFS").
fn newest_listed(sys: &dyn Sys, names: &[String], prefix: bool) -> Option<String> {
    names
        .iter()
        .filter_map(|n| {
            let ps = format!(
                "$e = @({}); $x = @($e | Where-Object {{ $_.DisplayName -eq $n }}); if ($x.Count) {{ $e = $x }}; $e | ForEach-Object {{ 'found:' + $_.DisplayVersion }}",
                listed(n, prefix)
            );
            let o = sys
                .run(
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-Command", &ps],
                )
                .ok()?;
            o.stdout
                .lines()
                .filter_map(|l| l.trim().strip_prefix("found:"))
                .map(|v| v.trim().to_string())
                .reduce(newer)
        })
        .reduce(newer)
}

fn newer(a: String, b: String) -> String {
    if a.is_empty() || version_older(&a, &b) {
        b
    } else {
        a
    }
}

pub(super) fn detect(sys: &dyn Sys, a: &App) -> Option<String> {
    match a.format.as_str() {
        "msi" => msi_version(sys, a.product_code.as_deref()?).or_else(|| {
            // Some MSIs register no product and only run an EXE installer (Mozilla's Firefox
            // MSI): found by the name under Apps and features instead, when one is known.
            a.display_name.as_ref()?;
            detect(
                sys,
                &App {
                    format: "exe".into(),
                    ..a.clone()
                },
            )
        }),
        "exe" => {
            let ps = format!(
                "{} | ForEach-Object {{ 'found:' + $_.DisplayVersion }}",
                exe_entry(a)?
            );
            let o = sys
                .run(
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-Command", &ps],
                )
                .ok()?;
            o.stdout
                .lines()
                .find_map(|l| l.trim().strip_prefix("found:"))
                .map(|v| v.trim().to_string())
                .or_else(|| listed_by_key(sys, a))
        }
        "deb" => {
            let p = a.package_name.as_deref()?;
            let o = sys
                .run("dpkg-query", &["-W", "-f=${Status}\t${Version}", p])
                .ok()?;
            let line = o.stdout.trim().to_string();
            let (status, ver) = line.split_once('\t')?;
            (o.ok() && status.ends_with(" installed")).then(|| ver.to_string())
        }
        "rpm" => {
            let p = a.package_name.as_deref()?;
            let o = sys
                .run("rpm", &["-q", "--qf", "%{VERSION}-%{RELEASE}\n", p])
                .ok()?;
            o.ok().then(|| o.stdout.trim().to_string())
        }
        "apk" => {
            // `apk info -e -v htop` prints `htop-3.4.1-r2` when installed (apk-tools 2 and 3).
            let p = a.package_name.as_deref()?;
            let o = sys.run("apk", &["info", "-e", "-v", p]).ok()?;
            let line = o.stdout.lines().next()?.trim().to_string();
            (o.ok() && !line.is_empty()).then(|| {
                line.strip_prefix(&format!("{p}-"))
                    .unwrap_or("")
                    .to_string()
            })
        }
        "pkg" => {
            // `pkg query %v htop` prints the installed version and exits 1 when it isn't there.
            let p = a.package_name.as_deref()?;
            let o = sys.run("pkg", &["query", "%v", p]).ok()?;
            let line = o.stdout.lines().next()?.trim().to_string();
            (o.ok() && !line.is_empty()).then_some(line)
        }
        _ => None,
    }
}

pub(crate) fn same_version(installed: &str, want: &str) -> bool {
    // rpm reports VERSION-RELEASE; a policy may give only VERSION. Debian epochs ("1:") likewise.
    let strip_epoch = |v: &str| v.split_once(':').map(|(_, r)| r).unwrap_or(v).to_string();
    let (i, w) = (strip_epoch(installed), strip_epoch(want));
    i == w || i.starts_with(&format!("{w}-"))
}

fn has(sys: &dyn Sys, prog: &str) -> bool {
    sys.run(prog, &["--version"]).is_ok_and(|o| o.ok())
}

/// The update schedule's answer for updating something an app needs, a runtime or k3s
/// (crate::schedule): `Some` report (pending, with the reason) while it is held. Nobody is asked
/// about these: the question is about the apps a person works in.
pub(super) fn held(id: &str, from: &str, to: Option<&str>, rec: Value) -> Option<Applied> {
    let item = format!("{id}:{}", to.unwrap_or(from));
    match crate::schedule::check(mdm_core::update_schedule::Kind::App, &item, false) {
        d if d.goes() => None,
        d => Some(waits(from, to, d.detail().unwrap_or_default(), rec)),
    }
}

/// [`held`] for an app itself. With `mdm.install_prompts@1` the person is asked too
/// (crate::install_prompts): `value` names the app and says whether the policy calls it critical.
pub(super) fn held_app(
    id: &str,
    value: &Value,
    from: &str,
    to: Option<&str>,
    rec: Value,
) -> Option<Applied> {
    if choice::asked(value) {
        return None;
    }
    let item = format!("{id}:{}", to.unwrap_or(from));
    let why = crate::install_prompts::held_app(&item, &shown_name(value, id), critical(value))?;
    Some(waits(from, to, why, rec))
}

fn waits(from: &str, to: Option<&str>, why: String, rec: Value) -> Applied {
    Applied {
        state: SettingState::Pending,
        detail: Some(format!(
            "update from {from} to {}: {why}",
            to.unwrap_or("the new version"),
        )),
        record: Some(rec),
    }
}

/// The app's name as the person knows it.
fn shown_name(value: &Value, id: &str) -> String {
    ["name", "display_name", "package_name"]
        .iter()
        .filter_map(|k| value[*k].as_str())
        .chain(value["detect"]["display_names"][0].as_str())
        .map(str::trim)
        .find(|n| !n.is_empty())
        .unwrap_or(id)
        .chars()
        .take(100)
        .collect()
}

/// Critical apps and **Force now** ask nobody.
fn critical(value: &Value) -> bool {
    value.pointer("/mdm/critical") == Some(&Value::Bool(true))
}

/// The components' records of the round before, kept until [`with_components`] looks again.
fn keep_components(rec: &mut Value, prev: Option<&Value>) {
    if let Some(c) = prev.and_then(|p| p.get("components")) {
        rec["components"] = c.clone();
    }
}

/// Installs what the app needs and isn't there: whether anything changed and a note about a
/// restart, or what the setting reports while the app waits for it.
pub(super) fn with_components(
    sys: &dyn Sys,
    id: &str,
    value: &Value,
    prev: Option<&Value>,
    rec: &mut Value,
) -> Result<(bool, Option<String>), Applied> {
    let e = components::ensure(sys, id, value, prev);
    match (e.record.is_empty(), rec.as_object_mut()) {
        (true, Some(o)) => {
            o.remove("components");
        }
        _ => rec["components"] = Value::Object(e.record),
    }
    match e.stop {
        Some((state, detail)) => Err(Applied {
            state,
            detail: Some(detail),
            record: Some(rec.clone()),
        }),
        None => Ok((e.changed, e.note)),
    }
}

pub(super) fn install(sys: &dyn Sys, a: &App) -> Result<Option<String>, String> {
    let file = a
        .local_path
        .as_deref()
        .ok_or("waiting for the package to download")?;
    if let Some(sha) = a.sha256.as_deref() {
        crate::progress::installing(sha);
    }
    let r = run_installer(sys, a, file);
    if let Some(sha) = a.sha256.as_deref() {
        crate::progress::clear(sha);
    }
    r
}

/// Runs a Windows installer; the programs it wrote wait for crate::app_origin, by package.
fn traced(sys: &dyn Sys, a: &App, program: &str, args: &[&str]) -> std::io::Result<Output> {
    if let Some(file) = a.local_path.as_deref() {
        crate::app_control::installing(sys, file);
    }
    if let Some(sha) = &a.sha256 {
        crate::install_trace::put_started(sha);
    }
    let (out, trace, helpers) = sys.run_installer(program, args)?;
    if let Some(sha) = a.sha256.as_ref().filter(|_| !helpers.is_empty()) {
        crate::install_trace::put_helpers(sha, helpers);
    }
    if let (Some(sha), Some(files)) = (&a.sha256, trace) {
        crate::install_trace::put(sha, files);
    }
    Ok(out)
}

fn run_installer(sys: &dyn Sys, a: &App, file: &str) -> Result<Option<String>, String> {
    if a.with.is_empty() {
        return run_alone(sys, a, file);
    }
    match package_set::install(sys, a, file) {
        Ok(()) => Ok(None),
        // As before: the app alone, the rest from the device's own repositories.
        Err(offline) => run_alone(sys, a, file)
            .map_err(|e| format!("{e} (with the packages from MyDM: {offline})")),
    }
}

fn run_alone(sys: &dyn Sys, a: &App, file: &str) -> Result<Option<String>, String> {
    let (ok, code, text) = match a.format.as_str() {
        "msi" => {
            let mut args = vec!["/i", file, "/qn", "/norestart"];
            args.extend(a.msi_properties.iter().map(String::as_str));
            // All users, unless the admin set ALLUSERS themselves.
            if a.machine && !a.msi_properties.iter().any(|p| p.starts_with("ALLUSERS=")) {
                args.push("ALLUSERS=1");
            }
            out_text(traced(sys, a, "msiexec.exe", &args))
        }
        "exe" => {
            let args: Vec<&str> = a.install_args.iter().map(String::as_str).collect();
            out_text(traced(sys, a, file, &args))
        }
        "deb" => {
            if has(sys, "apt-get") {
                let mut args = vec![
                    "DEBIAN_FRONTEND=noninteractive",
                    "apt-get",
                    "install",
                    "-y",
                    "-q",
                ];
                if a.back {
                    args.push("--allow-downgrades");
                }
                args.push(file);
                out_text(sys.run("env", &args))
            } else {
                out_text(sys.run("dpkg", &["-i", file]))
            }
        }
        "rpm" => {
            // The package manager installs a local file with its dependencies from the
            // device's own repositories; bare rpm only where there is none.
            if has(sys, "dnf") {
                out_text(sys.run("dnf", &["install", "-y", "-q", file]))
            } else if has(sys, "yum") {
                // RHEL/CentOS 7, Amazon Linux 2.
                // `yum install` leaves a newer version and says that all is well.
                let verb = if a.back { "downgrade" } else { "install" };
                out_text(sys.run("yum", &[verb, "-y", "-q", file]))
            } else if has(sys, "zypper") {
                // openSUSE, SLES. Package signatures stay checked: a package signed by a key
                // the system doesn't know is refused, an unsigned one (internal builds) is
                // allowed, since its SHA-256 came in the signed policy.
                let mut args = vec![
                    "--non-interactive",
                    "--quiet",
                    "install",
                    "--allow-unsigned-rpm",
                ];
                if a.back {
                    args.push("--oldpackage");
                }
                args.push(file);
                out_text(sys.run("zypper", &args))
            } else {
                let mut args = vec!["-U", "--replacepkgs"];
                if a.back {
                    args.push("--oldpackage");
                }
                args.push(file);
                out_text(sys.run("rpm", &args))
            }
        }
        "apk" => {
            // Dependencies come from the device's own repositories. A package signed by a key
            // the device doesn't hold (a company repository) is installed without apk's
            // signature check, like zypper's unsigned rpms: its SHA-256 came in the signed
            // policy and the content cache checked it.
            let r = out_text(sys.run("apk", &["add", "--quiet", file]));
            if !r.0 && r.2.to_ascii_uppercase().contains("UNTRUSTED") {
                out_text(sys.run("apk", &["add", "--quiet", "--allow-untrusted", file]))
            } else {
                r
            }
        }
        "pkg" => {
            // Dependencies come from the device's own repositories. An older copy is unlocked
            // first, and the new one locked again, so `pkg upgrade` leaves it to the MDM.
            let p = a.package_name.as_deref().unwrap_or_default();
            let _ = sys.run("pkg", &["unlock", "-y", "-q", p]);
            let mut r = out_text(sys.run("pkg", &["add", "-q", "-f", file]));
            if !r.0 {
                // `pkg add` never fetches: a package whose dependencies aren't there yet is
                // installed by `pkg install`, which takes them from the device's repositories.
                let i = out_text(sys.run("pkg", &["install", "-y", "-q", file]));
                r = if i.0 {
                    i
                } else {
                    (false, i.1, format!("{} / {}", r.2, i.2))
                };
            }
            if r.0 {
                let _ = sys.run("pkg", &["lock", "-y", "-q", p]);
            }
            r
        }
        _ => unreachable!("checked in parse"),
    };
    match (ok, code) {
        (true, _) => Ok(None),
        // MSI and most EXE installers: success, a restart finishes it.
        _ if RESTART_FINISHES.contains(&code) && windows_installer(&a.format) => {
            Ok(Some(RESTART_COMPLETES.into()))
        }
        _ if RESTART_BEFORE.contains(&code) && windows_installer(&a.format) => {
            Err(format!("{RESTART_FIRST} (installer exited {code})"))
        }
        _ => Err(exited("installer", code, &text)),
    }
}

fn windows_installer(format: &str) -> bool {
    matches!(format, "msi" | "exe")
}

/// Installed, a restart finishes it: ERROR_SUCCESS_REBOOT_REQUIRED, _INITIATED and
/// ERROR_SUCCESS_RESTART_REQUIRED, also as the HRESULTs that WiX bundles exit with.
const RESTART_FINISHES: [i32; 6] = [
    3010,
    1641,
    3011,
    0x8007_0BC2_u32 as i32,
    0x8007_0669_u32 as i32,
    0x8007_0BC3_u32 as i32,
];
/// Not installed, because a restart has to come first: ERROR_FAIL_NOACTION_REBOOT,
/// ERROR_INSTALL_SUSPEND, ERROR_FAIL_REBOOT_REQUIRED, ERROR_FAIL_REBOOT_INITIATED.
const RESTART_BEFORE: [i32; 6] = [
    350,
    1604,
    3017,
    3018,
    0x8007_0BC9_u32 as i32,
    0x8007_0BCA_u32 as i32,
];
const RESTART_FIRST: &str = "the computer has to restart before this can be installed";
const RESTART_COMPLETES: &str = "installed; a restart completes it";

/// Whether an app's report says that it needs a restart.
pub(crate) fn asks_for_restart(detail: &str) -> bool {
    detail.contains(RESTART_FIRST) || detail.contains(RESTART_COMPLETES)
}

/// The version of a required app that is to be installed here and isn't there: what the next round
/// installs (`crate::store_restart`).
pub(super) fn due(sys: &dyn Sys, value: &Value, prev: Option<&Value>) -> Option<String> {
    let mut a = parse(value).ok().filter(|a| a.install && !a.offer)?;
    if fits(sys, &a.format).is_err() || crate::cpu::mismatch(sys, value).is_some() {
        return None;
    }
    if a.format == "msi" && a.display_name.is_none() {
        a.display_name = prev.and_then(|p| opt(&p["msi_display_name"]));
        a.display_prefix = false;
        // Run once and never found: the round only reports it.
        if a.sha256.is_some()
            && prev.and_then(|p| p["msi_unregistered"].as_str()) == a.sha256.as_deref()
        {
            return None;
        }
    }
    let mut found = detect(sys, &a);
    if a.format == "exe" {
        let names = registered::names(&a);
        let title = registered::Title {
            names: &names,
            prefix: a.display_prefix,
            app: &a.name,
        };
        let known = registered::known(prev, &title);
        found = registered::find(sys, &a, known);
        // Ran lately and didn't do its work: the round only reports it.
        if registered::tried_lately(prev, value, found.as_deref()).is_some() {
            return None;
        }
        found = registered::as_packaged(known, &a, found);
    }
    match (&found, &a.version) {
        (Some(_), None) => return None,
        (Some(v), Some(w)) if same_version(v, w) => return None,
        (Some(v), Some(w)) if choice::stays(value, v, w).is_some() => return None,
        // It updated itself: its older version isn't put back.
        (Some(v), Some(w)) if version_older(w, v) => {
            let own = prev.is_some_and(|p| !p["origin"].is_null());
            let app = crate::app_origin::catalog_app(value);
            if !own && app.is_some_and(crate::app_control::updates_itself) {
                return None;
            }
        }
        _ => {}
    }
    Some(a.version.unwrap_or_default())
}

/// `restart` in an app's record, only after the round that found out: a restart finishes the
/// install, or it is tried again after one (crate::appstore).
pub const RESTART: &str = "restart";
pub const FINISH: &str = "finish";
pub const RETRY: &str = "retry";

/// A failed install that someone asked for in the store: when the installer said so, or Windows
/// already waits for a restart, it waits for the restart and is then tried again.
fn retry_after_restart(sys: &dyn Sys, a: &App, mut r: Applied) -> Applied {
    if !a.requested || sys.platform() != Platform::Windows || r.state != SettingState::Failed {
        return r;
    }
    let why = r.detail.take().unwrap_or_default();
    if !why.contains(RESTART_FIRST) && !crate::schedule::restart_pending(sys) {
        r.detail = Some(why);
        return r;
    }
    r.state = SettingState::Pending;
    r.detail = Some(format!(
        "waits for a restart, then it is tried again: {why}"
    ));
    if let Some(rec) = r.record.as_mut() {
        rec[RESTART] = json!(RETRY);
    }
    r
}

fn uninstall(sys: &dyn Sys, a: &App) -> Result<(), String> {
    protect::open(sys, a);
    let (ok, code, text) =
        match a.format.as_str() {
            "msi" => {
                let code = a.product_code.as_deref().unwrap_or_default();
                out_text(sys.run("msiexec.exe", &["/x", code, "/qn", "/norestart"]))
            }
            // An EXE has no standard silent uninstall, unless it only wrapped an MSI.
            "exe" => match exe_msi_code(sys, a) {
                Some(code) => out_text(sys.run("msiexec.exe", &["/x", &code, "/qn", "/norestart"])),
                None => return Err(
                    "an EXE has no standard silent uninstall; package it as an MSI to remove it"
                        .into(),
                ),
            },
            "deb" => {
                let p = a.package_name.as_deref().unwrap_or_default();
                if has(sys, "apt-get") {
                    out_text(sys.run(
                        "env",
                        &[
                            "DEBIAN_FRONTEND=noninteractive",
                            "apt-get",
                            "remove",
                            "-y",
                            "-q",
                            p,
                        ],
                    ))
                } else {
                    out_text(sys.run("dpkg", &["-r", p]))
                }
            }
            "rpm" => {
                let p = a.package_name.as_deref().unwrap_or_default();
                if has(sys, "dnf") {
                    out_text(sys.run("dnf", &["remove", "-y", "-q", p]))
                } else if has(sys, "yum") {
                    out_text(sys.run("yum", &["remove", "-y", "-q", p]))
                } else if has(sys, "zypper") {
                    out_text(sys.run("zypper", &["--non-interactive", "--quiet", "remove", p]))
                } else {
                    out_text(sys.run("rpm", &["-e", p]))
                }
            }
            "apk" => {
                let p = a.package_name.as_deref().unwrap_or_default();
                out_text(sys.run("apk", &["del", "--quiet", p]))
            }
            "pkg" => {
                let p = a.package_name.as_deref().unwrap_or_default();
                let _ = sys.run("pkg", &["unlock", "-y", "-q", p]);
                out_text(sys.run("pkg", &["delete", "-y", "-q", p]))
            }
            _ => unreachable!("checked in parse"),
        };
    match (ok, code) {
        (true, _) | (false, 3010) | (false, 1641) | (false, 1605) => Ok(()),
        _ => Err(exited("uninstall", code, &text)),
    }
}

pub(super) fn fits(sys: &dyn Sys, format: &str) -> Result<(), String> {
    match (sys.platform(), format) {
        (Platform::Windows, "msi" | "exe") => Ok(()),
        (Platform::Linux, "deb") if has(sys, "dpkg") => Ok(()),
        (Platform::Linux, "rpm") if has(sys, "rpm") => Ok(()),
        (Platform::Linux, "apk") if has(sys, "apk") => Ok(()),
        (Platform::Freebsd, "pkg") if has(sys, "pkg") => Ok(()),
        (p, f) => Err(format!(
            "a .{f} package doesn't fit this {} device",
            p.as_str()
        )),
    }
}

impl Plugin for Applications {
    fn name(&self) -> &'static str {
        "desktop.applications"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let r = with_user_copies(sys, id, value, prev, self.apply_app(sys, id, value, prev));
        protect::settle(sys, value, parse(value).ok().as_ref(), prev, r)
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        protect::lift_record(sys, record)?;
        self.remove_app(sys, record)
    }
}

/// Adds what the report says about people's own copies of an app that is there for everyone, and
/// removes them where the setting asks for it ([`scope`]). The app itself is in order either way.
fn with_user_copies(
    sys: &dyn Sys,
    id: &str,
    value: &Value,
    prev: Option<&Value>,
    mut r: Applied,
) -> Applied {
    if sys.platform() != Platform::Windows
        || !matches!(r.state, SettingState::Applied | SettingState::Compliant)
    {
        return r;
    }
    let Ok(a) = parse(value) else { return r };
    let installed = r.record.as_ref().and_then(|x| opt(&x["installed_version"]));
    let wanted = match (&installed, &a.version) {
        (Some(v), Some(w)) => same_version(v, w),
        (Some(_), None) => true,
        (None, _) => false,
    };
    if !a.install || !wanted || !scope::is_for_everyone(sys, &a) {
        return r;
    }
    let t = scope::tidy(
        sys,
        &a,
        installed.as_deref().unwrap_or_default(),
        value["remove_user_copies"].as_bool() == Some(true) && !by_hand::stays(value),
        prev.map(|p| &p["user_copies_tried"]),
        crate::clock::now().timestamp(),
        || {
            let item = format!("{id}:user-copy");
            crate::schedule::check(mdm_core::update_schedule::Kind::App, &item, false).goes()
        },
    );
    if let (Some(rec), false) = (r.record.as_mut(), t.tried.is_null()) {
        rec["user_copies_tried"] = t.tried;
    }
    if t.removed > 0 {
        r.state = SettingState::Applied;
    }
    r.detail = match (r.detail.take(), t.detail) {
        (Some(d), Some(t)) => Some(format!("{d}; {t}")),
        (d, t) => d.or(t),
    };
    r
}

impl Applications {
    fn apply_app(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let mut a = match parse(value) {
            Ok(a) => a,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        // An MSI that registered no product is found by the installed name learned at its
        // install, unless the admin gave one.
        let named = a.display_name.is_some();
        let learned = prev
            .and_then(|p| opt(&p["msi_display_name"]))
            .filter(|_| a.format == "msi" && !named);
        if learned.is_some() {
            a.display_name = learned.clone();
            a.display_prefix = false;
        }
        if let Err(e) = fits(sys, &a.format) {
            return Applied {
                state: SettingState::Unsupported,
                detail: Some(e),
                record: prev.cloned(),
            };
        }
        // A package for another processor is never installed: not for this device, not a failure.
        if a.install {
            if let Some(e) = crate::cpu::mismatch(sys, value) {
                return Applied {
                    state: SettingState::Unsupported,
                    detail: Some(e),
                    record: prev.cloned(),
                };
            }
        }
        // What an EXE's earlier install registered (`registered`).
        let as_set = a.clone();
        let names = registered::names(&as_set);
        let title = registered::Title {
            names: &names,
            prefix: as_set.display_prefix,
            app: &as_set.name,
        };
        let known = registered::known(prev, &title).filter(|_| a.format == "exe");
        let ours = prev.is_some_and(|p| p["installed_by_agent"].as_bool() == Some(true));
        // Taking away takes that entry only where MyDM installed the app itself.
        if let Some(b) = registered::by_name(&a, known).filter(|_| a.install || ours) {
            if (!a.install || detect(sys, &a).is_none()) && detect(sys, &b).is_some() {
                a = b;
            }
        }
        // What undo needs, without the local path; `installed_by_agent` survives later rounds.
        let mut rec = json!({
            "format": a.format,
            "product_code": a.product_code,
            "package_name": a.package_name,
            "display_name": a.display_name,
            "display_name_match": value["display_name_match"],
            "uninstall_on_removal": value["uninstall_on_removal"].as_bool().unwrap_or(false),
            "installed_by_agent": prev.and_then(|p| p["installed_by_agent"].as_bool()).unwrap_or(false),
        });
        if let Some(n) = &learned {
            rec["msi_display_name"] = json!(n);
            rec["display_name_match"] = Value::Null;
        }
        if let Some(r) = known {
            rec["registered"] = r.clone();
            if a.display_name != as_set.display_name {
                rec["display_name_match"] = Value::Null;
            }
        }
        // Installed for one person or only for the system account isn't installed for everyone.
        let listed_as = detect(sys, &a).filter(|_| !a.install || !scope::misses_everyone(sys, &a));
        let found = registered::as_packaged(known, &a, listed_as.clone());
        rec["installed_version"] = json!(found);
        rec["origin"] = carried(prev, listed_as.as_deref(), origin(value, &a));
        keep_components(&mut rec, prev);
        if !a.install {
            if found.is_none() {
                return match similar_left(sys, &as_set) {
                    Some(e) => Applied::failed(e, Some(rec)),
                    None => Applied::ok(false, Some(rec)),
                };
            }
            return match uninstall(sys, &a) {
                Ok(()) if detect(sys, &a).is_none() => {
                    rec["installed_by_agent"] = json!(false);
                    rec["origin"] = Value::Null;
                    rec["registered"] = Value::Null;
                    Applied::ok(true, Some(rec))
                }
                Ok(()) => Applied::failed(
                    format!("{} is still installed after uninstalling", a.name),
                    Some(rec),
                ),
                Err(e) => Applied::failed(e, Some(rec)),
            };
        }
        let current = match (&found, &a.version) {
            (Some(v), Some(w)) => same_version(v, w),
            (Some(_), None) => true,
            (None, _) => false,
        };
        if current {
            return match with_components(sys, id, value, prev, &mut rec) {
                Err(waits) => waits,
                Ok((changed, note)) => {
                    let mut r = Applied::ok(changed, Some(rec));
                    r.detail = note;
                    r
                }
            };
        }
        // An app that may update itself did: its older version isn't put back. What the agent
        // installed itself follows the policy, also back to an older version.
        if let (Some(v), Some(w), Some(app)) =
            (&found, &a.version, crate::app_origin::catalog_app(value))
        {
            if version_older(w, v)
                && rec["origin"].is_null()
                && crate::app_control::updates_itself(app)
            {
                let mut r = Applied::ok(false, Some(rec));
                r.detail = Some(format!("updated itself to {v}"));
                return r;
            }
        }
        // What the policy does with another version that is there.
        let there = choice::there(sys, &a, value, prev, found.as_deref());
        let mut by_itself = false;
        if let (Some(v), Some(w)) = (&there, &a.version) {
            if let Some(why) = choice::stays(value, v, w) {
                rec["installed_version"] = json!(v);
                return choice::left(why, rec);
            }
            a.back = version_older(w, v);
            by_itself = if a.back {
                choice::goes_back(value)
            } else {
                choice::updates_itself(value)
            };
        }
        if a.offer && by_itself && a.local_path.is_none() {
            rec["installed_version"] = json!(there);
        }
        // App store: nothing happens until someone on the device asks for it (crate::appstore).
        if a.offer && !a.requested && !by_itself {
            let mut r = Applied::ok(false, Some(rec));
            r.detail = Some(match found {
                Some(_) => "another version is offered in the app store".into(),
                None => "offered in the app store".into(),
            });
            return r;
        }
        if a.offer && a.local_path.is_none() {
            return Applied {
                state: SettingState::Pending,
                detail: Some("downloading for the app store".into()),
                record: Some(rec),
            };
        }
        // A copy MyDM didn't install stays as it is, where the setting says so.
        if by_hand::stays(value) && !a.offer && !by_hand::ours(value, prev) {
            if let Some(copy) = by_hand::installed(sys, &a, found.as_deref()) {
                rec["installed_version"] = json!(copy.version);
                return by_hand::left_alone(&copy, a.version.as_deref(), rec);
            }
        }
        // An MSI that registered no product isn't run in every round: once per package, then
        // reported until the admin names it or sends another package.
        let unregistered_sha = a.sha256.clone().filter(|_| a.format == "msi" && !named);
        if found.is_none()
            && unregistered_sha.is_some()
            && prev.and_then(|p| p["msi_unregistered"].as_str()) == unregistered_sha.as_deref()
        {
            rec["msi_unregistered"] = json!(unregistered_sha);
            return Applied::failed(unregistered(&a), Some(rec));
        }
        // Nor is an EXE that didn't do its work: again after a day, or when someone asks.
        if a.format == "exe" && !a.requested {
            if let Some((t, why)) = registered::tried_lately(prev, value, listed_as.as_deref()) {
                rec["tried"] = t.clone();
                return Applied::failed(why.to_string(), Some(rec));
            }
        }
        // An update of an installed app waits for business hours and activity
        // (`mdm.update_schedule@1`); a first install and an app store request don't.
        let mut from = found.clone();
        if from.is_none() {
            if let Some((v, code)) = msi_updating_from(sys, &a, prev) {
                rec["updating_from_product_code"] = json!(code);
                from = Some(v);
            }
        }
        if let (Some(from), false) = (&from, a.requested) {
            if let Some(r) = held_app(id, value, from, a.version.as_deref(), rec.clone()) {
                return r;
            }
        }
        // What the app needs comes first (docs/design/app-dependencies.md).
        let parts_note = match with_components(sys, id, value, prev, &mut rec) {
            Err(waits) => return retry_after_restart(sys, &a, waits),
            Ok((_, note)) => note,
        };
        // Linux packages don't say it themselves: the system starts to ask for a restart.
        let asked_before = a.requested
            && sys.platform() == Platform::Linux
            && crate::schedule::restart_pending(sys);
        let desktop = (a.remove_shortcuts && sys.platform() == Platform::Windows)
            .then(|| public_desktop(sys));
        let before = desktop.as_deref().map(|d| shortcuts(sys, d));
        let exe = a.format == "exe" && sys.platform() == Platform::Windows;
        let arp_before = (exe
            || a.format == "msi" && !named && sys.platform() == Platform::Windows)
            .then(|| arp_entries(sys))
            .flatten();
        match scope::install(sys, &a) {
            Ok(mut note) => {
                let mut restart = note.is_some();
                if a.requested
                    && !asked_before
                    && sys.platform() == Platform::Linux
                    && crate::schedule::restart_pending(sys)
                {
                    restart = true;
                    note = Some(RESTART_COMPLETES.into());
                }
                if a.requested && (restart || parts_note.is_some()) {
                    rec[RESTART] = json!(FINISH);
                }
                if let (Some(d), Some(before)) = (&desktop, &before) {
                    let added: Vec<String> = shortcuts(sys, d)
                        .into_iter()
                        .filter(|n| !before.contains(n))
                        .collect();
                    for n in &added {
                        let _ = sys.remove(std::path::Path::new(&format!("{d}\\{n}")));
                    }
                    if !added.is_empty() && note.is_none() {
                        note = Some(format!("removed desktop shortcut {}", added.join(", ")));
                    }
                }
                note = note.or(parts_note);
                rec["installed_by_agent"] =
                    json!(found.is_none() || rec["installed_by_agent"] == json!(true));
                let mut missing = None;
                let mut packages = false;
                let mut after = if exe {
                    let left = registered::settle(
                        sys,
                        &title,
                        &as_set,
                        arp_before.as_deref(),
                        restart,
                        &|| registered::find(sys, &as_set, known),
                    );
                    if let Some(r) = left.record(&title, &as_set) {
                        // What the reports and the app's origin look for from now on.
                        if let Some(b) = registered::by_name(&as_set, Some(&r))
                            .filter(|_| detect(sys, &as_set).is_none())
                        {
                            rec["display_name"] = json!(b.display_name);
                            rec["display_name_match"] = Value::Null;
                            a = b;
                        }
                        rec["registered"] = r;
                    }
                    packages = left.is_packages();
                    if let (true, Some(e)) = (packages, &left.entry) {
                        let as_wanted = a
                            .version
                            .as_deref()
                            .is_none_or(|w| same_version(&e.version, w));
                        if a.display_name != as_set.display_name || !as_wanted {
                            note = note.or(Some(format!(
                                "Windows lists it as \"{}\", version {}",
                                e.name, e.version
                            )));
                        }
                    }
                    missing = Some(registered::missing(&a.name, &left.new));
                    left.found
                } else {
                    detect(sys, &a).filter(|_| !scope::misses_everyone(sys, &a))
                };
                if after.is_none() && !exe {
                    let learned = arp_before.as_ref().and_then(|b| {
                        learned_msi_name(&a.name, b, &arp_entries(sys).unwrap_or_default())
                    });
                    if let Some(n) = learned {
                        a.display_name = Some(n.clone());
                        a.display_prefix = false;
                        after = detect(sys, &a);
                        if after.is_some() {
                            rec["display_name"] = json!(n);
                            rec["display_name_match"] = Value::Null;
                            rec["msi_display_name"] = json!(n);
                            note = note.or(Some(format!(
                                "the MSI registered no product under {}; found as \"{n}\" under Apps and features",
                                a.product_code.as_deref().unwrap_or_default()
                            )));
                        }
                    }
                    if after.is_none() && !restart {
                        if let Some(sha) = &unregistered_sha {
                            rec["msi_unregistered"] = json!(sha);
                        }
                    }
                }
                // The version this package registers is the one the setting wants, whatever the
                // feed calls it.
                let right =
                    |v: &str| packages || a.version.as_deref().is_none_or(|w| same_version(v, w));
                rec["installed_version"] = match (&after, &a.version) {
                    (Some(_), Some(w)) if packages => json!(w),
                    _ => json!(after),
                };
                rec["origin"] = match &after {
                    Some(v) if !right(v) => Value::Null,
                    None if !restart => Value::Null,
                    // Without a version (a restart finishes the install) the next round adds it.
                    v => origin_now(origin(value, &a), v.as_ref()),
                };
                match after {
                    Some(v) if right(&v) => {
                        let mut r = Applied::ok(true, Some(rec));
                        r.detail = note;
                        r
                    }
                    // The files in use are replaced by the restart.
                    Some(_) if restart && a.requested => {
                        let mut r = Applied::ok(true, Some(rec));
                        r.detail = note;
                        r
                    }
                    Some(v) => {
                        let why = format!(
                            "installed, but the version is {v} (wanted {})",
                            a.version.as_deref().unwrap_or_default()
                        );
                        if exe {
                            rec["tried"] = registered::tried(value, Some(&v), &why);
                        }
                        Applied::failed(why, Some(rec))
                    }
                    None if restart => {
                        let mut r = Applied::ok(true, Some(rec));
                        r.detail = note;
                        r
                    }
                    None if rec["msi_unregistered"].is_string() => {
                        Applied::failed(unregistered(&a), Some(rec))
                    }
                    None => {
                        let why = missing.unwrap_or_else(|| {
                            format!("the installer finished but {} is not detected", a.name)
                        });
                        if exe {
                            rec["tried"] = registered::tried(value, None, &why);
                        }
                        Applied::failed(why, Some(rec))
                    }
                }
            }
            Err(e) => retry_after_restart(sys, &a, Applied::failed(e, Some(rec))),
        }
    }
    fn remove_app(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if record["uninstall_on_removal"].as_bool() != Some(true)
            || record["installed_by_agent"].as_bool() != Some(true)
        {
            return Ok(());
        }
        let a = App {
            to_remove: true,
            ..probe(
                record["format"].as_str().unwrap_or_default(),
                opt(&record["product_code"]),
                opt(&record["package_name"]),
                opt(&record["display_name"]),
                record["display_name_match"].as_str() == Some("prefix"),
            )
        };
        if !matches!(
            a.format.as_str(),
            "msi" | "exe" | "deb" | "rpm" | "apk" | "pkg"
        ) {
            return Ok(());
        }
        // The entry MyDM's own install added, else by the setting's name.
        let own = registered::by_name(&a, (a.format == "exe").then_some(&record["registered"]));
        if let Some(b) = own.filter(|b| detect(sys, b).is_some()) {
            return uninstall(sys, &b);
        }
        if detect(sys, &a).is_none() {
            return similar_left(sys, &a).map_or(Ok(()), Err);
        }
        uninstall(sys, &a)
    }
}

impl Plugin for ApkPackages {
    fn name(&self) -> &'static str {
        APK_TYPE
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        // `install` and `remove` only: an Alpine package is never offered in the app store.
        if let Some(a) = value["action"].as_str() {
            if a != "install" && a != "remove" {
                return Applied::failed(format!("unknown action {a:?}"), prev.cloned());
            }
        }
        let mut v = value.clone();
        v["format"] = json!("apk");
        Applications.apply(sys, id, &v, prev)
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        Applications.remove(sys, record)
    }
}

impl Plugin for PkgPackages {
    fn name(&self) -> &'static str {
        PKG_TYPE
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Freebsd]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        // `install` and `remove` only: never offered in the app store (no FreeBSD tray yet).
        if let Some(a) = value["action"].as_str() {
            if a != "install" && a != "remove" {
                return Applied::failed(format!("unknown action {a:?}"), prev.cloned());
            }
        }
        let mut v = value.clone();
        v["format"] = json!("pkg");
        Applications.apply(sys, id, &v, prev)
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        Applications.remove(sys, record)
    }
}

impl Plugin for StoreApps {
    fn name(&self) -> &'static str {
        crate::appstore::TYPE
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let mut v = value.clone();
        if let Some(o) = v.as_object_mut() {
            o.insert("action".into(), json!("available"));
        }
        Applications.apply(sys, id, &v, prev)
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        Applications.remove(sys, record)
    }
}

/// `windows.vm_guest_app@1`: the same package fields, installed only on a virtual machine of one of
/// the listed hypervisors (VMware Tools, the virtio drivers; docs/contracts/v1.md §49.4). Any
/// other PC, physical or virtual, meets the setting as it is.
pub struct VmGuestApp;

impl Plugin for VmGuestApp {
    fn name(&self) -> &'static str {
        mdm_core::virtualization::APP_SETTING
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        if mdm_core::virtualization::environments(value).is_empty() {
            return Applied::failed("`environments` names no hypervisor", prev.cloned());
        }
        let host = crate::virtualization::vm_host(sys);
        if let Some(why) = crate::virtualization::not_for_this_machine(host, value) {
            let mut r = Applied::ok(false, prev.cloned());
            r.detail = Some(why);
            return r;
        }
        let mut v = value.clone();
        if let Some(o) = v.as_object_mut() {
            o.insert("action".into(), json!("install"));
        }
        Applications.apply(sys, id, &v, prev)
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        Applications.remove(sys, record)
    }
}

/// Whether the app of an applied-setting record waits for `target`, as the App Store and the MyDM
/// window both say it. A newer copy waits only where MyDM installed that very version, so the
/// policy went back: an app that updated itself isn't taken back, and one whose version nobody
/// knows is left alone.
pub(crate) fn upgrade_waiting(record: &Value, target: &str) -> bool {
    let installed = record["installed_version"].as_str().unwrap_or_default();
    let ours = record["origin"]["version"].as_str() == Some(installed);
    !installed.is_empty()
        && !same_version(installed, target)
        && (ours || version_older(installed, target))
}

/// Whether `installed` is older than `target`: numeric parts compared as numbers ("24.08" =
/// "24.8.0" < "24.9"), other parts as text, a Debian/rpm epoch ignored.
pub(crate) fn version_older(installed: &str, target: &str) -> bool {
    let parts = |v: &str| -> Vec<String> {
        let v = v.split_once(':').map(|(_, r)| r).unwrap_or(v);
        v.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|p| !p.is_empty())
            .map(|p| p.to_ascii_lowercase())
            .collect()
    };
    let (a, b) = (parts(installed), parts(target));
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).map(String::as_str).unwrap_or("0");
        let y = b.get(i).map(String::as_str).unwrap_or("0");
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(m), Ok(n)) => m.cmp(&n),
            _ => x.cmp(y),
        };
        if ord != std::cmp::Ordering::Equal {
            return ord == std::cmp::Ordering::Less;
        }
    }
    false
}

/// The version of the application as already installed, found by `detect` (names in Apps and
/// features on Windows, the package on Linux), whatever version or product code it has.
fn find_existing(sys: &dyn Sys, a: &App, detect: &Value) -> Option<String> {
    if sys.platform() == Platform::Windows {
        let prefix = detect["match"].as_str() != Some("exact");
        newest_listed(sys, &strings(&detect["display_names"]), prefix)
            .or_else(|| listed_by_key(sys, a).filter(|_| a.format == "exe"))
    } else {
        let probe = App {
            package_name: opt(&detect["package_name"]).or_else(|| a.package_name.clone()),
            ..a.clone()
        };
        self::detect(sys, &probe)
    }
}

impl Plugin for AppUpgrade {
    fn name(&self) -> &'static str {
        "desktop.app_upgrade"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let r = self.upgrade(sys, id, value, prev);
        let mut v = value.clone();
        if let Some(o) = v.as_object_mut() {
            o.insert("action".into(), json!("install"));
        }
        with_user_copies(sys, id, &v, prev, r)
    }
    fn remove(&self, _sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        // Dropping the setting stops upgrades; the application stays.
        Ok(())
    }
}

impl AppUpgrade {
    fn upgrade(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let mut v = value.clone();
        if let Some(o) = v.as_object_mut() {
            o.insert("action".into(), json!("install"));
            // An EXE's setting written by hand may name the app only in `detect`. This is for
            // finding it: copies to remove are looked for by the setting's own `display_name`.
            if value["format"] == "exe" && !o.contains_key("display_name") {
                let detect = &value["detect"];
                if let Some(n) = strings(&detect["display_names"]).into_iter().next() {
                    o.insert("display_name".into(), json!(n));
                    if detect["match"].as_str() != Some("exact") {
                        o.insert("display_name_match".into(), json!("prefix"));
                    }
                }
            }
        }
        let mut a = match parse(&v) {
            Ok(a) => a,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let Some(target) = a.version.clone() else {
            return Applied::failed("`version` is required".to_string(), prev.cloned());
        };
        let detect = &value["detect"];
        let names_ok = !strings(&detect["display_names"]).is_empty();
        if sys.platform() == Platform::Windows && !names_ok {
            return Applied::failed(
                "`detect.display_names` is required on Windows".to_string(),
                prev.cloned(),
            );
        }
        if let Some(e) = fits(sys, &a.format)
            .err()
            .or_else(|| crate::cpu::mismatch(sys, value))
        {
            return Applied {
                state: SettingState::Unsupported,
                detail: Some(e),
                record: prev.cloned(),
            };
        }
        let mut rec = json!({"format": a.format, "target": target});
        let listed_as = find_existing(sys, &a, detect);
        let windows_names = strings(&detect["display_names"]);
        let name = a.name.clone();
        let title = registered::Title {
            names: &windows_names,
            prefix: detect["match"].as_str() != Some("exact"),
            app: &name,
        };
        let exe = a.format == "exe" && sys.platform() == Platform::Windows;
        let known = registered::known(prev, &title).filter(|_| exe);
        if let Some(r) = known {
            rec["registered"] = r.clone();
        }
        let found = registered::as_packaged(known, &a, listed_as.clone());
        rec["installed_version"] = json!(found);
        let names = Installed {
            display_names: strings(&detect["display_names"]),
            display_prefix: detect["match"].as_str() != Some("exact"),
            ..Default::default()
        };
        // Only what an upgrade by this agent put there; the app itself was here before.
        rec["origin"] = carried(prev, listed_as.as_deref(), None);
        // Kept while the app is there, also after it updated itself: by_hand::ours.
        rec["installed_by_agent"] = json!(listed_as.is_some() && by_hand::recorded(prev));
        keep_components(&mut rec, prev);
        let installed = match found {
            None => {
                let mut r = Applied::ok(false, Some(rec));
                r.detail = Some("not installed here: nothing to upgrade".into());
                return r;
            }
            Some(v) => v,
        };
        // An unknown installed version is left alone: upgrading it could be a downgrade.
        // One nobody can open is installed again for everyone, also at the right version.
        let unusable = !installed.is_empty()
            && !version_older(&target, &installed)
            && scope::misses_everyone(sys, &a);
        a.back = choice::goes_back(value) && version_older(&target, &installed);
        if !unusable && !a.back && (installed.is_empty() || !version_older(&installed, &target)) {
            return Applied::ok(false, Some(rec));
        }
        if let Some(why) = choice::stays(value, &installed, &target).filter(|_| !unusable) {
            return choice::left(why, rec);
        }
        // The copy nobody can open is always MyDM's own (scope).
        if by_hand::stays(value) && !by_hand::ours(value, prev) && !scope::only_for_system(sys, &a)
        {
            let copy = by_hand::Copy {
                name: a.name.clone(),
                version: installed,
            };
            return by_hand::left_alone(&copy, Some(&target), rec);
        }
        if a.local_path.is_none() {
            return Applied {
                state: SettingState::Pending,
                detail: Some(format!("downloading {target}")),
                record: Some(rec),
            };
        }
        if let Some((t, why)) =
            registered::tried_lately(prev, value, listed_as.as_deref()).filter(|_| exe)
        {
            rec["tried"] = t.clone();
            return Applied::failed(why.to_string(), Some(rec));
        }
        if let Some(r) = held_app(id, value, &installed, Some(&target), rec.clone()) {
            return r;
        }
        if let Err(waits) = with_components(sys, id, value, prev, &mut rec) {
            return waits;
        }
        let arp_before = exe.then(|| arp_entries(sys)).flatten();
        match scope::install(sys, &a) {
            Ok(note) => {
                let mut packages = false;
                let after = if exe {
                    let left = registered::settle(
                        sys,
                        &title,
                        &a,
                        arp_before.as_deref(),
                        note.is_some(),
                        &|| find_existing(sys, &a, detect),
                    );
                    if let Some(r) = left.record(&title, &a) {
                        rec["registered"] = r;
                    }
                    packages = left.is_packages();
                    left.found
                } else {
                    find_existing(sys, &a, detect)
                };
                rec["installed_version"] = if packages {
                    json!(target)
                } else {
                    json!(after)
                };
                let right = |v: &str| {
                    packages
                        || !v.is_empty()
                            && !version_older(v, &target)
                            && (!a.back || same_version(v, &target))
                };
                rec["origin"] = match &after {
                    Some(v) if right(v) => origin_now(
                        origin(value, &a).map(|o| Installed {
                            display_names: names.display_names,
                            display_prefix: names.display_prefix,
                            ..o
                        }),
                        Some(v),
                    ),
                    _ => Value::Null,
                };
                match after {
                    Some(v) if right(&v) => {
                        rec["installed_by_agent"] = json!(true);
                        let mut r = Applied::ok(true, Some(rec));
                        r.detail = Some(note.unwrap_or_else(|| match a.back {
                            true => format!("went back from {installed}"),
                            false => format!("upgraded from {installed}"),
                        }));
                        r
                    }
                    Some(v) => {
                        let why = format!("installed, but the version is {v} (wanted {target})");
                        if exe {
                            rec["tried"] = registered::tried(value, Some(&v), &why);
                        }
                        Applied::failed(why, Some(rec))
                    }
                    None => Applied::failed(
                        format!("after the upgrade {} is no longer detected", a.name),
                        Some(rec),
                    ),
                }
            }
            Err(e) => Applied::failed(e, Some(rec)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{FakeSys, RegValue};

    const CODE: &str = "{23170F69-40C1-2702-2301-000001000000}";

    fn msi() -> Value {
        json!({"name": "7-Zip", "action": "install", "format": "msi", "version": "23.01",
               "product_code": CODE, "msi_properties": ["ALLUSERS=1"],
               "mdm": {"sha256": "a".repeat(64), "local_path": r"C:\ProgramData\MDM\content\aaaa"}})
    }

    #[test]
    fn refuses_incomplete_values() {
        assert!(parse(&json!({"name": "x", "format": "msi"})).is_err());
        assert!(parse(&json!({"name": "x", "format": "deb", "package_name": "-rf"})).is_err());
        assert!(parse(&json!({"name": "x", "format": "exe"})).is_err());
        assert!(parse(&json!({"name": "x", "format": "zip"})).is_err());
    }

    #[test]
    fn msi_installs_once_then_is_compliant_and_updates_on_new_version() {
        let sys = FakeSys::new(Platform::Windows);
        // Simulate msiexec: once it has run, the product is registered.
        let r = Applications.apply(&sys, "7zip", &msi(), None);
        assert_eq!(
            r.state,
            SettingState::Failed,
            "not detected after install in the fake"
        );
        assert!(sys.ran().iter().any(|c| c.starts_with(
            r"msiexec.exe /i C:\ProgramData\MDM\content\aaaa /qn /norestart ALLUSERS=1"
        )));
        let key = format!(r"{UNINSTALL}\{CODE}");
        sys.reg_set(&key, "DisplayName", &RegValue::String("7-Zip".into()))
            .unwrap();
        sys.reg_set(&key, "DisplayVersion", &RegValue::String("23.01".into()))
            .unwrap();
        let n = sys.ran().len();
        let r = Applications.apply(&sys, "7zip", &msi(), None);
        assert_eq!(r.state, SettingState::Compliant);
        assert_eq!(sys.ran().len(), n, "nothing ran");
        // A newer version in the policy: installed again.
        let mut v = msi();
        v["version"] = json!("24.08");
        let r = Applications.apply(&sys, "7zip", &v, None);
        assert!(sys.ran()[n..]
            .iter()
            .any(|c| c.starts_with("msiexec.exe /i")));
        assert_eq!(r.state, SettingState::Failed, "{:?}", r.detail);
        assert!(r.detail.unwrap().contains("version is 23.01"));
    }

    #[test]
    fn msi_update_with_a_new_product_code_waits_for_the_schedule() {
        use mdm_core::update_schedule::{Activity, Schedule};
        let sys = FakeSys::new(Platform::Windows);
        let key = format!(r"{UNINSTALL}\{CODE}");
        sys.reg_set(&key, "DisplayName", &RegValue::String("7-Zip".into()))
            .unwrap();
        sys.reg_set(&key, "DisplayVersion", &RegValue::String("23.01".into()))
            .unwrap();
        let prev = Applications.apply(&sys, "7zip", &msi(), None).record;
        let mut v = msi();
        v["version"] = json!("24.08");
        v["product_code"] = json!("{23170F69-40C1-2702-2408-000001000000}");
        let gate = std::sync::Arc::new(crate::schedule::Gate::with(
            Some(Schedule::from_value(&json!({}))),
            Activity {
                idle_secs: Some(30),
                ..Default::default()
            },
            chrono::Utc::now(),
            0,
        ));
        let n = sys.ran().len();
        let r = {
            let _g = crate::schedule::enter(gate.clone());
            Applications.apply(&sys, "7zip", &v, prev.as_ref())
        };
        assert_eq!(r.state, SettingState::Pending, "{:?}", r.detail);
        assert!(r.detail.unwrap().contains("update from 23.01 to 24.08"));
        // The next round gets the held round's record (with the new product code): still held.
        let r = {
            let _g = crate::schedule::enter(gate.clone());
            Applications.apply(&sys, "7zip", &v, r.record.as_ref())
        };
        assert_eq!(r.state, SettingState::Pending, "{:?}", r.detail);
        assert_eq!(sys.ran().len(), n, "nothing ran");
    }

    #[test]
    fn an_app_that_may_update_itself_is_not_put_back() {
        use mdm_core::app_control::self_update_rule;
        let app = uuid::Uuid::from_u128(77);
        let sys = FakeSys::new(Platform::Windows);
        let key = format!(r"{UNINSTALL}\{CODE}");
        let set = |v: &str| {
            sys.reg_set(&key, "DisplayName", &RegValue::String("7-Zip".into()))
                .unwrap();
            sys.reg_set(&key, "DisplayVersion", &RegValue::String(v.into()))
                .unwrap();
        };
        let mut v = msi();
        v["mdm"]["app_id"] = json!(app);
        set("24.08");
        let runs = |prev: Option<&Value>| {
            let n = sys.ran().len();
            let r = Applications.apply(&sys, "7zip", &v, prev);
            (sys.ran().len() > n, r)
        };
        // Nobody said it may: the policy's version is put back.
        crate::app_control::remember_self_updating(&[]);
        assert!(runs(None).0);
        let rule = self_update_rule(app, "Igor Pavlov", "7-Zip").unwrap();
        let list = json!({"mode": "enforce", "list_kind": "allow",
            "entries": [{"id": "e", "name": "7-Zip", "match": rule}]});
        crate::app_control::remember_self_updating(&[serde_json::from_value(list).unwrap()]);
        let (ran, r) = runs(None);
        assert!(!ran && r.state == SettingState::Compliant, "{:?}", r.detail);
        assert_eq!(r.detail.as_deref(), Some("updated itself to 24.08"));
        // A version the agent itself installed goes back when the policy does.
        let own = json!({"origin": {"app_id": app, "format": "msi", "version": "24.08"}});
        assert!(runs(Some(&own)).0);
        // An older one is updated.
        set("22.00");
        assert!(runs(None).0);
        crate::app_control::remember_self_updating(&[]);
    }

    #[test]
    fn waits_for_the_download() {
        let sys = FakeSys::new(Platform::Windows);
        let mut v = msi();
        v["mdm"] = json!({"sha256": "a".repeat(64)});
        let r = Applications.apply(&sys, "7zip", &v, None);
        assert_eq!(r.state, SettingState::Failed);
        assert!(r.detail.unwrap().contains("waiting for the package"));
    }

    #[test]
    fn deb_install_detect_and_undo_only_what_the_agent_installed() {
        let sys = FakeSys::new(Platform::Linux);
        let v = json!({"name": "htop", "action": "install", "format": "deb", "package_name": "htop",
                       "uninstall_on_removal": true,
                       "mdm": {"sha256": "b".repeat(64), "local_path": "/var/lib/mdm/content/bbbb"}});
        sys.answer("dpkg-query", 1, "");
        let r = Applications.apply(&sys, "htop", &v, None);
        assert!(sys.ran().iter().any(|c| c == "env DEBIAN_FRONTEND=noninteractive apt-get install -y -q /var/lib/mdm/content/bbbb"));
        assert_eq!(r.state, SettingState::Failed, "fake: still not detected");
        sys.answer("dpkg-query", 0, "install ok installed\t3.3.0-4");
        let r = Applications.apply(&sys, "htop", &v, r.record.as_ref());
        assert_eq!(r.state, SettingState::Compliant);
        let rec = r.record.unwrap();
        assert_eq!(rec["installed_by_agent"], true);
        Applications.remove(&sys, &rec).unwrap();
        assert!(sys
            .ran()
            .iter()
            .any(|c| c == "env DEBIAN_FRONTEND=noninteractive apt-get remove -y -q htop"));
        // Already there before the agent: never removed.
        let pre = FakeSys::new(Platform::Linux);
        pre.answer("dpkg-query", 0, "install ok installed\t3.3.0-4");
        let r = Applications.apply(&pre, "htop", &v, None);
        assert_eq!(r.state, SettingState::Compliant);
        Applications.remove(&pre, &r.record.unwrap()).unwrap();
        assert!(!pre.ran().iter().any(|c| c.contains("remove")));
    }

    #[test]
    fn rpm_on_a_debian_device_is_unsupported() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("rpm", 127, "");
        let v = json!({"name": "htop", "format": "rpm", "package_name": "htop"});
        assert_eq!(
            Applications.apply(&sys, "h", &v, None).state,
            SettingState::Unsupported
        );
    }

    #[test]
    fn packages_for_another_processor_are_skipped_not_failed() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("dpkg-query", 1, "");
        sys.answer("uname -m", 0, "aarch64\n");
        let mut v = json!({"name": "htop", "format": "deb", "package_name": "htop",
            "mdm": {"sha256": "a".repeat(64), "local_path": "/tmp/htop.deb", "architectures": ["x86_64"]}});
        for r in [
            Applications.apply(&sys, "h", &v, None),
            StoreApps.apply(&sys, "h", &v, None),
        ] {
            assert_eq!(r.state, SettingState::Unsupported);
            assert_eq!(
                r.detail.as_deref(),
                Some("built for x86_64; this device's processor is aarch64")
            );
        }
        assert!(!sys.ran().iter().any(|c| c.contains("apt-get")));
        // Removing is still done whatever the package was built for.
        v["action"] = json!("remove");
        assert_ne!(
            Applications.apply(&sys, "h", &v, None).state,
            SettingState::Unsupported
        );
        // The right processor: installed as usual.
        v["action"] = json!("install");
        v["mdm"]["architectures"] = json!(["aarch64"]);
        Applications.apply(&sys, "h", &v, None);
        assert!(
            sys.ran().iter().any(|c| c.contains("apt-get install")),
            "{:?}",
            sys.ran()
        );
    }

    #[test]
    fn rpm_installs_through_dnf_yum_or_zypper() {
        let v = json!({"name": "htop", "format": "rpm", "package_name": "htop",
            "uninstall_on_removal": true,
            "mdm": {"sha256": "a".repeat(64), "local_path": "/tmp/htop.rpm"}});
        // (package manager missing, the command used to install, and to remove)
        for (missing, install, remove) in [
            (
                vec![],
                "dnf install -y -q /tmp/htop.rpm",
                "dnf remove -y -q htop",
            ),
            (
                vec!["dnf"],
                "yum install -y -q /tmp/htop.rpm",
                "yum remove -y -q htop",
            ),
            (
                vec!["dnf", "yum"],
                "zypper --non-interactive --quiet install --allow-unsigned-rpm /tmp/htop.rpm",
                "zypper --non-interactive --quiet remove htop",
            ),
            (
                vec!["dnf", "yum", "zypper"],
                "rpm -U --replacepkgs /tmp/htop.rpm",
                "rpm -e htop",
            ),
        ] {
            let sys = FakeSys::new(Platform::Linux);
            sys.answer("rpm -q", 1, "package htop is not installed");
            for m in &missing {
                sys.answer(&format!("{m} --version"), 127, "");
            }
            let r = Applications.apply(&sys, "htop", &v, None);
            assert!(
                sys.ran().iter().any(|c| c == install),
                "{install}: {:?}",
                sys.ran()
            );
            sys.answer("rpm -q", 0, "3.3.0-4.el9\n");
            let r = Applications.apply(&sys, "htop", &v, r.record.as_ref());
            assert_eq!(r.state, SettingState::Compliant);
            Applications.remove(&sys, &r.record.unwrap()).unwrap();
            assert!(
                sys.ran().iter().any(|c| c == remove),
                "{remove}: {:?}",
                sys.ran()
            );
        }
    }

    #[test]
    fn freebsd_packages_get_their_dependencies_from_the_repositories() {
        let v = json!({"name": "Tmux", "package_name": "tmux", "version": "3.5a",
            "mdm": {"sha256": "c".repeat(64), "local_path": "/var/db/mydm/content/c.pkg"}});
        let sys = FakeSys::new(Platform::Freebsd);
        sys.answer("pkg query", 1, "");
        sys.answer("pkg add", 1, "Missing dependency 'libevent'");
        PkgPackages.apply(&sys, "tmux", &v, None);
        let ran = sys.ran();
        let i = ran
            .iter()
            .position(|c| c == "pkg install -y -q /var/db/mydm/content/c.pkg")
            .unwrap_or_else(|| panic!("no pkg install: {ran:?}"));
        assert_eq!(ran[i + 1], "pkg lock -y -q tmux", "{ran:?}");
        // Neither works: both reasons are reported.
        sys.answer("pkg install", 70, "No packages available");
        let r = PkgPackages.apply(&sys, "tmux", &v, None);
        let d = r.detail.unwrap_or_default();
        assert!(d.contains("libevent") && d.contains("No packages"), "{d}");
    }

    #[test]
    fn freebsd_packages_install_with_pkg_locked_and_come_off_again() {
        let v = json!({"name": "htop", "package_name": "htop", "version": "3.4.1",
            "uninstall_on_removal": true,
            "mdm": {"sha256": "b".repeat(64), "local_path": "/var/db/mydm/content/b.pkg"}});
        let sys = FakeSys::new(Platform::Freebsd);
        sys.answer("pkg query", 1, "");
        let r = PkgPackages.apply(&sys, "htop", &v, None);
        let ran = sys.ran();
        let add = ran
            .iter()
            .position(|c| c == "pkg add -q -f /var/db/mydm/content/b.pkg")
            .expect("pkg add");
        assert_eq!(ran[add + 1], "pkg lock -y -q htop", "{ran:?}");
        assert_eq!(
            r.state,
            SettingState::Failed,
            "not detected after the fake add"
        );
        sys.answer("pkg query", 0, "3.4.1\n");
        let r = PkgPackages.apply(&sys, "htop", &v, r.record.as_ref());
        assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
        let rec = r.record.unwrap();
        assert_eq!(rec["format"], "pkg");
        // Not FreeBSD: the same setting doesn't fit.
        let linux = FakeSys::new(Platform::Linux);
        assert!(fits(&linux, "pkg").is_err());
        // Dropped: unlocked, then deleted.
        let mut rec = rec;
        rec["installed_by_agent"] = json!(true);
        PkgPackages.remove(&sys, &rec).unwrap();
        let ran = sys.ran();
        let n = ran.len();
        assert_eq!(
            ran[n - 2..],
            ["pkg unlock -y -q htop", "pkg delete -y -q htop"]
        );
        // An unknown action is refused, never applied.
        let bad = json!({"name": "x", "package_name": "x", "action": "available"});
        assert_eq!(
            PkgPackages.apply(&sys, "x", &bad, None).state,
            SettingState::Failed
        );
    }

    #[test]
    fn alpine_packages_install_with_apk_and_come_off_again() {
        let v = json!({"name": "htop", "package_name": "htop", "version": "3.4.1-r2",
            "uninstall_on_removal": true,
            "mdm": {"sha256": "a".repeat(64), "local_path": "/var/lib/mdm/content/a.apk"}});
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("apk info", 1, "");
        // Signed by a key the device doesn't hold: tried again without apk's own check.
        sys.answer(
            "apk add --quiet /var",
            1,
            "ERROR: a.apk: UNTRUSTED signature",
        );
        let r = ApkPackages.apply(&sys, "htop", &v, None);
        assert!(
            sys.ran()
                .iter()
                .any(|c| c == "apk add --quiet --allow-untrusted /var/lib/mdm/content/a.apk"),
            "{:?}",
            sys.ran()
        );
        assert_eq!(
            r.state,
            SettingState::Failed,
            "not detected after the fake install"
        );
        sys.answer("apk info", 0, "htop-3.4.1-r2\n");
        let r = ApkPackages.apply(&sys, "htop", &v, r.record.as_ref());
        assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
        let rec = r.record.unwrap();
        assert_eq!(rec["format"], "apk");
        assert_eq!(rec["installed_version"], "3.4.1-r2");
        // An older version installed: updated.
        sys.answer("apk info", 0, "htop-3.4.0-r0\n");
        sys.answer("apk add --quiet /var", 0, "");
        let r = ApkPackages.apply(&sys, "htop", &v, Some(&rec));
        assert!(sys
            .ran()
            .iter()
            .any(|c| c == "apk add --quiet /var/lib/mdm/content/a.apk"));
        assert_eq!(r.state, SettingState::Failed, "still the old version");
        // Dropped from the policy: removed, since the agent installed it.
        sys.answer("apk info", 0, "htop-3.4.1-r2\n");
        let mut rec = rec;
        rec["installed_by_agent"] = json!(true);
        ApkPackages.remove(&sys, &rec).unwrap();
        assert!(sys.ran().iter().any(|c| c == "apk del --quiet htop"));
        // Not Alpine: unsupported, never failed.
        let deb = FakeSys::new(Platform::Linux);
        deb.answer("apk --version", 127, "");
        let r = ApkPackages.apply(&deb, "htop", &v, None);
        assert_eq!(r.state, SettingState::Unsupported);
        // The app store's action is not for Alpine packages.
        let mut store = v.clone();
        store["action"] = json!("available");
        assert_eq!(
            ApkPackages.apply(&sys, "htop", &store, None).state,
            SettingState::Failed
        );
    }

    #[test]
    fn rpm_version_matches_with_or_without_release() {
        assert!(same_version("3.3.0-4.el9", "3.3.0"));
        assert!(same_version("3.3.0-4.el9", "3.3.0-4.el9"));
        assert!(same_version("1:2.0-1", "2.0-1"));
        assert!(!same_version("3.3.1-1", "3.3.0"));
    }

    #[test]
    fn msi_all_users_unless_the_admin_set_allusers() {
        let sys = FakeSys::new(Platform::Windows);
        let mut v = msi();
        v["msi_properties"] = json!([]);
        v["install_scope"] = json!("machine");
        Applications.apply(&sys, "7zip", &v, None);
        let last = |sys: &FakeSys| {
            sys.ran()
                .into_iter()
                .rfind(|c| c.starts_with("msiexec"))
                .unwrap()
        };
        assert!(last(&sys).ends_with("/qn /norestart ALLUSERS=1"));
        v["msi_properties"] = json!(["ALLUSERS=2", "MSIINSTALLPERUSER=1"]);
        Applications.apply(&sys, "7zip", &v, None);
        assert!(last(&sys).ends_with("/norestart ALLUSERS=2 MSIINSTALLPERUSER=1"));
        v["install_scope"] = json!("package");
        v["msi_properties"] = json!([]);
        Applications.apply(&sys, "7zip", &v, None);
        assert!(last(&sys).ends_with("/qn /norestart"));
    }

    #[test]
    fn removes_only_the_desktop_shortcuts_the_install_added() {
        let sys = FakeSys::new(Platform::Windows);
        let desk = r"C:\Users\Public\Desktop";
        sys.put(&format!(r"{desk}\Kept.lnk"), "x");
        sys.put(&format!(r"{desk}\notes.txt"), "x");
        sys.creates(r"C:\cache\npp.exe /S", &format!(r"{desk}\Notepad++.lnk"));
        sys.creates(r"C:\cache\npp.exe /S", &format!(r"{desk}\readme.txt"));
        // Detected only once the installer has run.
        sys.answer("powershell.exe", 0, "");
        sys.answer(r"C:\cache\npp.exe", 0, "");
        let v = json!({"name": "Notepad++", "format": "exe", "install_args": ["/S"],
                       "display_name": "Notepad++", "display_name_match": "prefix",
                       "remove_desktop_shortcuts": true,
                       "mdm": {"sha256": "c".repeat(64), "local_path": r"C:\cache\npp.exe"}});
        let r = Applications.apply(&sys, "npp", &v, None);
        assert!(
            sys.file(&format!(r"{desk}\Notepad++.lnk")).is_none(),
            "added shortcut removed"
        );
        assert!(
            sys.file(&format!(r"{desk}\Kept.lnk")).is_some(),
            "older shortcut kept"
        );
        assert!(
            sys.file(&format!(r"{desk}\readme.txt")).is_some(),
            "only shortcuts"
        );
        assert_eq!(r.record.unwrap()["display_name_match"], "prefix");
        // The prefix filter went to PowerShell, with the name quoted.
        let ps = sys
            .ran()
            .into_iter()
            .find(|c| c.starts_with("powershell"))
            .unwrap();
        assert!(ps.contains("$n = 'Notepad++'") && ps.contains(r"$d -match '^(?:Notepad\+\+"));
        // Without the option nothing is removed.
        let sys = FakeSys::new(Platform::Windows);
        sys.creates(r"C:\cache\npp.exe /S", &format!(r"{desk}\Notepad++.lnk"));
        let mut v = v.clone();
        v["remove_desktop_shortcuts"] = json!(false);
        Applications.apply(&sys, "npp", &v, None);
        assert!(sys.file(&format!(r"{desk}\Notepad++.lnk")).is_some());
    }

    /// PowerShell compares names as `mdm_core::installed_name` does, for finding and removing.
    #[cfg(windows)]
    #[test]
    fn powershell_finds_the_same_names() {
        let names = [
            "Mozilla Firefox (x64 en-US)",
            "Mozilla Firefox (x64 de)",
            "Mozilla Firefox ESR (x64 en-US)",
            "Notepad++ (64-bit x64)",
            "Python 3.14.11 (64-bit)",
            "Editor's Choice [x64]",
        ];
        let titles = [
            "mozilla firefox (EN-us)",
            "Mozilla Firefox",
            "Notepad++",
            "Notepad",
            "Python 3.14",
            "Python 3.1",
            "Editor's Choice",
        ];
        // The real filters, with these names in place of the registry's.
        let known = format!(
            "@({}) | ForEach-Object {{ [pscustomobject]@{{ DisplayName = $_ }} }}",
            names.map(|n| format!("'{}'", ps_quote(n))).join(",")
        );
        let mut script = String::new();
        for t in titles {
            for ps in [listed(t, true), listed_to_remove(t, true)] {
                let (head, rest) = ps.split_once("Get-ItemProperty ").unwrap();
                let (_, filter) = rest.split_once(" | ").unwrap();
                script += &format!("{head}'[' + (@({known} | {filter} | ForEach-Object {{ $_.DisplayName }}) -join '|') + ']';");
            }
        }
        let o = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&o.stdout);
        let said: Vec<&str> = said.lines().map(str::trim).collect();
        let want: Vec<String> = titles
            .iter()
            .flat_map(|t| {
                [
                    mdm_core::installed_name::is,
                    mdm_core::installed_name::is_to_remove,
                ]
                .map(|rule| {
                    let found: Vec<&str> = names.into_iter().filter(|n| rule(t, true, n)).collect();
                    format!("[{}]", found.join("|"))
                })
            })
            .collect();
        assert_eq!(said, want);
    }

    /// Another version or edition is named in the report and never removed, both by a setting
    /// that removes the app and when a policy that installed it is dropped.
    #[test]
    fn removing_only_names_another_version_or_edition() {
        for (title, there) in [
            ("Python 3.14", "Python 3.14.11 (64-bit)"),
            ("Mozilla Firefox (en-US)", "Mozilla Firefox (x64 en-US)"),
        ] {
            let sys = FakeSys::new(Platform::Windows);
            let ask =
                |ps: String| format!("powershell.exe -NoProfile -NonInteractive -Command {ps}");
            // Asked for removing, Windows has none; asked for finding, it has this one, an MSI.
            sys.answer(&ask(listed_to_remove(title, true)), 0, "");
            sys.answer(
                &ask(listed(title, true)),
                0,
                &format!("similar:{there}\nfound:1.0\ncode:{CODE}\n"),
            );
            let v = json!({"name": title, "action": "remove", "format": "exe",
                           "display_name": title, "display_name_match": "prefix"});
            let r = Applications.apply(&sys, "x", &v, None);
            assert_eq!(r.state, SettingState::Failed);
            let said = r.detail.unwrap();
            assert!(
                said.contains("not removed") && said.contains(there),
                "{said}"
            );
            let record = json!({"format": "exe", "display_name": title,
                                "display_name_match": "prefix", "installed_by_agent": true,
                                "uninstall_on_removal": true});
            let e = Applications.remove(&sys, &record).unwrap_err();
            assert!(e.contains(there), "{e}");
            assert!(!sys.ran().iter().any(|c| c.starts_with("msiexec")));
        }
        // With nothing like it there, the app is gone.
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 0, "");
        let v = json!({"name": "Python 3.14", "action": "remove", "format": "exe",
                       "display_name": "Python 3.14", "display_name_match": "prefix"});
        let r = Applications.apply(&sys, "x", &v, None);
        assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
        // An exact name is only itself: nothing similar is looked for.
        let mut exact = v;
        exact["display_name_match"] = json!("exact");
        let n = sys.ran().len();
        let r = Applications.apply(&sys, "x", &exact, None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(!sys.ran()[n..].iter().any(|c| c.contains("similar:")));
    }

    /// An app whose name goes on after the title is still removed.
    #[test]
    fn removing_by_the_start_of_a_name_still_works() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe",
            0,
            "found:1.0\ncode:{6A8E7A1B-0C3D-4E5F-8A9B-0123456789AB}\n",
        );
        let record = json!({"format": "exe", "display_name": "Tool", "installed_by_agent": true,
                            "display_name_match": "prefix", "uninstall_on_removal": true});
        Applications.remove(&sys, &record).unwrap();
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.starts_with("msiexec.exe /x {6A8E7A1B-")));
    }

    /// winget's Firefox, installed before the agent knew the name Windows lists it under.
    #[test]
    fn a_title_with_a_language_finds_the_installed_app() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $n = 'Mozilla Firefox (en-US)'",
            0,
            "found:162.0.2\n",
        );
        let v = json!({"name": "Mozilla Firefox (en-US)", "action": "available", "format": "exe",
                       "install_args": ["/S"], "version": "162.0.2",
                       "display_name": "Mozilla Firefox (en-US)", "display_name_match": "prefix",
                       "mdm": {"sha256": "c".repeat(64), "local_path": r"C:\cache\ff.exe"}});
        let prev = json!({"format": "exe", "display_name": "Mozilla Firefox (en-US)",
                          "display_name_match": "prefix", "installed_by_agent": true});
        let r = Applications.apply(&sys, "ff", &v, Some(&prev));
        assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
        assert!(
            !sys.ran().iter().any(|c| c.contains("ff.exe")),
            "not run again"
        );
        let ps = sys.ran().into_iter().find(|c| c.contains("$n = ")).unwrap();
        assert!(ps.contains(&ps_quote(
            &mdm_core::installed_name::pattern("Mozilla Firefox (en-US)").unwrap()
        )));
    }

    #[test]
    fn ps_quote_doubles_every_kind_of_single_quote() {
        assert_eq!(ps_quote("it's"), "it''s");
        assert_eq!(ps_quote("a\u{2019}b"), "a\u{2019}\u{2019}b");
    }

    #[test]
    fn offered_apps_install_only_when_requested() {
        let sys = FakeSys::new(Platform::Windows);
        let mut v = msi();
        v.as_object_mut().unwrap().remove("action");
        let r = StoreApps.apply(&sys, "7zip", &v, None);
        assert_eq!(r.state, SettingState::Compliant);
        assert_eq!(r.detail.as_deref(), Some("offered in the app store"));
        assert!(!sys.ran().iter().any(|c| c.starts_with("msiexec")));
        // Requested but the package isn't cached yet: pending, nothing runs.
        let mut w = v.clone();
        w["mdm"] = json!({"sha256": "a".repeat(64), "requested": true});
        assert_eq!(
            StoreApps.apply(&sys, "7zip", &w, None).state,
            SettingState::Pending
        );
        // Requested and cached: installed like a required app.
        v["mdm"]["requested"] = json!(true);
        let key = format!(r"{UNINSTALL}\{CODE}");
        StoreApps.apply(&sys, "7zip", &v, None);
        assert!(sys.ran().iter().any(|c| c.starts_with("msiexec.exe /i")));
        sys.reg_set(&key, "DisplayName", &RegValue::String("7-Zip".into()))
            .unwrap();
        sys.reg_set(&key, "DisplayVersion", &RegValue::String("23.01".into()))
            .unwrap();
        // Installed at another version and not asked for: left alone, the record says what's there.
        v["mdm"]["requested"] = json!(false);
        let n = sys.ran().len();
        let r = StoreApps.apply(&sys, "7zip", &v, None);
        assert_eq!(sys.ran().len(), n);
        assert_eq!(r.record.unwrap()["installed_version"], "23.01");
    }

    #[test]
    fn the_agent_itself_is_never_removed() {
        let sys = FakeSys::new(Platform::Linux);
        for p in ["mydm-agent", "mydm-agent-desktop", "mydm-agent-gnome"] {
            let v = json!({"name": "x", "action": "remove", "format": "deb", "package_name": p});
            let r = Applications.apply(&sys, "x", &v, None);
            assert_eq!(r.state, SettingState::Failed, "{p}");
        }
        assert!(!sys.ran().iter().any(|c| c.contains("remove")));
    }

    #[test]
    fn remove_action_uninstalls_an_msi() {
        let sys = FakeSys::new(Platform::Windows);
        let key = format!(r"{UNINSTALL32}\{CODE}");
        sys.reg_set(&key, "DisplayName", &RegValue::String("7-Zip".into()))
            .unwrap();
        let mut v = msi();
        v["action"] = json!("remove");
        let r = Applications.apply(&sys, "7zip", &v, None);
        assert!(sys
            .ran()
            .contains(&format!("msiexec.exe /x {CODE} /qn /norestart")));
        assert_eq!(r.state, SettingState::Failed, "fake: still registered");
    }

    fn upgrade() -> Value {
        json!({"name": "7-Zip", "format": "msi", "version": "24.08",
               "product_code": "{23170F69-40C1-2702-2408-000001000000}",
               "detect": {"display_names": ["7-Zip"], "match": "prefix"},
               "mdm": {"sha256": "a".repeat(64), "local_path": r"C:\ProgramData\MDM\content\aaaa.msi"}})
    }

    #[test]
    fn versions_compare_by_number() {
        assert!(version_older("23.01", "24.08"));
        assert!(!version_older("24.08", "24.8.0"));
        assert!(!version_older("24.9", "24.08"));
        assert!(version_older("1.2.3", "1.2.10"));
        assert!(version_older("1:2.0-1", "2.1"));
        assert!(!version_older("8.7.1", "8.7.1"));
        let waits = |v: &str, ours: Option<&str>| {
            let r = json!({"installed_version": v, "origin": ours.map(|o| json!({"version": o}))});
            upgrade_waiting(&r, "146.0")
        };
        assert!(waits("145.0.2", None));
        // Updated itself, the same release, and a version nobody knows.
        assert!(!waits("147.0", None) && !waits("147.0", Some("146.0")));
        assert!(!waits("146.0-1.el9", None) && !waits("", None));
        // MyDM installed 147.0 and the policy went back.
        assert!(waits("147.0", Some("147.0")));
    }

    #[test]
    fn upgrades_wait_while_the_user_is_busy() {
        use mdm_core::update_schedule::{Activity, Schedule};
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe",
            0,
            "found:23.01.00.0
",
        );
        let s = Schedule::from_value(&json!({}));
        let at = |idle| {
            std::sync::Arc::new(crate::schedule::Gate::with(
                Some(s.clone()),
                Activity {
                    idle_secs: Some(idle),
                    ..Default::default()
                },
                chrono::Utc::now(),
                0,
            ))
        };
        let r = {
            let _g = crate::schedule::enter(at(30));
            AppUpgrade.apply(&sys, "7zip", &upgrade(), None)
        };
        assert_eq!(r.state, SettingState::Pending);
        assert!(
            r.detail
                .as_deref()
                .unwrap()
                .contains("held: the device is in use"),
            "{:?}",
            r.detail
        );
        assert!(!sys.ran().iter().any(|c| c.starts_with("msiexec")));
        // Idle for an hour: it goes.
        let _g = crate::schedule::enter(at(3600));
        AppUpgrade.apply(&sys, "7zip", &upgrade(), None);
        assert!(sys.ran().iter().any(|c| c.starts_with("msiexec.exe /i")));
    }

    #[test]
    fn an_exe_that_wrapped_an_msi_is_removed_through_its_product_code() {
        let rec = json!({"format": "exe", "display_name": "VMware Tools",
                         "uninstall_on_removal": true, "installed_by_agent": true});
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe",
            0,
            "found:11.3.5.18557794\ncode:{6A8E7A1B-0C3D-4E5F-8A9B-0123456789AB}\n",
        );
        assert!(Applications.remove(&sys, &rec).is_ok());
        assert!(
            sys.ran().iter().any(
                |c| c == "msiexec.exe /x {6A8E7A1B-0C3D-4E5F-8A9B-0123456789AB} /qn /norestart"
            ),
            "{:?}",
            sys.ran()
        );
        // Anything but a plain product code from the registry never reaches msiexec.
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe",
            0,
            "found:1.0\ncode:{6A8E7A1B} /i evil.msi\n",
        );
        assert!(Applications.remove(&sys, &rec).is_err());
        assert!(!sys.ran().iter().any(|c| c.starts_with("msiexec")));
        // An EXE with its own uninstaller (no Windows Installer entry) is still refused.
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 0, "found:1.0\n");
        assert!(Applications.remove(&sys, &rec).is_err());
    }

    const FX: &str = "{1294A4C5-9977-480F-9497-C0EA1E630130}";

    fn firefox() -> Value {
        json!({"name": "Mozilla Firefox", "action": "install", "format": "msi",
               "product_code": FX,
               "mdm": {"sha256": "f".repeat(64), "local_path": r"C:\ProgramData\MDM\content\ffff"}})
    }

    const ARP: &str = "powershell.exe -NoProfile -NonInteractive -Command Get-ItemProperty";
    const BY_NAME: &str =
        "powershell.exe -NoProfile -NonInteractive -Command $n = 'Mozilla Firefox (x64 en-US)'";

    #[test]
    fn the_name_an_msi_install_added_is_picked() {
        let e = |name: &str, version: &str, msi: bool| ArpEntry {
            name: name.into(),
            version: version.into(),
            msi,
        };
        let before = vec![e("7-Zip 24.08 (x64)", "24.08", false)];
        let after = vec![
            e("7-Zip 24.08 (x64)", "24.08", false),
            e("Mozilla Firefox (x64 en-US)", "146.0", false),
            e("Mozilla Maintenance Service", "146.0", false),
        ];
        assert_eq!(
            learned_msi_name("Mozilla Firefox", &before, &after).as_deref(),
            Some("Mozilla Firefox (x64 en-US)")
        );
        assert_eq!(
            learned_msi_name("Firefox ESR", &before, &after).as_deref(),
            Some("Mozilla Firefox (x64 en-US)")
        );
        // Two equally good names, or none new: nothing is guessed.
        assert_eq!(learned_msi_name("Browser", &before, &after), None);
        assert_eq!(learned_msi_name("Mozilla Firefox", &after, &after), None);
        // A new version of the same entry counts; a lone new entry is taken whatever its name.
        let updated = vec![e("Mozilla Firefox (x64 en-US)", "147.0", false)];
        assert_eq!(
            learned_msi_name("Web browser", &after, &updated).as_deref(),
            Some("Mozilla Firefox (x64 en-US)")
        );
        // An EXE's entry comes before what Windows Installer registered.
        let mixed = vec![
            e("Helper runtime", "1.0", true),
            e("Browser X", "2.0", false),
        ];
        assert_eq!(
            learned_msi_name("Something", &[], &mixed).as_deref(),
            Some("Browser X")
        );
    }

    #[test]
    fn an_msi_that_registers_no_product_is_found_by_the_name_it_added() {
        let sys = FakeSys::new(Platform::Windows);
        // Before and after the install the fake shows the same list: nothing new to learn.
        sys.answer(ARP, 0, "arp\t0\t24.08\t7-Zip 24.08 (x64)\n");
        let r = Applications.apply(&sys, "firefox", &firefox(), None);
        assert_eq!(r.state, SettingState::Failed);
        assert!(
            r.detail
                .as_deref()
                .unwrap()
                .contains("registered no product"),
            "{:?}",
            r.detail
        );
        let rec = r.record.unwrap();
        assert_eq!(rec["msi_unregistered"], json!("f".repeat(64)));
        let n = sys
            .ran()
            .iter()
            .filter(|c| c.starts_with("msiexec"))
            .count();
        assert_eq!(n, 1);
        // The next round reports it again without running the installer.
        let r = Applications.apply(&sys, "firefox", &firefox(), Some(&rec));
        assert_eq!(r.state, SettingState::Failed);
        assert!(r.detail.as_deref().unwrap().contains("isn't run again"));
        assert_eq!(
            sys.ran()
                .iter()
                .filter(|c| c.starts_with("msiexec"))
                .count(),
            1
        );
        // Another package is tried once more.
        let mut v = firefox();
        v["mdm"]["sha256"] = json!("e".repeat(64));
        Applications.apply(&sys, "firefox", &v, Some(&rec));
        assert_eq!(
            sys.ran()
                .iter()
                .filter(|c| c.starts_with("msiexec"))
                .count(),
            2
        );
        // A name the admin gives finds it, and the installer isn't run.
        let mut v = firefox();
        v["display_name"] = json!("Mozilla Firefox (x64 en-US)");
        sys.answer(BY_NAME, 0, "found:146.0\n");
        let r = Applications.apply(&sys, "firefox", &v, Some(&rec));
        assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
        let rec = r.record.unwrap();
        assert!(rec["msi_unregistered"].is_null());
        assert_eq!(rec["installed_version"], "146.0");
        assert_eq!(
            sys.ran()
                .iter()
                .filter(|c| c.starts_with("msiexec"))
                .count(),
            2
        );
    }

    #[test]
    fn a_learned_name_keeps_an_msi_without_product_from_being_installed_again() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(BY_NAME, 0, "found:146.0\n");
        let prev = json!({"format": "msi", "product_code": FX,
                          "msi_display_name": "Mozilla Firefox (x64 en-US)"});
        let r = Applications.apply(&sys, "firefox", &firefox(), Some(&prev));
        assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
        assert!(!sys.ran().iter().any(|c| c.starts_with("msiexec")));
        let rec = r.record.unwrap();
        assert_eq!(rec["msi_display_name"], "Mozilla Firefox (x64 en-US)");
        assert_eq!(rec["display_name"], "Mozilla Firefox (x64 en-US)");
        // A newer version in the policy runs the installer; the name still finds the old one.
        let mut v = firefox();
        v["version"] = json!("147.0");
        let r = Applications.apply(&sys, "firefox", &v, Some(&rec));
        assert!(sys.ran().iter().any(|c| c.starts_with("msiexec.exe /i")));
        assert!(
            r.detail.as_deref().unwrap().contains("version is 146.0"),
            "{:?}",
            r.detail
        );
    }

    #[test]
    fn the_installed_version_of_an_msi_without_product_comes_from_its_name() {
        let sys = FakeSys::new(Platform::Windows);
        // installed_version reads every entry of the name (newest_listed), not one probe.
        sys.answer(
            "powershell.exe -NoProfile -NonInteractive -Command $e = @($n = 'Mozilla Firefox (x64 en-US)'",
            0,
            "found:146.0\n",
        );
        let o = Installed {
            app_id: Default::default(),
            format: "msi".into(),
            version: None,
            sha256: None,
            product_code: Some(FX.into()),
            package_name: None,
            display_names: vec!["Mozilla Firefox (x64 en-US)".into()],
            display_prefix: false,
            at: None,
            folders: vec![],
            helpers: vec![],
            started: None,
        };
        assert_eq!(installed_version(&sys, &o).as_deref(), Some("146.0"));
    }

    #[test]
    fn product_codes_are_checked() {
        assert!(is_product_code("{6A8E7A1B-0C3D-4E5F-8A9B-0123456789AB}"));
        assert!(!is_product_code("6A8E7A1B-0C3D-4E5F-8A9B-0123456789AB"));
        assert!(!is_product_code("{6A8E7A1B-0C3D-4E5F-8A9B-0123456789AG}"));
        assert!(!is_product_code(
            "{6A8E7A1B-0C3D-4E5F-8A9B-0123456789AB} /i x"
        ));
        assert!(!is_product_code("VMware Tools"));
    }

    #[test]
    fn upgrade_leaves_devices_without_the_app_alone() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 0, "");
        let r = AppUpgrade.apply(&sys, "7zip", &upgrade(), None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(r.detail.unwrap().contains("not installed"));
        assert!(!sys.ran().iter().any(|c| c.starts_with("msiexec")));
    }

    #[test]
    fn upgrade_installs_over_an_older_version_and_never_downgrades() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 0, "found:23.01.00.0\n");
        let r = AppUpgrade.apply(&sys, "7zip", &upgrade(), None);
        assert!(
            sys.ran().iter().any(|c| c.starts_with("msiexec.exe /i")),
            "{:?}",
            sys.ran()
        );
        // The fake still reports 23.01 afterwards: the upgrade didn't take.
        assert_eq!(r.state, SettingState::Failed);
        // A newer copy is left as it is.
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 0, "found:25.01\n");
        let r = AppUpgrade.apply(&sys, "7zip", &upgrade(), None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(!sys.ran().iter().any(|c| c.starts_with("msiexec")));
        // Not downloaded yet: pending, nothing runs.
        let sys = FakeSys::new(Platform::Windows);
        sys.answer("powershell.exe", 0, "found:23.01\n");
        let mut v = upgrade();
        v["mdm"].as_object_mut().unwrap().remove("local_path");
        assert_eq!(
            AppUpgrade.apply(&sys, "7zip", &v, None).state,
            SettingState::Pending
        );
        // Removing the setting never uninstalls.
        assert!(AppUpgrade.remove(&sys, &json!({"format": "msi"})).is_ok());
        assert!(!sys.ran().iter().any(|c| c.contains("/x")));
    }

    #[test]
    fn upgrade_counts_the_newest_of_two_listed_copies() {
        // The vendor's EXE entry stays listed after its MSI went over it, in either order.
        for out in ["found:23.01\nfound:24.08\n", "found:24.08\nfound:23.01\n"] {
            let sys = FakeSys::new(Platform::Windows);
            sys.answer("powershell.exe", 0, out);
            let r = AppUpgrade.apply(&sys, "7zip", &upgrade(), None);
            assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
            assert!(!sys.ran().iter().any(|c| c.starts_with("msiexec")));
        }
        assert_eq!(newer(String::new(), "1.0".into()), "1.0");
        assert_eq!(newer("1.0".into(), String::new()), "1.0");
        assert_eq!(newer("22.1.0".into(), "23.1.7".into()), "23.1.7");
    }

    #[test]
    fn upgrade_on_linux_checks_the_package() {
        let sys = FakeSys::new(Platform::Linux);
        let v = json!({"name": "htop", "format": "deb", "version": "3.3.0-4", "package_name": "htop",
                       "detect": {}, "mdm": {"sha256": "a".repeat(64), "local_path": "/var/lib/mdm/content/aaaa.deb"}});
        let r = AppUpgrade.apply(&sys, "htop", &v, None);
        assert_ne!(r.state, SettingState::Failed, "{:?}", r.detail);
        assert!(!sys
            .ran()
            .iter()
            .any(|c| c.contains("apt-get install") || c.contains("dpkg -i")));
    }
}
