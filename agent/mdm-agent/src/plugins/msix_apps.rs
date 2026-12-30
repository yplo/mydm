// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.msix_app@1`: MSIX and APPX packages and bundles, for everyone on the PC
//! (docs/design/msix-apps.md). Windows itself installs them (provisioning): it checks the
//! package's signature, whether it trusts the certificate, and every file. People who sign in
//! afterwards get the app; the agent never runs anything from a package.
//!
//! What the agent installed is marked in the registry ([`MARKS`]), so an app that was there before
//! is never taken away, also after its setting's record is gone. The mark is written before the
//! install and taken back when that fails.

use super::{applications, Applied, Plugin};
use crate::app_origin::Installed;
use crate::sys::{RegValue, Sys};
use base64::Engine;
use mdm_core::msix_app::{self, Kind, Need, Spec};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};

const MARKS: &str = r"HKLM\SOFTWARE\MyDM\MsixApps";
const APPX: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore";

/// What Windows has of an app, and the frameworks it has. Only cmdlets and text: with App Control
/// enforced, PowerShell allows scripts no more than that.
const QUERY: &str = r"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
  Get-AppxProvisionedPackage -Online | Where-Object { $_.PackageName -like '__LIKE__' } | ForEach-Object { 'prov|' + $_.PackageName }
  Get-AppxPackage -AllUsers -PackageTypeFilter 'Main,Bundle,Framework' -Name '__NAME__' | Where-Object { $_.PackageFamilyName -eq '__FAMILY__' } | ForEach-Object { 'inst|' + $_.PackageFullName }
  Get-AppxPackage -AllUsers -PackageTypeFilter Framework | ForEach-Object { 'fw|' + $_.PackageFullName }
  'done|'
} catch { 'error|' + ('{0:X8}' -f $_.Exception.HResult) + '|' + $_.Exception.Message }";

const INSTALL: &str = r"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
  Add-AppxProvisionedPackage -Online -SkipLicense -PackagePath '__PACKAGE__'__NEEDS__ | Out-Null
  'done|'
} catch { 'error|' + ('{0:X8}' -f $_.Exception.HResult) + '|' + $_.Exception.Message }";

const REMOVE: &str = r"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
  Get-AppxProvisionedPackage -Online | Where-Object { $_.PackageName -like '__LIKE__' } | ForEach-Object { Remove-AppxProvisionedPackage -Online -AllUsers -PackageName $_.PackageName | Out-Null }
  Get-AppxPackage -AllUsers -PackageTypeFilter 'Main,Bundle' -Name '__NAME__' | Where-Object { $_.PackageFamilyName -eq '__FAMILY__' } | ForEach-Object { Remove-AppxPackage -AllUsers -Package $_.PackageFullName }
  'done|'
} catch { 'error|' + ('{0:X8}' -f $_.Exception.HResult) + '|' + $_.Exception.Message }";

/// Windows' own list of apps nobody can uninstall (since Windows 10 1809). Updates still go in.
const BLOCK: &str = r"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
  if (Get-NonRemovableAppsPolicy -Online | Where-Object { $_.PackageFamilyName -eq '__FAMILY__' }) { 'was|' } else {
    Set-NonRemovableAppsPolicy -Online -PackageFamilyName '__FAMILY__' -NonRemovable 1 | Out-Null
    'set|'
  }
  'done|'
} catch { 'error|' + ('{0:X8}' -f $_.Exception.HResult) + '|' + $_.Exception.Message }";

const UNBLOCK: &str = r"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
  Set-NonRemovableAppsPolicy -Online -PackageFamilyName '__FAMILY__' -NonRemovable 0 | Out-Null
  'done|'
} catch { 'error|' + ('{0:X8}' -f $_.Exception.HResult) + '|' + $_.Exception.Message }";

/// In a setting's record: MyDM blocked uninstalling. Somebody else's block is never lifted.
const BLOCKED: &str = "uninstall_blocked";

pub struct MsixApps;

/// `Name_1.2.3.4_x64__id`, or `Name_1.2.3.4_neutral_~_id` of a bundle.
#[derive(Debug, Clone, PartialEq)]
struct Listed {
    full_name: String,
    version: [u16; 4],
}

impl Listed {
    fn parse(full_name: &str) -> Option<Listed> {
        let version = msix_app::version(full_name.split('_').nth(1)?)?;
        Some(Listed {
            full_name: full_name.to_string(),
            version,
        })
    }
    fn bundle(&self) -> bool {
        self.full_name.contains("_~_")
    }
    fn family(&self) -> Option<String> {
        let mut parts = self.full_name.split('_');
        Some(format!("{}_{}", parts.next()?, parts.next_back()?))
    }
}

#[derive(Debug, Default)]
struct Found {
    /// For everyone who signs in.
    provisioned: Vec<Listed>,
    /// Of any person.
    installed: Vec<Listed>,
    frameworks: Vec<Listed>,
}

impl Found {
    fn any(&self) -> bool {
        !self.provisioned.is_empty() || !self.installed.is_empty()
    }
}

fn text(v: [u16; 4]) -> String {
    v.map(|n| n.to_string()).join(".")
}

/// The newest copy. A bundle and the packages in it can count their versions differently, so
/// copies of the setting's own kind go first.
fn newest(copies: &[Listed], kind: Kind) -> Option<[u16; 4]> {
    let of = |bundle: bool| {
        copies
            .iter()
            .filter(|c| c.bundle() == bundle)
            .map(|c| c.version)
            .max()
    };
    let bundle = kind == Kind::Bundle;
    of(bundle).or_else(|| of(!bundle))
}

/// A script's lines, or Windows' error code and message.
fn run(sys: &dyn Sys, script: &str) -> Result<Vec<String>, String> {
    let encoded = encoded(script);
    let o = sys
        .run(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                &encoded,
            ],
        )
        .map_err(|e| e.to_string())?;
    let lines: Vec<String> = o.stdout.lines().map(|l| l.trim().to_string()).collect();
    if let Some((code, message)) = lines
        .iter()
        .find_map(|l| l.strip_prefix("error|")?.split_once('|'))
    {
        return Err(plain(code, message));
    }
    // Cut short: nothing it said is believed.
    if !lines.iter().any(|l| l == "done|") {
        let said: String = o.text().trim().chars().take(300).collect();
        return Err(format!("Windows' package commands gave no answer: {said}"));
    }
    Ok(lines)
}

fn encoded(script: &str) -> String {
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    base64::engine::general_purpose::STANDARD.encode(utf16)
}

/// What Windows' error means for whoever reads the report.
fn plain(code: &str, message: &str) -> String {
    let why = match code {
        "800B0109" | "800B010A" | "800B0112" => {
            "this device doesn't trust the certificate the package is signed with; send the \
             publisher's root certificate with a CA certificates setting, or use a package from a \
             publisher Windows trusts"
        }
        "800B0101" => "the certificate the package is signed with has expired",
        "800B010C" => "the certificate the package is signed with was revoked",
        "800B0100" | "80080209" | "80080206" | "80073CF0" => {
            "Windows can't open the package or its signature isn't valid"
        }
        "80073CF3" => "a package the app needs is missing or too old on this device",
        "80073CFF" => {
            "Windows only allows apps from the Microsoft Store here; allow trusted apps from \
             elsewhere (policy Allow all trusted apps to install)"
        }
        "80073CFD" => "the app needs a newer Windows",
        "80073CF4" | "80070070" => "there isn't enough free disk space",
        "80073CFB" | "80073CFA" => "another copy of the app is in the way",
        "80073D01" => "a policy of this device blocks installing packages",
        "80073D02" => "the app is in use; it is tried again",
        _ => "",
    };
    let message: String = message.trim().chars().take(300).collect();
    if why.is_empty() {
        format!("Windows refused it: {message} (0x{code})")
    } else {
        format!("{why} (0x{code})")
    }
}

/// A family name's identity name and publisher ID. Checked before ([`msix_app::valid_family`]).
fn halves(family: &str) -> (&str, &str) {
    family.split_once('_').unwrap_or((family, ""))
}

/// A script for one app. Family names hold letters, digits, `.`, `-` and `_` only.
fn about(script: &str, family: &str) -> String {
    let (name, id) = halves(family);
    script
        .replace("__LIKE__", &format!("{name}_*_{id}"))
        .replace("__NAME__", name)
        .replace("__FAMILY__", family)
}

fn find(sys: &dyn Sys, family: &str) -> Result<Found, String> {
    let lines = run(sys, &about(QUERY, family))?;
    let of = |what: &str| -> Vec<Listed> {
        lines
            .iter()
            .filter_map(|l| Listed::parse(l.strip_prefix(what)?))
            .collect()
    };
    Ok(Found {
        provisioned: of("prov|"),
        installed: of("inst|"),
        frameworks: of("fw|"),
    })
}

fn install_script(package: &str, needs: &[String]) -> String {
    let quoted = |p: &str| applications::ps_quote(p);
    let needs = match needs {
        [] => String::new(),
        list => {
            let list: Vec<String> = list.iter().map(|p| format!("'{}'", quoted(p))).collect();
            format!(" -DependencyPackagePath {}", list.join(","))
        }
    };
    INSTALL
        .replace("__NEEDS__", &needs)
        .replace("__PACKAGE__", &quoted(package))
}

fn mark_key(family: &str) -> String {
    format!(r"{MARKS}\{family}")
}

/// Whether MyDM installed the app.
fn marked(sys: &dyn Sys, family: &str) -> bool {
    matches!(sys.reg_get(&mark_key(family), "Version"), Ok(Some(_)))
}

fn mark(sys: &dyn Sys, family: &str, version: &str, full_name: &str) -> Result<(), String> {
    let key = mark_key(family);
    for (name, value) in [("FullName", full_name), ("Version", version)] {
        sys.reg_set(&key, name, &RegValue::String(value.into()))
            .map_err(|e| format!("{key}: {e}"))?;
    }
    Ok(())
}

fn unmark(sys: &dyn Sys, family: &str) {
    if let Err(e) = sys.reg_delete_key(&mark_key(family)) {
        tracing::warn!("{}: {e}", mark_key(family));
    }
}

/// The version of an app the agent installed, while Windows still has exactly that one
/// (crate::app_origin).
pub(crate) fn installed(sys: &dyn Sys, family: &str) -> Option<String> {
    let get = |key: &str, name: &str| match sys.reg_get(key, name) {
        Ok(Some(RegValue::String(s) | RegValue::ExpandString(s))) if !s.is_empty() => Some(s),
        _ => None,
    };
    let key = mark_key(family);
    let full_name = get(&key, "FullName")?;
    get(&format!(r"{APPX}\Applications\{full_name}"), "Path")?;
    get(&key, "Version")
}

/// Its packages that are MSIX themselves, for this processor.
fn parts<'a>(sys: &'a dyn Sys, value: &'a Value) -> impl Iterator<Item = &'a Value> + 'a {
    applications::components::of(value)
        .iter()
        .filter(|c| c["format"] == msix_app::FORMAT)
        .filter(move |c| crate::cpu::mismatch(sys, c).is_none())
}

/// The files to install with the app, or why it can't be installed now.
fn needed(sys: &dyn Sys, value: &Value, s: &Spec, f: &Found) -> Result<Vec<String>, Applied> {
    let enough = |n: &Need, v: [u16; 4]| {
        let min = n.min_version.as_deref().and_then(msix_app::version);
        min.is_none_or(|m| v >= m)
    };
    let mut files = vec![];
    for c in parts(sys, value) {
        match c.pointer("/mdm/local_path").and_then(Value::as_str) {
            Some(p) => files.push(p.to_string()),
            None => {
                let name = c["name"].as_str().unwrap_or("a package");
                return Err(pending(format!("needs {name}: waiting for it to download")));
            }
        }
    }
    for n in &s.needs {
        let here = f.frameworks.iter().any(|c| {
            c.family().as_deref() == Some(n.package_family_name.as_str()) && enough(n, c.version)
        });
        let comes = parts(sys, value).any(|c| {
            c["package_family_name"] == n.package_family_name.as_str()
                && c["version"]
                    .as_str()
                    .and_then(msix_app::version)
                    .is_some_and(|v| enough(n, v))
        });
        if !here && !comes {
            let (name, _) = halves(&n.package_family_name);
            let min = n.min_version.as_deref().unwrap_or("any version");
            return Err(Applied::failed(
                format!(
                    "the app needs the package {name} ({min} or later), which this device doesn't \
                     have; install it first"
                ),
                None,
            ));
        }
    }
    Ok(files)
}

fn pending(detail: impl Into<String>) -> Applied {
    Applied {
        state: SettingState::Pending,
        detail: Some(detail.into()),
        record: None,
    }
}

fn origin(value: &Value, s: &Spec) -> Option<Installed> {
    Some(Installed {
        app_id: crate::app_origin::catalog_app(value)?,
        format: msix_app::FORMAT.into(),
        version: Some(s.version.clone()),
        sha256: value
            .pointer("/mdm/sha256")
            .and_then(Value::as_str)
            .map(String::from),
        product_code: Some(s.package_family_name.clone()),
        display_names: vec![s.name.clone()],
        at: Some(chrono::Utc::now()),
        ..Default::default()
    })
}

fn install(
    sys: &dyn Sys,
    id: &str,
    value: &Value,
    s: &Spec,
    prev: Option<&Value>,
    rec: &mut Value,
) -> Result<Applied, String> {
    let family = &s.package_family_name;
    let want = msix_app::version(&s.version).ok_or("the version isn't valid")?;
    let found = find(sys, family)?;
    let (all, some) = (
        newest(&found.provisioned, s.kind),
        newest(&found.installed, s.kind),
    );
    let have = all.max(some);
    rec["installed_version"] = json!(have.map(text));
    rec["installed_by_agent"] = json!(marked(sys, family));
    // Never down: an app that updated itself, or a newer one somebody installed, stays.
    if have > Some(want) || all >= Some(want) {
        let mut r = Applied::ok(false, Some(rec.clone()));
        if have > Some(want) {
            let h = have.map(text).unwrap_or_default();
            r.detail = Some(format!("{h} is installed, newer than {}", s.version));
        }
        return Ok(r);
    }
    if let Some(from) = have.filter(|h| *h < want).map(text) {
        if let Some(why) = applications::choice::stays(value, &from, &s.version) {
            return Ok(applications::choice::left(why, rec.clone()));
        }
        if let Some(r) = applications::held_app(id, value, &from, Some(&s.version), rec.clone()) {
            return Ok(r);
        }
    }
    let with = |a: Applied, rec: &Value| Applied {
        record: Some(rec.clone()),
        ..a
    };
    // What the app needs besides MSIX packages (docs/design/app-dependencies.md).
    let note = match applications::with_components(sys, id, value, prev, rec) {
        Err(waits) => return Ok(waits),
        Ok((_, note)) => note,
    };
    let needs = match needed(sys, value, s, &found) {
        Ok(n) => n,
        Err(a) => return Ok(with(a, rec)),
    };
    let Some(package) = value.pointer("/mdm/local_path").and_then(Value::as_str) else {
        return Ok(with(pending("waits for its package"), rec));
    };
    let ours = marked(sys, family) || !found.any();
    if ours && !marked(sys, family) {
        mark(sys, family, &s.version, "")?;
    }
    // An app somebody removed for everyone isn't given to new people while this is there.
    sys.reg_delete_key(&format!(r"{APPX}\Deprovisioned\{family}"))
        .map_err(|e| format!("Windows' list of removed apps: {e}"))?;
    let sha = value.pointer("/mdm/sha256").and_then(Value::as_str);
    if let Some(sha) = sha {
        crate::progress::installing(sha);
    }
    let done = run(sys, &install_script(package, &needs));
    if let Some(sha) = sha {
        crate::progress::clear(sha);
    }
    let refused = done.is_err();
    let after = done.and_then(|_| find(sys, family));
    let now = match &after {
        Ok(f) => newest(&f.provisioned, s.kind),
        Err(_) => None,
    };
    if now.is_none_or(|n| n < want) {
        // Nothing came of it: an app that turns up later isn't ours. When Windows only didn't
        // answer the last question, the mark stays.
        let missing = after.as_ref().is_ok_and(|f| !f.any());
        if !found.any() && (refused || missing) {
            unmark(sys, family);
        }
        return Err(match after {
            Err(e) => e,
            Ok(_) => "Windows said it installed the app, but doesn't list it".into(),
        });
    }
    if ours {
        let full_name = after
            .iter()
            .flat_map(|f| &f.provisioned)
            .find(|c| Some(c.version) == now)
            .map(|c| c.full_name.as_str())
            .unwrap_or_default();
        mark(sys, family, &s.version, full_name)?;
    }
    rec["installed_by_agent"] = json!(ours);
    rec["installed_version"] = json!(now.map(text));
    rec["origin"] = json!(origin(value, s));
    let mut r = Applied::ok(true, Some(rec.clone()));
    r.detail = note.or_else(|| Some("people get it when they next sign in".into()));
    Ok(r)
}

/// Block uninstalling where the policy says so and the app is there, else lift our block
/// (docs/design/app-version-choices.md).
fn settle_block(sys: &dyn Sys, value: &Value, family: &str, mut r: Applied) -> Applied {
    let Some(rec) = r.record.as_mut() else {
        return r;
    };
    let ours = rec[BLOCKED] == true;
    let wanted = value[mdm_core::app_choices::WHEN_UNINSTALLED] == "block"
        && rec["installed_version"].is_string();
    let said = match (wanted, ours) {
        (true, _) => match run(sys, &about(BLOCK, family)) {
            Ok(lines) => {
                rec[BLOCKED] = json!(ours || lines.iter().any(|l| l == "set|"));
                return r;
            }
            Err(e) => format!("uninstalling isn't blocked: {e}"),
        },
        (false, true) => match lift_block(sys, rec, family) {
            Ok(()) => {
                rec[BLOCKED] = json!(false);
                return r;
            }
            Err(e) => e,
        },
        (false, false) => return r,
    };
    r.detail = Some(match r.detail.take() {
        Some(d) => format!("{d}; {said}"),
        None => said,
    });
    r
}

fn lift_block(sys: &dyn Sys, rec: &Value, family: &str) -> Result<(), String> {
    if rec[BLOCKED] != true {
        return Ok(());
    }
    run(sys, &about(UNBLOCK, family))
        .map(|_| ())
        .map_err(|e| format!("uninstalling is still blocked: {e}"))
}

/// Take away an app MyDM installed: `Ok(false)` when it wasn't there.
fn uninstall(sys: &dyn Sys, family: &str) -> Result<bool, String> {
    let found = find(sys, family)?;
    if found.any() {
        run(sys, &about(REMOVE, family))?;
        if find(sys, family)?.any() {
            return Err("Windows still lists the app; it is tried again".into());
        }
    }
    unmark(sys, family);
    Ok(found.any())
}

impl Plugin for MsixApps {
    fn name(&self) -> &'static str {
        msix_app::TYPE_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        let b = crate::winver::build(sys);
        (1..msix_app::MIN_BUILD).contains(&b).then(|| {
            format!(
                "needs Windows 10 version 1809 or later (this device runs {}, build {b})",
                crate::winver::name(b)
            )
        })
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let s = match Spec::parse(value) {
            Ok(s) => s,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let family = &s.package_family_name;
        // A record of another app would lose track of that one.
        if let Some(old) = prev.and_then(|p| p["package_family_name"].as_str()) {
            if old != family {
                return Applied::failed(
                    format!("the setting can't change from {old} to {family}: add a new one"),
                    prev.cloned(),
                );
            }
        }
        if s.removes() {
            if let Err(e) = lift_block(sys, prev.unwrap_or(&Value::Null), family) {
                return Applied::failed(e, prev.cloned());
            }
            let gone = if marked(sys, family) {
                uninstall(sys, family)
            } else {
                match find(sys, family) {
                    Ok(f) if !f.any() => Ok(false),
                    Ok(_) => Err("MyDM didn't install this app, so it stays; Remove apps \
                                  (windows.remove_apps) takes away any app"
                        .into()),
                    Err(e) => Err(e),
                }
            };
            return match gone {
                Ok(changed) => Applied::ok(changed, None),
                Err(e) => Applied::failed(e, prev.cloned()),
            };
        }
        let old = s
            .min_windows
            .as_deref()
            .and_then(msix_app::version)
            .map(|v| u32::from(v[2]))
            .filter(|min| (1..*min).contains(&crate::winver::build(sys)));
        let unfit = crate::cpu::mismatch(sys, value).or_else(|| {
            old.map(|min| {
                format!(
                    "the app needs Windows build {min} or later (this device runs build {})",
                    crate::winver::build(sys)
                )
            })
        });
        if let Some(e) = unfit {
            return Applied {
                state: SettingState::Unsupported,
                detail: Some(e),
                record: prev.cloned(),
            };
        }
        let mut rec = prev.cloned().unwrap_or_else(|| json!({}));
        rec["package_family_name"] = json!(family);
        rec["uninstall_on_removal"] = json!(s.uninstall_on_removal);
        let r = match install(sys, id, value, &s, prev, &mut rec) {
            Ok(a) => a,
            Err(e) => Applied::failed(e, Some(rec)),
        };
        settle_block(sys, value, family, r)
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let family = record["package_family_name"].as_str().unwrap_or_default();
        if !msix_app::valid_family(family) {
            return Ok(());
        }
        lift_block(sys, record, family)?;
        if record["uninstall_on_removal"] != true || !marked(sys, family) {
            return Ok(());
        }
        uninstall(sys, family).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const FAMILY: &str = "Contoso.Notes_8wekyb3d8bbwe";
    const RUNTIME: &str = "Contoso.Runtime_8wekyb3d8bbwe";
    const PACKAGE: &str = r"C:\cache\it's.msix";

    fn line(script: &str) -> String {
        format!(
            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {}",
            encoded(script)
        )
    }

    fn full(version: &str) -> String {
        format!("Contoso.Notes_{version}_x64__8wekyb3d8bbwe")
    }

    /// Windows lists these from now on.
    fn has(sys: &FakeSys, lines: &[String]) {
        let out = lines.join("\r\n") + "\r\ndone|\r\n";
        sys.answer(&line(&about(QUERY, FAMILY)), 0, &out);
    }

    fn pc(lines: &[String]) -> FakeSys {
        let sys = FakeSys::new(Platform::Windows);
        crate::winver::fake_build(&sys, 22631);
        has(&sys, lines);
        sys
    }

    fn value(version: &str) -> Value {
        json!({"name": "Notes", "version": version, "kind": "package",
            "package_family_name": FAMILY, "uninstall_on_removal": true,
            "mdm": {"sha256": "a".repeat(64), "local_path": PACKAGE,
                    "app_id": "0193a5b2-1c3d-7e4f-8a9b-0c1d2e3f4a5c"}})
    }

    /// Windows installs the package when asked to.
    fn installs(sys: &FakeSys, version: &str, needs: &[String]) -> String {
        let cmd = line(&install_script(PACKAGE, needs));
        sys.answer(&cmd, 0, "done|\r\n");
        let v = version.to_string();
        sys.on(&cmd, move |s: &FakeSys| {
            has(s, &[format!("prov|{}", full(&v))]);
        });
        cmd
    }

    fn apply(sys: &FakeSys, v: &Value, prev: Option<&Value>) -> Applied {
        MsixApps.apply(sys, "notes", v, prev)
    }

    #[test]
    fn installs_updates_and_removes_its_own() {
        let sys = pc(&[]);
        let cmd = installs(&sys, "1.0.0.0", &[]);
        assert!(install_script(PACKAGE, &[]).contains(r"-PackagePath 'C:\cache\it''s.msix' |"));
        let a = apply(&sys, &value("1.0.0.0"), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(sys.ran().contains(&cmd));
        let rec = a.record.unwrap();
        assert_eq!(rec["installed_by_agent"], true);
        assert_eq!(rec["installed_version"], "1.0.0.0");
        assert_eq!(rec["origin"]["format"], "msix");
        // Known to app origin while Windows has that very package.
        assert_eq!(installed(&sys, FAMILY), None);
        let apps = format!(r"{APPX}\Applications\{}", full("1.0.0.0"));
        sys.reg_set(&apps, "Path", &RegValue::String("C:\\x".into()))
            .unwrap();
        assert_eq!(installed(&sys, FAMILY).as_deref(), Some("1.0.0.0"));

        let again = apply(&sys, &value("1.0.0.0"), Some(&rec));
        assert_eq!((again.state, again.detail), (SettingState::Compliant, None));

        sys.hooks.lock().unwrap().clear();
        installs(&sys, "1.10.0.0", &[]);
        let a = apply(&sys, &value("1.10.0.0"), Some(&rec));
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        // Never back down.
        let down = apply(&sys, &value("1.9.0.0"), a.record.as_ref());
        assert_eq!(down.state, SettingState::Compliant);
        assert!(down.detail.unwrap().contains("1.10.0.0 is installed"));

        let gone = line(&about(REMOVE, FAMILY));
        sys.answer(&gone, 0, "done|\r\n");
        sys.on(&gone, |s: &FakeSys| has(s, &[]));
        MsixApps.remove(&sys, &a.record.unwrap()).unwrap();
        assert!(sys.ran().contains(&gone));
        assert!(!marked(&sys, FAMILY));
    }

    #[test]
    fn uninstalling_is_blocked_until_the_setting_says_otherwise() {
        let sys = pc(&[]);
        installs(&sys, "1.0.0.0", &[]);
        let (block, unblock) = (line(&about(BLOCK, FAMILY)), line(&about(UNBLOCK, FAMILY)));
        sys.answer(&block, 0, "set|\r\ndone|\r\n");
        sys.answer(&unblock, 0, "done|\r\n");
        let mut v = value("1.0.0.0");
        v["when_uninstalled"] = json!("block");
        let a = apply(&sys, &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let rec = a.record.unwrap();
        assert_eq!(rec[BLOCKED], true);
        // Found again in the next round: still ours.
        sys.answer(&block, 0, "was|\r\ndone|\r\n");
        let rec = apply(&sys, &v, Some(&rec)).record.unwrap();
        assert_eq!(rec[BLOCKED], true);
        assert!(!sys.ran().contains(&unblock));
        let free = apply(&sys, &value("1.0.0.0"), Some(&rec)).record.unwrap();
        assert_eq!(free[BLOCKED], false);
        assert!(sys.ran().contains(&unblock));

        // The setting goes, the app stays: the block goes all the same.
        let sys = pc(&[format!("prov|{}", full("1.0.0.0"))]);
        sys.answer(&unblock, 0, "done|\r\n");
        let mut kept = rec.clone();
        kept["uninstall_on_removal"] = json!(false);
        MsixApps.remove(&sys, &kept).unwrap();
        assert!(sys.ran().contains(&unblock));
        // Somebody else's block stays.
        let sys = pc(&[format!("prov|{}", full("1.0.0.0"))]);
        sys.answer(&block, 0, "was|\r\ndone|\r\n");
        let theirs = apply(&sys, &v, None).record.unwrap();
        assert_eq!(theirs[BLOCKED], false);
    }

    #[test]
    fn an_app_that_was_there_before_stays() {
        let sys = pc(&[format!("inst|{}", full("1.0.0.0"))]);
        installs(&sys, "1.0.0.0", &[]);
        // Only some people have it: now everyone gets it.
        let a = apply(&sys, &value("1.0.0.0"), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let rec = a.record.unwrap();
        assert_eq!(rec["installed_by_agent"], false);
        MsixApps.remove(&sys, &rec).unwrap();
        let mut off = value("1.0.0.0");
        off["action"] = json!("remove");
        let a = apply(&sys, &off, Some(&rec));
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("windows.remove_apps"));
        assert!(!sys.ran().contains(&line(&about(REMOVE, FAMILY))));
    }

    #[test]
    fn an_untrusted_certificate_is_said_in_plain_words() {
        let sys = pc(&[]);
        let cmd = line(&install_script(PACKAGE, &[]));
        sys.answer(&cmd, 0, "error|800B0109|A certificate chain\r\nmore\r\n");
        let a = apply(&sys, &value("1.0.0.0"), None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("doesn't trust the certificate"));
        assert!(!marked(&sys, FAMILY), "nothing was installed");
        // No answer at all is a failure too.
        sys.answer(&cmd, 1, "");
        assert_eq!(
            apply(&sys, &value("1.0.0.0"), None).state,
            SettingState::Failed
        );
    }

    #[test]
    fn what_the_app_needs_comes_along_or_is_named() {
        let sys = pc(&[]);
        let mut v = value("1.0.0.0");
        v["needs"] = json!([{"package_family_name": RUNTIME, "min_version": "2.0.0.0"}]);
        let a = apply(&sys, &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("Contoso.Runtime (2.0.0.0"));
        // An older one here doesn't do; one that comes with the app does.
        has(
            &sys,
            &["fw|Contoso.Runtime_1.9.0.0_x64__8wekyb3d8bbwe".into()],
        );
        assert_eq!(apply(&sys, &v, None).state, SettingState::Failed);
        v["mdm"]["components"] = json!([{"name": "Runtime", "format": "msix",
            "version": "2.1.0.0", "package_family_name": RUNTIME,
            "detect": {"display_names": ["Runtime"], "match": "prefix"},
            "mdm": {"sha256": "b".repeat(64)}}]);
        assert_eq!(apply(&sys, &v, None).state, SettingState::Pending);
        v["mdm"]["components"][0]["mdm"]["local_path"] = json!(r"C:\cache\rt.msix");
        let cmd = installs(&sys, "1.0.0.0", &[r"C:\cache\rt.msix".into()]);
        let a = apply(&sys, &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(sys.ran().contains(&cmd));
    }

    #[test]
    fn older_windows_is_left_alone() {
        let sys = pc(&[]);
        for (build, fits) in [(7601, false), (17134, false), (17763, true), (26100, true)] {
            crate::winver::fake_build(&sys, build);
            assert_eq!(MsixApps.unavailable(&sys).is_none(), fits, "{build}");
        }
        crate::winver::fake_build(&sys, 17763);
        let mut v = value("1.0.0.0");
        v["min_windows"] = json!("10.0.19041.0");
        let a = apply(&sys, &v, None);
        assert_eq!(a.state, SettingState::Unsupported);
        assert!(a.detail.unwrap().contains("19041"));
    }

    #[test]
    fn a_bundle_is_compared_with_the_bundle() {
        let c = |n: &str| Listed::parse(n).unwrap();
        let both = [
            c("Contoso.Notes_1.20.0.0_x64__8wekyb3d8bbwe"),
            c("Contoso.Notes_3001.20.0.0_neutral_~_8wekyb3d8bbwe"),
        ];
        assert_eq!(newest(&both, Kind::Bundle), Some([3001, 20, 0, 0]));
        assert_eq!(newest(&both, Kind::Package), Some([1, 20, 0, 0]));
        assert_eq!(newest(&both[..1], Kind::Bundle), Some([1, 20, 0, 0]));
        assert_eq!(both[1].family().as_deref(), Some(FAMILY));
        assert!(Listed::parse("nonsense").is_none());
    }
}
