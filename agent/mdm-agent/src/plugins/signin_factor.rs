// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.signin_factor@1` on Linux and Windows. Linux: wires the second-factor line of
//! `pam_mydm.so` into the PAM files of the surfaces the setting lists (docs/contracts/v1.md §35;
//! docs/design/identity-sso-and-sign-in-security.md, "Second factors at the OS sign-in").
//!
//! After the last `auth` line of each file (so the password has been checked by the stack), between
//! marker lines:
//!
//! ```text
//! auth required pam_mydm.so factor surface=console
//! ```
//!
//! The module then asks the agent (`crate::signin_factors`) whether the account needs a factor and
//! checks the code; the agent holds the factors and decides who is covered. Mode `off` or a dropped
//! setting takes the lines out again. Only the files named in [`SERVICES`] are ever changed, and
//! only when they exist; `common-auth`/`system-auth` are never touched. The module must be
//! installed, otherwise the setting fails and nothing changes. FreeBSD (OpenPAM) is a later step:
//! there the setting is reported `unsupported`.
//!
//! Windows: registers the wrapper of Windows' password provider in `mdm-credprov.dll`
//! ([`PROVIDER_CLSID`]) and the filter that hides the unwrapped one ([`FILTER_CLSID`]); the
//! wrapper asks the agent at each sign-in and unlock. Mode `off` or a dropped setting removes both
//! (the filter first, so the password provider is never hidden without the wrapper).

use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::signin_factor::{Mode, Setting, Surface, WindowsHello};
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::Path;

pub struct SigninFactor;

const BEGIN: &str = "# BEGIN MyDM second factor (managed by the MyDM agent; do not edit)";
const END: &str = "# END MyDM second factor";

/// PAM services per file, with the surfaces each one serves, most specific first. GNOME's lock
/// screen and light-locker unlock through the display manager's own service.
pub const SERVICES: &[(&str, &[Surface])] = &[
    ("gdm-password", &[Surface::Console, Surface::Unlock]),
    ("lightdm", &[Surface::Console, Surface::Unlock]),
    ("sddm", &[Surface::Console]),
    ("login", &[Surface::Console]),
    ("kde", &[Surface::Unlock]),
    ("xscreensaver", &[Surface::Unlock]),
    ("cinnamon-screensaver", &[Surface::Unlock]),
    ("mate-screensaver", &[Surface::Unlock]),
    ("xfce4-screensaver", &[Surface::Unlock]),
    ("sshd", &[Surface::Ssh]),
    ("sudo", &[Surface::Elevation]),
    ("polkit-1", &[Surface::Elevation]),
    ("xrdp-sesman", &[Surface::Rdp]),
];

fn surface_name(s: Surface) -> &'static str {
    match s {
        Surface::Console => "console",
        Surface::Unlock => "unlock",
        Surface::Rdp => "rdp",
        Surface::Elevation => "elevation",
        Surface::Ssh => "ssh",
        Surface::Unknown => "unknown",
    }
}

/// The surface a service's line names, or none when the setting covers none of its surfaces.
fn surface_for(serves: &[Surface], wanted: &[Surface]) -> Option<Surface> {
    serves.iter().copied().find(|s| wanted.contains(s))
}

/// The file with our block removed.
pub fn without_block(text: &str) -> String {
    let mut out = Vec::new();
    let mut inside = false;
    for l in text.lines() {
        if l.trim() == BEGIN {
            inside = true;
            continue;
        }
        if inside {
            if l.trim() == END {
                inside = false;
            }
            continue;
        }
        out.push(l);
    }
    let mut s = out.join("\n");
    if text.ends_with('\n') {
        s.push('\n');
    }
    s
}

fn is_auth_line(l: &str) -> bool {
    let t = l.trim_start();
    if t.starts_with('#') {
        return false;
    }
    let mut w = t.split_whitespace();
    match w.next() {
        Some("auth") | Some("-auth") => true,
        Some("@include") => w.next() == Some("common-auth"),
        _ => false,
    }
}

/// The file with our block after its last `auth` line; `None` when it has no auth section.
pub fn with_block(text: &str, surface: Surface) -> Option<String> {
    let clean = without_block(text);
    let lines: Vec<&str> = clean.lines().collect();
    let last = lines.iter().rposition(|l| is_auth_line(l))?;
    let line = format!(
        "auth required pam_mydm.so factor surface={}",
        surface_name(surface)
    );
    let mut out: Vec<String> = lines[..=last].iter().map(|s| s.to_string()).collect();
    out.extend([BEGIN.to_string(), line, END.to_string()]);
    out.extend(lines[last + 1..].iter().map(|s| s.to_string()));
    let mut s = out.join("\n");
    s.push('\n');
    Some(s)
}

fn managed(path: &str) -> bool {
    SERVICES
        .iter()
        .any(|(s, _)| path == format!("/etc/pam.d/{s}"))
}

fn unwire(sys: &dyn Sys, path: &str) -> Result<bool, String> {
    if !managed(path) {
        return Err(format!("{path} is not a file this setting manages"));
    }
    let Ok(Some(text)) = sys.read_string(Path::new(path)) else {
        return Ok(false);
    };
    let clean = without_block(&text);
    if clean == text {
        return Ok(false);
    }
    sys.write(Path::new(path), clean.as_bytes(), 0o644)
        .map_err(|e| format!("writing {path}: {e}"))?;
    Ok(true)
}

fn files_of(record: Option<&Value>) -> Vec<String> {
    record
        .and_then(|p| p["files"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

impl Plugin for SigninFactor {
    fn name(&self) -> &'static str {
        "desktop.signin_factor"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux, Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let s: Setting = match serde_json::from_value(value.clone()) {
            Ok(s) => s,
            Err(e) => return Applied::failed(format!("not a valid setting: {e}"), prev.cloned()),
        };
        if sys.platform() == Platform::Windows {
            let on = matches!(s.mode, Mode::Optional | Mode::Required);
            let hide = on && s.windows_hello == WindowsHello::RequireFactor;
            let r = if on {
                win_register(sys)
                    .and_then(|a| win_strong(sys, hide, prev).map(|(b, saved)| (a || b, saved)))
            } else {
                win_strong(sys, false, prev)
                    .and_then(|(_, saved)| win_unregister(sys).map(|_| (false, saved)))
            };
            return match r {
                Ok((changed, saved)) => {
                    let mut rec = json!({"windows": on, "hide_strong": hide});
                    if let Some(saved) = saved {
                        rec["passwordless_prev"] = saved;
                    }
                    Applied::ok(changed, Some(rec))
                }
                Err(e) => Applied::failed(e, prev.cloned()),
            };
        }
        let mut had = files_of(prev);
        let on = matches!(s.mode, Mode::Optional | Mode::Required);
        if on && !super::user_signin::module_installed(sys) {
            return Applied::failed(
                "pam_mydm.so is not installed; update the MyDM agent package",
                prev.cloned(),
            );
        }
        let mut changed = false;
        let mut files = vec![];
        for (svc, serves) in SERVICES {
            let path = format!("/etc/pam.d/{svc}");
            let surface = on.then(|| surface_for(serves, &s.surfaces)).flatten();
            let Some(surface) = surface else {
                // Not (or no longer) covered: take our lines out if we put them there.
                if had.contains(&path) {
                    match unwire(sys, &path) {
                        Ok(c) => changed |= c,
                        Err(e) => return Applied::failed(e, Some(json!({"files": had}))),
                    }
                    had.retain(|f| f != &path);
                }
                continue;
            };
            let Ok(Some(text)) = sys.read_string(Path::new(&path)) else {
                continue;
            };
            let Some(want) = with_block(&text, surface) else {
                continue;
            };
            if want != text {
                if let Err(e) = sys.write(Path::new(&path), want.as_bytes(), 0o644) {
                    return Applied::failed(
                        format!("writing {path}: {e}"),
                        Some(json!({"files": had})),
                    );
                }
                changed = true;
            }
            files.push(path);
        }
        if on && files.is_empty() {
            return Applied::failed(
                "none of the listed surfaces has a PAM file on this device",
                Some(json!({"files": []})),
            );
        }
        Applied::ok(changed, Some(json!({"files": files})))
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if sys.platform() == Platform::Windows {
            win_strong(sys, false, Some(record))?;
            return win_unregister(sys);
        }
        for f in files_of(Some(record)) {
            unwire(sys, &f)?;
        }
        Ok(())
    }
}

/// The wrapper of Windows' password provider in `mdm-credprov.dll`, the same as
/// `mdm_credprov::FACTOR_CLSID`.
pub const PROVIDER_CLSID: &str = "{5A1F3C2E-8B47-4D19-A6E0-3C9B2F71D846}";
/// Its filter, the same as `mdm_credprov::FACTOR_FILTER_CLSID`.
pub const FILTER_CLSID: &str = "{9D4E7B10-2C63-4A8F-B1D5-E07A6C3F2984}";
const PROVIDER_NAME: &str = "MyDM second factor";
const FILTER_NAME: &str = "MyDM second factor filter";
const AUTH: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication";

fn class_key(clsid: &str) -> String {
    format!("HKLM\\SOFTWARE\\Classes\\CLSID\\{clsid}")
}

/// Where the filter reads whether to hide Windows Hello and smart cards (the same as
/// `mdm_credprov::factor_text::HIDE_STRONG_KEY`).
const HIDE_KEY: &str = "HKLM\\SOFTWARE\\MyDM\\SignInFactor";
const HIDE_VALUE: &str = "HideStrongSignIn";
/// Windows' "require Windows Hello sign-in for Microsoft accounts" switch, which hides the
/// password tile: turned off while Hello is hidden, so nobody is left without a way in.
const PASSWORDLESS_KEY: &str =
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\PasswordLess\\Device";
const PASSWORDLESS_VALUE: &str = "DevicePasswordLessBuildVersion";

/// Hide (or show again) Windows Hello and smart cards (`windows_hello: require_factor`). The
/// first time it hides them it saves Windows' passwordless switch as it was (`null` = not set)
/// and turns it off; showing them puts the saved value back. Returns whether anything changed
/// and the saved value to keep in the record while they are hidden.
fn win_strong(
    sys: &dyn Sys,
    hide: bool,
    prev: Option<&Value>,
) -> Result<(bool, Option<Value>), String> {
    use crate::sys::RegValue;
    let saved = prev.and_then(|r| r.get("passwordless_prev")).cloned();
    let mut changed = false;
    if hide {
        let saved = match saved {
            Some(v) => v,
            None => match sys.reg_get(PASSWORDLESS_KEY, PASSWORDLESS_VALUE) {
                Ok(Some(RegValue::Dword(d))) => json!(d),
                _ => Value::Null,
            },
        };
        let off = RegValue::Dword(0);
        if sys
            .reg_get(PASSWORDLESS_KEY, PASSWORDLESS_VALUE)
            .ok()
            .flatten()
            .is_some_and(|v| v != off)
        {
            sys.reg_set(PASSWORDLESS_KEY, PASSWORDLESS_VALUE, &off)
                .map_err(|e| format!("{PASSWORDLESS_KEY}: {e}"))?;
            changed = true;
        }
        let one = RegValue::Dword(1);
        if sys.reg_get(HIDE_KEY, HIDE_VALUE).ok().flatten().as_ref() != Some(&one) {
            sys.reg_set(HIDE_KEY, HIDE_VALUE, &one)
                .map_err(|e| format!("{HIDE_KEY}: {e}"))?;
            changed = true;
        }
        return Ok((changed, Some(saved)));
    }
    if sys.reg_get(HIDE_KEY, HIDE_VALUE).ok().flatten().is_some() {
        sys.reg_delete(HIDE_KEY, HIDE_VALUE)
            .map_err(|e| format!("{HIDE_KEY}: {e}"))?;
        changed = true;
    }
    if let Some(saved) = saved {
        let now = sys
            .reg_get(PASSWORDLESS_KEY, PASSWORDLESS_VALUE)
            .ok()
            .flatten();
        match saved.as_u64() {
            Some(d) => {
                let v = RegValue::Dword(d as u32);
                if now.as_ref() != Some(&v) {
                    sys.reg_set(PASSWORDLESS_KEY, PASSWORDLESS_VALUE, &v)
                        .map_err(|e| format!("{PASSWORDLESS_KEY}: {e}"))?;
                    changed = true;
                }
            }
            None if now.is_some() => {
                sys.reg_delete(PASSWORDLESS_KEY, PASSWORDLESS_VALUE)
                    .map_err(|e| format!("{PASSWORDLESS_KEY}: {e}"))?;
                changed = true;
            }
            None => {}
        }
    }
    Ok((changed, None))
}

/// Register both classes, then the provider, then the filter (so the filter never hides
/// Windows' password tiles before the wrapper is there to show them).
fn win_register(sys: &dyn Sys) -> Result<bool, String> {
    use crate::sys::RegValue;
    let dll = crate::admin_access::provider_dll();
    if !sys.exists(Path::new(&dll)) {
        return Err(format!(
            "{dll} isn't installed; update the MyDM agent package"
        ));
    }
    let mut want = vec![];
    for (clsid, name) in [(PROVIDER_CLSID, PROVIDER_NAME), (FILTER_CLSID, FILTER_NAME)] {
        let class = class_key(clsid);
        want.push((class.clone(), "", RegValue::String(name.into())));
        want.push((
            format!("{class}\\InprocServer32"),
            "",
            RegValue::String(dll.clone()),
        ));
        want.push((
            format!("{class}\\InprocServer32"),
            "ThreadingModel",
            RegValue::String("Apartment".into()),
        ));
    }
    want.push((
        format!("{AUTH}\\Credential Providers\\{PROVIDER_CLSID}"),
        "",
        RegValue::String(PROVIDER_NAME.into()),
    ));
    want.push((
        format!("{AUTH}\\Credential Provider Filters\\{FILTER_CLSID}"),
        "",
        RegValue::String(FILTER_NAME.into()),
    ));
    let mut changed = false;
    for (k, n, v) in want {
        if sys.reg_get(&k, n).ok().flatten().as_ref() != Some(&v) {
            sys.reg_set(&k, n, &v).map_err(|e| format!("{k}: {e}"))?;
            changed = true;
        }
    }
    Ok(changed)
}

/// The filter first (Windows' password tiles come back at once), then the provider, then the
/// classes.
fn win_unregister(sys: &dyn Sys) -> Result<(), String> {
    let keys = [
        format!("{AUTH}\\Credential Provider Filters\\{FILTER_CLSID}"),
        format!("{AUTH}\\Credential Providers\\{PROVIDER_CLSID}"),
        class_key(FILTER_CLSID),
        class_key(PROVIDER_CLSID),
    ];
    for key in &keys {
        if !sys.reg_key_exists(key).unwrap_or(true) {
            continue;
        }
        let o = sys
            .run("reg.exe", &["delete", key, "/f"])
            .map_err(|e| format!("reg delete {key}: {e}"))?;
        if !o.ok() && sys.reg_key_exists(key).unwrap_or(true) {
            return Err(format!("reg delete {key}: {}", o.text()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn windows_registers_the_wrapper_and_filter() {
        let sys = FakeSys::new(Platform::Windows);
        let p = SigninFactor;
        // Without the DLL nothing changes.
        let a = p.apply(&sys, "s", &json!({"mode": "required"}), None);
        assert_eq!(a.state, SettingState::Failed, "{:?}", a.detail);
        sys.put(&crate::admin_access::provider_dll(), "");
        let a = p.apply(&sys, "s", &json!({"mode": "required"}), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let filter = format!("{AUTH}\\Credential Provider Filters\\{FILTER_CLSID}");
        assert!(sys.reg_get(&filter, "").unwrap().is_some());
        assert!(sys
            .reg_get(
                &format!("{}\\InprocServer32", class_key(PROVIDER_CLSID)),
                ""
            )
            .unwrap()
            .is_some());
        // Again: nothing to change.
        let b = p.apply(&sys, "s", &json!({"mode": "required"}), a.record.as_ref());
        assert_eq!(b.state, SettingState::Compliant, "{:?}", b.detail);
        // Off: removed, filter first.
        let c = p.apply(&sys, "s", &json!({"mode": "off"}), a.record.as_ref());
        assert_ne!(c.state, SettingState::Failed, "{:?}", c.detail);
        let log = sys.ran();
        let deletes: Vec<&String> = log
            .iter()
            .filter(|l| l.contains("reg.exe delete"))
            .collect();
        assert!(
            deletes[0].contains("Credential Provider Filters"),
            "{deletes:?}"
        );
    }
    use mdm_core::policy::SettingState;

    #[test]
    fn windows_hides_hello_and_puts_it_back() {
        use crate::sys::RegValue;
        let sys = FakeSys::new(Platform::Windows);
        sys.put(&crate::admin_access::provider_dll(), "");
        // Windows asked for Hello-only sign-in for Microsoft accounts.
        sys.reg_set(PASSWORDLESS_KEY, PASSWORDLESS_VALUE, &RegValue::Dword(2))
            .unwrap();
        let p = SigninFactor;
        let on = json!({"mode": "required", "windows_hello": "require_factor"});
        let a = p.apply(&sys, "s", &on, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let hide = |sys: &FakeSys| sys.reg_get(HIDE_KEY, HIDE_VALUE).unwrap();
        assert_eq!(hide(&sys), Some(RegValue::Dword(1)));
        assert_eq!(
            sys.reg_get(PASSWORDLESS_KEY, PASSWORDLESS_VALUE).unwrap(),
            Some(RegValue::Dword(0)),
            "the password tile must show"
        );
        assert_eq!(a.record.as_ref().unwrap()["passwordless_prev"], 2);
        // Again: nothing to change, and the saved value is kept (not today's 0).
        let b = p.apply(&sys, "s", &on, a.record.as_ref());
        assert_eq!(b.state, SettingState::Compliant, "{:?}", b.detail);
        assert_eq!(b.record.as_ref().unwrap()["passwordless_prev"], 2);
        // The option dropped: Hello back, Windows' switch as it was.
        let c = p.apply(&sys, "s", &json!({"mode": "required"}), b.record.as_ref());
        assert_ne!(c.state, SettingState::Failed, "{:?}", c.detail);
        assert_eq!(hide(&sys), None);
        assert_eq!(
            sys.reg_get(PASSWORDLESS_KEY, PASSWORDLESS_VALUE).unwrap(),
            Some(RegValue::Dword(2))
        );
        // Hidden again, then the whole setting dropped: also put back.
        let d = p.apply(&sys, "s", &on, c.record.as_ref());
        p.remove(&sys, d.record.as_ref().unwrap()).unwrap();
        assert_eq!(hide(&sys), None);
        assert_eq!(
            sys.reg_get(PASSWORDLESS_KEY, PASSWORDLESS_VALUE).unwrap(),
            Some(RegValue::Dword(2))
        );
        // An older server's value we don't know keeps Hello.
        let e = p.apply(
            &sys,
            "s",
            &json!({"mode": "required", "windows_hello": "later"}),
            None,
        );
        assert_ne!(e.state, SettingState::Failed, "{:?}", e.detail);
        assert_eq!(hide(&sys), None);
    }

    const GDM: &str = "#%PAM-1.0\nauth    requisite       pam_nologin.so\n@include common-auth\nauth optional pam_gnome_keyring.so\nsession optional pam_keyinit.so\n";
    const ROCKY_SSHD: &str = "#%PAM-1.0\nauth       substack     password-auth\nauth       include      postlogin\naccount    required     pam_nologin.so\n";

    #[test]
    fn line_goes_after_the_password_check() {
        let w = with_block(GDM, Surface::Console).unwrap();
        let lines: Vec<&str> = w.lines().collect();
        assert_eq!(lines[3], "auth optional pam_gnome_keyring.so");
        assert_eq!(lines[4], BEGIN);
        assert_eq!(lines[5], "auth required pam_mydm.so factor surface=console");
        assert_eq!(lines[6], END);
        assert_eq!(lines[7], "session optional pam_keyinit.so");
        assert_eq!(with_block(&w, Surface::Console).unwrap(), w, "idempotent");
        assert_eq!(without_block(&w), GDM);
        let r = with_block(ROCKY_SSHD, Surface::Ssh).unwrap();
        assert!(r.find(BEGIN).unwrap() > r.find("postlogin").unwrap());
        assert!(r.find(BEGIN).unwrap() < r.find("account").unwrap());
        assert!(with_block("account required pam_unix.so\n", Surface::Console).is_none());
    }

    #[test]
    fn wires_listed_surfaces_only_and_unwires() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/lib/x86_64-linux-gnu/security/pam_mydm.so", "");
        sys.put("/etc/pam.d/gdm-password", GDM);
        sys.put("/etc/pam.d/login", GDM);
        sys.put("/etc/pam.d/sshd", ROCKY_SSHD);
        sys.put("/etc/pam.d/common-auth", GDM);
        let p = SigninFactor;
        let a = p.apply(&sys, "s", &json!({"mode": "required"}), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(sys
            .file("/etc/pam.d/gdm-password")
            .unwrap()
            .contains("factor surface=console"));
        assert!(sys
            .file("/etc/pam.d/login")
            .unwrap()
            .contains("pam_mydm.so"));
        assert_eq!(
            sys.file("/etc/pam.d/sshd").unwrap(),
            ROCKY_SSHD,
            "ssh not listed"
        );
        assert_eq!(
            sys.file("/etc/pam.d/common-auth").unwrap(),
            GDM,
            "never shared files"
        );
        let again = p.apply(&sys, "s", &json!({"mode": "required"}), a.record.as_ref());
        assert_eq!(again.state, SettingState::Compliant);
        // SSH added, the console dropped: only sshd keeps a line.
        let b = p.apply(
            &sys,
            "s",
            &json!({"mode": "required", "surfaces": ["ssh"]}),
            again.record.as_ref(),
        );
        assert_eq!(b.state, SettingState::Applied, "{:?}", b.detail);
        assert_eq!(sys.file("/etc/pam.d/gdm-password").unwrap(), GDM);
        assert!(sys
            .file("/etc/pam.d/sshd")
            .unwrap()
            .contains("factor surface=ssh"));
        // Off, then dropped: back as it was.
        let off = p.apply(&sys, "s", &json!({"mode": "off"}), b.record.as_ref());
        assert_eq!(sys.file("/etc/pam.d/sshd").unwrap(), ROCKY_SSHD);
        p.remove(&sys, off.record.as_ref().unwrap()).unwrap();
        p.remove(&sys, b.record.as_ref().unwrap()).unwrap();
        assert_eq!(sys.file("/etc/pam.d/login").unwrap(), GDM);
    }

    #[test]
    fn without_the_module_nothing_changes() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/pam.d/gdm-password", GDM);
        let a = SigninFactor.apply(&sys, "s", &json!({"mode": "required"}), None);
        assert_eq!(a.state, SettingState::Failed);
        assert_eq!(sys.file("/etc/pam.d/gdm-password").unwrap(), GDM);
        assert!(SigninFactor
            .remove(&sys, &json!({"files": ["/etc/pam.d/common-auth"]}))
            .is_err());
    }
}
