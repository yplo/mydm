// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.user_signin@1`: sign in with a MyDM account (PLAN.md, "User sign-in on enrolled
//! devices and kiosk hardening"; the sign-in itself is `crate::signin`).
//!
//! Linux: puts `pam_mydm.so` first in the `auth` and `password` stacks of the display managers'
//! and `login`'s own PAM files (`/etc/pam.d/gdm-password`, `lightdm`, `sddm`, `login`), between
//! marker lines, and takes it out again when the setting is dropped. Never `sshd`, `sudo`, `su`
//! or the shared `common-auth`/`system-auth`: MyDM passwords are for the sign-in screen and the
//! local console only. The module must be installed (it ships in the agent package); without it
//! the setting fails and nothing is changed, so the sign-in screen keeps working.
//!
//! Windows: registers the work-account tile of `mdm-credprov.dll` (COM class [`PROVIDER_CLSID`])
//! for the sign-in screen while the setting is on, and takes it out when it is dropped. The tile
//! asks the agent whether to show, so it disappears once the first account exists.
//!
//! Accounts the sign-in created are not removed when the setting is dropped (people keep their
//! files); `remove_on_unassign` acts when the person is unassigned (later step).

use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::Path;

pub struct UserSignin;

const BEGIN: &str = "# BEGIN MyDM user sign-in (managed by the MyDM agent; do not edit)";
const END: &str = "# END MyDM user sign-in";
const LINES: &[&str] = &[
    "auth [success=done ignore=ignore default=die] pam_mydm.so",
    "password [success=ok ignore=ignore default=die] pam_mydm.so",
];
/// PAM services of sign-in screens and the text console.
pub const SERVICES: &[&str] = &["gdm-password", "lightdm", "sddm", "login"];
/// Where distributions keep PAM modules.
const MODULE_DIRS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu/security",
    "/usr/lib/aarch64-linux-gnu/security",
    "/usr/lib/i386-linux-gnu/security",
    "/usr/lib64/security",
    "/usr/lib/security",
    "/lib/x86_64-linux-gnu/security",
    "/lib/security",
];

pub(crate) fn module_installed(sys: &dyn Sys) -> bool {
    MODULE_DIRS
        .iter()
        .any(|d| sys.exists(&Path::new(d).join("pam_mydm.so")))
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

/// Where the password check starts: the shared auth include (`@include common-auth`,
/// `auth include|substack system-auth|password-auth|common-auth`) or `pam_unix`. Checks before it
/// (`pam_nologin`, `pam_securetty`, `pam_succeed_if`) stay in front of ours, because ours ends the
/// auth stack on success.
fn password_check_line(l: &str) -> bool {
    let t = l.trim_start();
    if t.starts_with('#') {
        return false;
    }
    let words: Vec<&str> = t.split_whitespace().collect();
    (words.first() == Some(&"@include") && words.get(1) == Some(&"common-auth"))
        || (words.first() == Some(&"auth")
            && (matches!(words.get(1), Some(&"include") | Some(&"substack"))
                || t.contains("pam_unix.so")
                || t.contains("pam_sss.so")))
}

/// The file with our block just before its password check (see [`password_check_line`]), or
/// before the first `auth` line, or at the end.
pub fn with_block(text: &str) -> String {
    let clean = without_block(text);
    let block = std::iter::once(BEGIN)
        .chain(LINES.iter().copied())
        .chain(std::iter::once(END))
        .collect::<Vec<_>>()
        .join("\n");
    let lines: Vec<&str> = clean.lines().collect();
    let at = lines
        .iter()
        .position(|l| password_check_line(l))
        .or_else(|| {
            lines
                .iter()
                .position(|l| l.trim_start().starts_with("auth"))
        })
        .unwrap_or(lines.len());
    let mut out: Vec<String> = lines[..at].iter().map(|s| s.to_string()).collect();
    out.push(block);
    out.extend(lines[at..].iter().map(|s| s.to_string()));
    let mut s = out.join("\n");
    s.push('\n');
    s
}

impl Plugin for UserSignin {
    fn name(&self) -> &'static str {
        "desktop.user_signin"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let enabled = value["enabled"].as_bool().unwrap_or(true);
        if sys.platform() == Platform::Windows {
            if !enabled {
                return match win_unregister(sys) {
                    Ok(()) => Applied::ok(false, Some(json!({"provider": false}))),
                    Err(e) => Applied::failed(e, prev.cloned()),
                };
            }
            return match win_register(sys) {
                Ok(changed) => Applied::ok(changed, Some(json!({"provider": true}))),
                Err(e) => Applied::failed(e, prev.cloned()),
            };
        }
        let mut files: Vec<String> = prev
            .and_then(|p| p["files"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        if !enabled {
            for f in &files {
                if let Err(e) = unwire(sys, f) {
                    return Applied::failed(e, Some(json!({"files": files})));
                }
            }
            return Applied::ok(!files.is_empty(), Some(json!({"files": []})));
        }
        if !module_installed(sys) {
            return Applied::failed(
                "pam_mydm.so is not installed; update the MyDM agent package",
                prev.cloned(),
            );
        }
        let mut changed = false;
        for svc in SERVICES {
            let path = format!("/etc/pam.d/{svc}");
            let text = match sys.read_string(Path::new(&path)) {
                Ok(Some(t)) => t,
                _ => continue,
            };
            let want = with_block(&text);
            if want != text {
                if let Err(e) = sys.write(Path::new(&path), want.as_bytes(), 0o644) {
                    return Applied::failed(
                        format!("writing {path}: {e}"),
                        Some(json!({"files": files})),
                    );
                }
                changed = true;
            }
            if !files.contains(&path) {
                files.push(path);
            }
        }
        if files.is_empty() {
            return Applied::failed(
                "no sign-in screen or console PAM file found (gdm, lightdm, sddm, login)",
                None,
            );
        }
        Applied::ok(changed, Some(json!({"files": files})))
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if sys.platform() == Platform::Windows {
            return win_unregister(sys);
        }
        for f in record["files"].as_array().into_iter().flatten() {
            if let Some(f) = f.as_str() {
                unwire(sys, f)?;
            }
        }
        Ok(())
    }
}

/// The sign-in tile's COM class in `mdm-credprov.dll` (the same DLL as the Ask IT tile), the same
/// as `mdm_credprov::SIGNIN_CLSID`.
pub const PROVIDER_CLSID: &str = "{7B0C6F4E-3D1A-4F7E-9A52-6C1E8D2B9F30}";
const PROVIDER_NAME: &str = "MyDM work account";

fn provider_keys() -> [String; 2] {
    [
        format!("HKLM\\SOFTWARE\\Classes\\CLSID\\{PROVIDER_CLSID}"),
        format!(
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\{PROVIDER_CLSID}"
        ),
    ]
}

/// Register the tile (the class, then the Credential Providers entry that makes LogonUI load it).
/// The tile itself asks the agent whether to show, so it disappears once an account exists.
fn win_register(sys: &dyn Sys) -> Result<bool, String> {
    use crate::sys::RegValue;
    let dll = crate::admin_access::provider_dll();
    if !sys.exists(Path::new(&dll)) {
        return Err(format!(
            "{dll} isn't installed; update the MyDM agent package"
        ));
    }
    let [class, provider] = provider_keys();
    let want = [
        (class.clone(), "", RegValue::String(PROVIDER_NAME.into())),
        (
            format!("{class}\\InprocServer32"),
            "",
            RegValue::String(dll),
        ),
        (
            format!("{class}\\InprocServer32"),
            "ThreadingModel",
            RegValue::String("Apartment".into()),
        ),
        (provider, "", RegValue::String(PROVIDER_NAME.into())),
    ];
    let mut changed = false;
    for (k, n, v) in want {
        if sys.reg_get(&k, n).ok().flatten().as_ref() != Some(&v) {
            sys.reg_set(&k, n, &v).map_err(|e| format!("{k}: {e}"))?;
            changed = true;
        }
    }
    Ok(changed)
}

fn win_unregister(sys: &dyn Sys) -> Result<(), String> {
    // The Credential Providers entry first: LogonUI stops loading the tile at once.
    for key in provider_keys().iter().rev() {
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

fn unwire(sys: &dyn Sys, path: &str) -> Result<(), String> {
    // Only files under /etc/pam.d that we name ourselves.
    if !SERVICES.iter().any(|s| path == format!("/etc/pam.d/{s}")) {
        return Err(format!("{path} is not a file this setting manages"));
    }
    let Ok(Some(text)) = sys.read_string(Path::new(path)) else {
        return Ok(());
    };
    let clean = without_block(&text);
    if clean != text {
        sys.write(Path::new(path), clean.as_bytes(), 0o644)
            .map_err(|e| format!("writing {path}: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const GDM: &str = "#%PAM-1.0\nauth    requisite       pam_nologin.so\n@include common-auth\nsession optional pam_keyinit.so\n";

    #[test]
    fn block_goes_first_and_comes_out_cleanly() {
        let w = with_block(GDM);
        let lines: Vec<&str> = w.lines().collect();
        assert_eq!(lines[0], "#%PAM-1.0");
        // pam_nologin still runs first.
        assert_eq!(lines[1], "auth    requisite       pam_nologin.so");
        assert_eq!(lines[2], BEGIN);
        assert!(lines[3].starts_with("auth [success=done"));
        assert_eq!(lines[5], END);
        assert_eq!(lines[6], "@include common-auth");
        // Rocky's gdm-password: before the substack.
        let rocky = "auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so\nauth        substack      password-auth\naccount required pam_nologin.so\n";
        let w2 = with_block(rocky);
        assert!(w2.find(BEGIN).unwrap() > w2.find("pam_selinux_permit").unwrap());
        assert!(w2.find(BEGIN).unwrap() < w2.find("substack").unwrap());
        assert_eq!(with_block(&w), w, "idempotent");
        assert_eq!(without_block(&w), GDM);
    }

    #[test]
    fn wires_display_managers_and_login_only() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/lib/x86_64-linux-gnu/security/pam_mydm.so", "");
        sys.put("/etc/pam.d/gdm-password", GDM);
        sys.put("/etc/pam.d/login", GDM);
        sys.put("/etc/pam.d/sshd", GDM);
        let p = UserSignin;
        let a = p.apply(&sys, "s", &json!({}), None);
        assert_eq!(
            a.state,
            mdm_core::policy::SettingState::Applied,
            "{:?}",
            a.detail
        );
        assert!(sys
            .file("/etc/pam.d/gdm-password")
            .unwrap()
            .contains("pam_mydm.so"));
        assert!(sys
            .file("/etc/pam.d/login")
            .unwrap()
            .contains("pam_mydm.so"));
        assert_eq!(sys.file("/etc/pam.d/sshd").unwrap(), GDM);
        // Second round: nothing to change.
        let again = p.apply(&sys, "s", &json!({}), a.record.as_ref());
        assert_eq!(again.state, mdm_core::policy::SettingState::Compliant);
        // Dropped: back as it was.
        p.remove(&sys, a.record.as_ref().unwrap()).unwrap();
        assert_eq!(sys.file("/etc/pam.d/gdm-password").unwrap(), GDM);
        assert_eq!(sys.file("/etc/pam.d/login").unwrap(), GDM);
    }

    #[test]
    fn without_the_module_nothing_changes() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/pam.d/gdm-password", GDM);
        let a = UserSignin.apply(&sys, "s", &json!({}), None);
        assert_eq!(a.state, mdm_core::policy::SettingState::Failed);
        assert_eq!(sys.file("/etc/pam.d/gdm-password").unwrap(), GDM);
    }

    #[test]
    fn remove_refuses_other_files() {
        let sys = FakeSys::new(Platform::Linux);
        assert!(UserSignin
            .remove(&sys, &json!({"files": ["/etc/pam.d/sshd"]}))
            .is_err());
    }
}
