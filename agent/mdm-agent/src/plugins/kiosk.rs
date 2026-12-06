// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.kiosk@1` and `linux.kiosk@1` (PLAN.md, "User sign-in on enrolled devices and kiosk
//! hardening": kiosk hardening and templates).
//!
//! The apps are set in the profile, each with the package to install first; the kiosk is switched
//! on only once every listed package is installed (`desktop.applications@1` does the install, from
//! the content cache, `apps[].package`). A device whose apps aren't there yet reports `pending` and
//! stays as it is.
//!
//! **Windows** uses Assigned Access (the `MDM_AssignedAccess` WMI bridge, Pro, Enterprise and
//! Education): one app (`KioskModeApp`, a Store app or, from Windows 11 24H2, a desktop program)
//! or several (`AllAppsList` with a restricted Start menu and taskbar). With `autologon` Windows
//! itself creates and signs in its kiosk account (`AutoLogonAccount`), so no password exists for
//! anyone to know or for MyDM to store. Without it the kiosk applies to the members of the local
//! group `MyDM Kiosk Users`, which the agent fills with the accounts its user sign-in made
//! (administrators keep the normal desktop). Assigned Access blocks the shell, Task Manager in the
//! kiosk session, the Run box and other apps by itself; `removable_storage` is applied machine-wide
//! only for dedicated (automatic sign-in) kiosks.
//!
//! **Linux** runs the app in the `cage` Wayland kiosk compositor as the account's only session
//! (`/usr/share/wayland-sessions/mydm-kiosk.desktop`, chosen for the account through
//! AccountsService), restarted when it closes; `cage` doesn't allow switching to text consoles.
//! Automatic sign-in through GDM or LightDM; removable media refused by a polkit rule; SysRq off.
//! Several apps on Linux need the MyDM launcher, which isn't in this agent version yet: such a
//! setting reports `failed` and changes nothing.
//!
//! Dropping the setting undoes everything: Assigned Access cleared, the group, session file,
//! polkit rule and automatic sign-in removed, the Linux kiosk account removed (it holds nothing).

use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::Path;

pub struct WindowsKiosk;
pub struct LinuxKiosk;

/// Local group whose members get the kiosk on Windows when it isn't a dedicated kiosk.
pub const KIOSK_GROUP: &str = "MyDM Kiosk Users";
const SESSION_FILE: &str = "/usr/share/wayland-sessions/mydm-kiosk.desktop";
const SESSION_SCRIPT: &str = "/usr/local/lib/mydm/kiosk-session";
const POLKIT_RULE: &str = "/etc/polkit-1/rules.d/90-mydm-kiosk.rules";
const SYSCTL_FILE: &str = "/etc/sysctl.d/90-mydm-kiosk.conf";
const LIGHTDM_FILE: &str = "/etc/lightdm/lightdm.conf.d/90-mydm-kiosk.conf";
/// The offline unlock console on tty6 (`mdm-agent kiosk-unlock`) and the logind drop-in that
/// keeps every other text console from starting a login prompt.
const UNLOCK_UNIT: &str = "/etc/systemd/system/mydm-kiosk-unlock.service";
const LOGIND_FILE: &str = "/etc/systemd/logind.conf.d/90-mydm-kiosk.conf";

fn unlock_unit() -> String {
    let exe = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|p| p.starts_with('/') && !p.contains(char::is_whitespace))
        .unwrap_or_else(|| crate::names::BIN.into());
    format!(
        "# MyDM kiosk offline unlock console (managed by the MyDM agent; do not edit)
[Unit]
Description=MyDM kiosk offline unlock console

[Service]
ExecStart={exe} kiosk-unlock
StandardInput=tty
StandardOutput=tty
TTYPath=/dev/tty6
TTYReset=yes
TTYVHangup=yes
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
"
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn account_name(v: &Value) -> String {
    v.pointer("/account/name")
        .and_then(Value::as_str)
        .filter(|n| mdm_core::user_signin::valid_account_name(n) || *n == "kiosk")
        .unwrap_or("kiosk")
        .to_string()
}

/// Apps whose package isn't installed yet (the names), so the kiosk waits.
fn missing_packages(sys: &dyn Sys, v: &Value) -> Vec<String> {
    let mut out = vec![];
    for app in v["apps"].as_array().into_iter().flatten() {
        let pkg = &app["package"];
        if !pkg.is_object() {
            continue;
        }
        let mut value = pkg.clone();
        value["name"] = app["name"].clone();
        value["action"] = json!("install");
        let r = super::applications::Applications.apply(sys, "kiosk", &value, None);
        if !matches!(
            r.state,
            mdm_core::policy::SettingState::Compliant | mdm_core::policy::SettingState::Applied
        ) {
            out.push(app["name"].as_str().unwrap_or("?").to_string());
        }
    }
    out
}

fn pending(detail: String, record: Option<Value>) -> Applied {
    Applied {
        state: mdm_core::policy::SettingState::Pending,
        detail: Some(detail),
        record,
    }
}

// ---------------- Windows ----------------

const EDGE: &str = "%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe";

/// The program and arguments an app starts with on Windows.
fn win_program(app: &Value) -> Option<(String, String)> {
    match app["kind"].as_str()? {
        "desktop" => Some((app["path"].as_str()?.to_string(), args(app))),
        "edge" => {
            let kind = match app["edge_mode"].as_str() {
                Some("public_browsing") => "public-browsing",
                _ => "fullscreen",
            };
            Some((
                EDGE.to_string(),
                format!(
                    "--kiosk {} --edge-kiosk-type={kind} --no-first-run",
                    app["url"].as_str()?
                ),
            ))
        }
        _ => None,
    }
}

fn args(app: &Value) -> String {
    app["args"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|a| {
            if a.contains(' ') {
                format!("\"{a}\"")
            } else {
                a.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The Assigned Access configuration (schema 2017 with the rs5, v3 and v4 extensions).
pub fn assigned_access_xml(v: &Value) -> Result<String, String> {
    let apps: Vec<&Value> = v["apps"].as_array().into_iter().flatten().collect();
    let first = apps.first().ok_or("no apps")?;
    let single = v["mode"].as_str() != Some("multi_app");
    let profile_id = "{5B4F8C2A-1D3E-4A6B-9C7D-8E0F1A2B3C4D}";
    let mut profile = String::new();
    if single {
        match first["kind"].as_str() {
            Some("store") => {
                let aumid = first["aumid"]
                    .as_str()
                    .ok_or("a Store app needs its app user model ID")?;
                profile.push_str(&format!(
                    "<KioskModeApp AppUserModelId=\"{}\"/>",
                    xml_escape(aumid)
                ));
            }
            _ => {
                let (path, a) =
                    win_program(first).ok_or("the app needs a program path or a website")?;
                profile.push_str(&format!(
                    "<KioskModeApp v4:ClassicAppPath=\"{}\" v4:ClassicAppArguments=\"{}\"/>",
                    xml_escape(&path),
                    xml_escape(&a)
                ));
            }
        }
    } else {
        profile.push_str("<AllAppsList><AllowedApps>");
        for app in &apps {
            match app["kind"].as_str() {
                Some("store") => {
                    let aumid = app["aumid"]
                        .as_str()
                        .ok_or("a Store app needs its app user model ID")?;
                    profile.push_str(&format!("<App AppUserModelId=\"{}\"/>", xml_escape(aumid)));
                }
                _ => {
                    let (path, _) =
                        win_program(app).ok_or("an app needs a program path or a website")?;
                    profile.push_str(&format!("<App DesktopAppPath=\"{}\"/>", xml_escape(&path)));
                }
            }
        }
        profile.push_str("</AllowedApps></AllAppsList>");
        // A restricted Start menu with the listed apps pinned, and the taskbar shown.
        profile.push_str("<v5:StartPins><![CDATA[{\"pinnedList\":[");
        let pins: Vec<String> = apps
            .iter()
            .map(|a| match a["kind"].as_str() {
                Some("store") => format!(
                    "{{\"packagedAppId\":\"{}\"}}",
                    a["aumid"].as_str().unwrap_or_default()
                ),
                _ => format!(
                    "{{\"desktopAppLink\":\"%ALLUSERSPROFILE%\\\\Microsoft\\\\Windows\\\\Start Menu\\\\Programs\\\\MyDM Kiosk\\\\{}.lnk\"}}",
                    a["name"].as_str().unwrap_or("app").replace(['"', '\\', '/'], "")
                ),
            })
            .collect();
        profile.push_str(&pins.join(","));
        profile.push_str("]}]]></v5:StartPins><Taskbar ShowTaskbar=\"true\"/>");
    }
    let config = if v["applies_to"].as_str() == Some("signed_in_users") {
        format!("<Config><UserGroup Type=\"LocalGroup\" Name=\"{KIOSK_GROUP}\"/><DefaultProfile Id=\"{profile_id}\"/></Config>")
    } else if v["autologon"].as_bool() == Some(true) {
        let display = v
            .pointer("/account/display_name")
            .and_then(Value::as_str)
            .unwrap_or("Kiosk");
        format!(
            "<Config><AutoLogonAccount rs5:DisplayName=\"{}\"/><DefaultProfile Id=\"{profile_id}\"/></Config>",
            xml_escape(display)
        )
    } else {
        format!(
            "<Config><Account>{}</Account><DefaultProfile Id=\"{profile_id}\"/></Config>",
            xml_escape(&account_name(v))
        )
    };
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<AssignedAccessConfiguration xmlns=\"http://schemas.microsoft.com/AssignedAccess/2017/config\" \
xmlns:rs5=\"http://schemas.microsoft.com/AssignedAccess/201810/config\" \
xmlns:v3=\"http://schemas.microsoft.com/AssignedAccess/2020/config\" \
xmlns:v4=\"http://schemas.microsoft.com/AssignedAccess/2021/config\" \
xmlns:v5=\"http://schemas.microsoft.com/AssignedAccess/2022/config\">\
<Profiles><Profile Id=\"{profile_id}\">{profile}</Profile></Profiles><Configs>{config}</Configs>\
</AssignedAccessConfiguration>"
    ))
}

/// Set (or with `None`, clear) the Assigned Access configuration through the MDM WMI bridge. The
/// XML reaches PowerShell on standard input, never on the command line.
/// Whether Windows holds an Assigned Access configuration now.
fn win_assigned_access_present(sys: &dyn Sys) -> bool {
    sys.run(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[string]::IsNullOrEmpty((Get-CimInstance -Namespace 'root\\cimv2\\mdm\\dmmap' -ClassName MDM_AssignedAccess).Configuration)",
        ],
    )
    .is_ok_and(|o| o.ok() && o.stdout.trim().eq_ignore_ascii_case("false"))
}

fn win_set_assigned_access(sys: &dyn Sys, xml: Option<&str>) -> Result<(), String> {
    // Windows drops the bridge's instance once the configuration is cleared, so a later set
    // creates it again.
    let script = "$x = [Console]::In.ReadToEnd(); $ns = 'root\\cimv2\\mdm\\dmmap'; \
        $o = Get-CimInstance -Namespace $ns -ClassName MDM_AssignedAccess; \
        if ($x.Trim() -eq '') { if ($o) { $o.Configuration = $null; Set-CimInstance -CimInstance $o } } \
        else { $c = [System.Net.WebUtility]::HtmlEncode($x); \
          if ($o) { $o.Configuration = $c; Set-CimInstance -CimInstance $o } \
          else { New-CimInstance -Namespace $ns -ClassName MDM_AssignedAccess -Property @{ParentID='./Vendor/MSFT'; InstanceID='AssignedAccess'; Configuration=$c} | Out-Null } }";
    let o = sys
        .run_input(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", script],
            xml.unwrap_or("").as_bytes(),
        )
        .map_err(|e| format!("Assigned Access: {e}"))?;
    if !o.ok() {
        return Err(format!("Assigned Access ({}): {}", o.code, o.text()));
    }
    Ok(())
}

fn win_group(sys: &dyn Sys, members: &[String]) -> Result<(), String> {
    let list = members
        .iter()
        .filter(|m| mdm_core::user_signin::valid_account_name(m))
        .map(|m| format!("'{m}'"))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "if (-not (Get-LocalGroup -Name '{KIOSK_GROUP}' -ErrorAction SilentlyContinue)) {{ New-LocalGroup -Name '{KIOSK_GROUP}' -Description 'Get the MyDM kiosk at sign-in' | Out-Null }}; \
         foreach ($m in @({list})) {{ Add-LocalGroupMember -Group '{KIOSK_GROUP}' -Member $m -ErrorAction SilentlyContinue }}"
    );
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        )
        .map_err(|e| format!("kiosk group: {e}"))?;
    if !o.ok() {
        return Err(format!("kiosk group: {}", o.text()));
    }
    Ok(())
}

/// The Admin unlock tile's COM class in `mdm-credprov.dll`, the same as
/// `mdm_credprov::UNLOCK_CLSID`: on the sign-in screen while offline exit is on.
pub const UNLOCK_PROVIDER_CLSID: &str = "{3E9D2A71-5C84-4B0F-8E16-A2D74C9B05E8}";

fn unlock_keys() -> [String; 2] {
    [
        format!("HKLM\\SOFTWARE\\Classes\\CLSID\\{UNLOCK_PROVIDER_CLSID}"),
        format!(
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\{UNLOCK_PROVIDER_CLSID}"
        ),
    ]
}

pub(crate) fn win_unlock_tile(sys: &dyn Sys, on: bool) -> Result<bool, String> {
    use crate::sys::RegValue;
    let [class, provider] = unlock_keys();
    if !on {
        for key in [&provider, &class] {
            if sys.reg_key_exists(key).unwrap_or(true) {
                let _ = sys.run("reg.exe", &["delete", key, "/f"]);
            }
        }
        return Ok(false);
    }
    let dll = crate::admin_access::provider_dll();
    if !sys.exists(Path::new(&dll)) {
        return Err(format!(
            "{dll} isn't installed; update the MyDM agent package"
        ));
    }
    let want = [
        (
            class.clone(),
            "",
            RegValue::String("MyDM kiosk unlock".into()),
        ),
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
        (provider, "", RegValue::String("MyDM kiosk unlock".into())),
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

const REMOVABLE_KEY: &str = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices";

impl Plugin for WindowsKiosk {
    fn name(&self) -> &'static str {
        "windows.kiosk"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        crate::winver::needs_windows_10(sys)
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, v: &Value, prev: Option<&Value>) -> Applied {
        if let Some(until) = crate::kiosk_unlock::suspended_until(&crate::state::default_dir()) {
            // Paused by an offline unlock code: kiosk off until then, back by itself afterwards.
            if let Some(p) = prev.filter(|p| !p["xml_sha256"].is_null()) {
                let mut keep = p.clone();
                keep["pausing"] = json!(true);
                if let Err(e) = self.remove(sys, &keep) {
                    return Applied::failed(e, prev.cloned());
                }
            }
            return pending(
                format!("kiosk paused by an offline unlock code until {until}"),
                Some(
                    json!({"xml_sha256": null, "group": false, "removable": false, "unlock_tile": true}),
                ),
            );
        }
        let missing = missing_packages(sys, v);
        if !missing.is_empty() {
            return pending(
                format!(
                    "waiting for the kiosk apps to install: {}",
                    missing.join(", ")
                ),
                prev.cloned(),
            );
        }
        let xml = match assigned_access_xml(v) {
            Ok(x) => x,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let digest = mdm_core::secrets::sha256_hex(xml.as_bytes());
        let mut record = json!({"xml_sha256": digest, "group": false, "removable": false});
        if v["applies_to"].as_str() == Some("signed_in_users") {
            let state_dir = crate::state::default_dir();
            let members: Vec<String> = crate::signin::load_accounts(&state_dir)
                .into_iter()
                .filter(|a| a.account_type != mdm_core::user_signin::AccountType::Administrator)
                .map(|a| a.account)
                .collect();
            if let Err(e) = win_group(sys, &members) {
                return Applied::failed(e, prev.cloned());
            }
            record["group"] = json!(true);
        }
        let dedicated = v["applies_to"].as_str() != Some("signed_in_users")
            && v["autologon"].as_bool() == Some(true);
        let want_removable = dedicated
            && v.pointer("/restrictions/removable_storage")
                .and_then(Value::as_bool)
                != Some(false);
        if want_removable {
            let _ = sys.reg_set(REMOVABLE_KEY, "Deny_All", &crate::sys::RegValue::Dword(1));
            record["removable"] = json!(true);
        } else if prev.and_then(|p| p["removable"].as_bool()) == Some(true) {
            let _ = sys.reg_delete(REMOVABLE_KEY, "Deny_All");
        }
        let offline_exit = v["offline_exit_minutes"].as_i64().unwrap_or(30) > 0;
        let tile_changed = match win_unlock_tile(sys, offline_exit) {
            Ok(c) => c,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        record["unlock_tile"] = json!(offline_exit);
        // Compare with what Windows holds, not only with the record: Assigned Access cleared by
        // hand (or by a pause the record missed) is put back.
        let needed = prev.and_then(|p| p["xml_sha256"].as_str()) != Some(digest.as_str())
            || !win_assigned_access_present(sys);
        let changed = tile_changed || needed;
        if needed {
            if let Err(e) = win_set_assigned_access(sys, Some(&xml)) {
                return Applied::failed(e, prev.cloned());
            }
        }
        Applied::ok(changed, Some(record))
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        win_set_assigned_access(sys, None)?;
        // A pause keeps the unlock tile (the kiosk comes back); dropping the setting removes it.
        if record["pausing"].as_bool() != Some(true) {
            let _ = win_unlock_tile(sys, false);
        }
        if record["removable"].as_bool() == Some(true) {
            let _ = sys.reg_delete(REMOVABLE_KEY, "Deny_All");
        }
        if record["group"].as_bool() == Some(true) {
            let _ = sys.run(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!(
                        "Remove-LocalGroup -Name '{KIOSK_GROUP}' -ErrorAction SilentlyContinue"
                    ),
                ],
            );
        }
        Ok(())
    }
}

// ---------------- Linux ----------------

/// POSIX shell quoting.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The session script: the app in `cage`, started again when it closes.
pub fn session_script(v: &Value) -> Result<String, String> {
    let app = v["apps"].get(0).ok_or("no apps")?;
    let cmd = if let Some(p) = app["path"].as_str() {
        let mut parts = vec![sh_quote(p)];
        for a in app["args"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            parts.push(sh_quote(a));
        }
        parts.join(" ")
    } else if let Some(d) = app["desktop_entry"].as_str() {
        format!("gtk-launch {}", sh_quote(d.trim_end_matches(".desktop")))
    } else {
        return Err("the app needs a program path or a desktop entry".into());
    };
    let restart = v["restart_app"].as_bool() != Some(false);
    let body = if restart {
        format!("while true; do {cmd}; sleep 1; done")
    } else {
        cmd
    };
    Ok(format!(
        "#!/bin/sh\n# MyDM kiosk session (managed by the MyDM agent; do not edit)\nexec cage -s -- /bin/sh -c {}\n",
        sh_quote(&body)
    ))
}

fn accounts_service(name: &str) -> String {
    format!("/var/lib/AccountsService/users/{name}")
}

fn gdm_conf(sys: &dyn Sys) -> Option<&'static str> {
    ["/etc/gdm3/custom.conf", "/etc/gdm/custom.conf"]
        .into_iter()
        .find(|p| sys.exists(Path::new(p)))
}

/// `custom.conf` with automatic sign-in for `user` (or without ours when `None`), keeping
/// everything else.
pub fn gdm_with_autologin(text: &str, user: Option<&str>) -> String {
    let mut out: Vec<String> = vec![];
    let mut in_daemon = false;
    let mut placed = false;
    for l in text.lines() {
        let t = l.trim();
        if t.starts_with('[') {
            if in_daemon && !placed {
                if let Some(u) = user {
                    out.push(format!("AutomaticLoginEnable=true\nAutomaticLogin={u}"));
                }
                placed = true;
            }
            in_daemon = t == "[daemon]";
            out.push(l.to_string());
            continue;
        }
        if in_daemon && (t.starts_with("AutomaticLoginEnable") || t.starts_with("AutomaticLogin")) {
            continue;
        }
        out.push(l.to_string());
    }
    if in_daemon && !placed {
        if let Some(u) = user {
            out.push(format!("AutomaticLoginEnable=true\nAutomaticLogin={u}"));
        }
        placed = true;
    }
    if !placed {
        if let Some(u) = user {
            out.push(format!(
                "[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin={u}"
            ));
        }
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

fn write_if(sys: &dyn Sys, path: &str, text: &str, mode: u32) -> Result<bool, String> {
    if sys.read_string(Path::new(path)).ok().flatten().as_deref() == Some(text) {
        return Ok(false);
    }
    sys.write(Path::new(path), text.as_bytes(), mode)
        .map_err(|e| format!("writing {path}: {e}"))?;
    Ok(true)
}

impl Plugin for LinuxKiosk {
    fn name(&self) -> &'static str {
        "linux.kiosk"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, v: &Value, prev: Option<&Value>) -> Applied {
        if let Some(until) = crate::kiosk_unlock::suspended_until(&crate::state::default_dir()) {
            // Paused by an offline unlock code: session, automatic sign-in and rules off; the
            // kiosk account stays, so the record does too.
            if let Some(p) = prev {
                let mut keep = p.clone();
                keep["created"] = json!(false);
                keep["pausing"] = json!(true);
                if let Err(e) = self.remove(sys, &keep) {
                    return Applied::failed(e, prev.cloned());
                }
            }
            return pending(
                format!("kiosk paused by an offline unlock code until {until}"),
                prev.cloned(),
            );
        }
        if v["mode"].as_str() == Some("multi_app") {
            return Applied::failed(
                "several apps on Linux need the MyDM kiosk launcher, which this agent version doesn't include yet; use one app",
                prev.cloned(),
            );
        }
        let missing = missing_packages(sys, v);
        if !missing.is_empty() {
            return pending(
                format!(
                    "waiting for the kiosk apps to install: {}",
                    missing.join(", ")
                ),
                prev.cloned(),
            );
        }
        if !sys
            .run("sh", &["-c", "command -v cage"])
            .is_ok_and(|o| o.ok())
        {
            let installed = sys
                .run("apt-get", &["install", "-y", "cage"])
                .is_ok_and(|o| o.ok())
                || sys
                    .run("dnf", &["install", "-y", "cage"])
                    .is_ok_and(|o| o.ok());
            if !installed {
                return Applied::failed(
                    "the cage kiosk compositor isn't installed and couldn't be installed from the device's repositories",
                    prev.cloned(),
                );
            }
        }
        let script = match session_script(v) {
            Ok(s) => s,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let mut changed = false;
        let mut created = prev.and_then(|p| p["created"].as_bool()).unwrap_or(false);
        let mut users: Vec<String> = vec![];
        let r = (|| -> Result<(), String> {
            changed |= write_if(sys, SESSION_SCRIPT, &script, 0o755)?;
            changed |= write_if(
                sys,
                SESSION_FILE,
                &format!("[Desktop Entry]\nName=MyDM Kiosk\nComment=Managed by MyDM\nExec={SESSION_SCRIPT}\nType=Application\n"),
                0o644,
            )?;
            if v["applies_to"].as_str() == Some("signed_in_users") {
                users = crate::signin::load_accounts(&crate::state::default_dir())
                    .into_iter()
                    .filter(|a| a.account_type != mdm_core::user_signin::AccountType::Administrator)
                    .map(|a| a.account)
                    .collect();
            } else {
                let name = account_name(v);
                if !sys.run("id", &["-u", &name]).is_ok_and(|o| o.ok()) {
                    let o = sys
                        .run(
                            "useradd",
                            &["-m", "-s", "/bin/bash", "-c", "Kiosk,,,,MyDM", &name],
                        )
                        .map_err(|e| e.to_string())?;
                    if !o.ok() {
                        return Err(format!("useradd: {}", o.text()));
                    }
                    // No password: the account is only signed in automatically.
                    let _ = sys.run("passwd", &["-l", &name]);
                    created = true;
                    changed = true;
                } else if !created {
                    return Err(format!(
                        "an account named `{name}` already exists and wasn't made by MyDM"
                    ));
                }
                users.push(name);
            }
            for u in &users {
                changed |= write_if(
                    sys,
                    &accounts_service(u),
                    "[User]\nSession=mydm-kiosk\nXSession=\nSystemAccount=false\n",
                    0o600,
                )?;
            }
            let restr = &v["restrictions"];
            let on = |k: &str| restr[k].as_bool() != Some(false);
            if on("removable_media") && !users.is_empty() {
                let list = users
                    .iter()
                    .map(|u| format!("\"{u}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                changed |= write_if(
                    sys,
                    POLKIT_RULE,
                    &format!(
                        "// MyDM kiosk (managed by the MyDM agent; do not edit)\npolkit.addRule(function(action, subject) {{\n  if (action.id.indexOf(\"org.freedesktop.udisks2.\") == 0 && [{list}].indexOf(subject.user) >= 0) {{\n    return polkit.Result.NO;\n  }}\n}});\n"
                    ),
                    0o644,
                )?;
            }
            // Offline exit: the unlock console on tty6; cage (-s) may switch there, and no other
            // text console has a login prompt.
            if v["offline_exit_minutes"].as_i64().unwrap_or(30) > 0 {
                let unit = write_if(sys, UNLOCK_UNIT, &unlock_unit(), 0o644)?;
                changed |= write_if(
                    sys,
                    LOGIND_FILE,
                    "[Login]
NAutoVTs=0
ReserveVT=0
",
                    0o644,
                )?;
                if unit {
                    let _ = sys.run("systemctl", &["daemon-reload"]);
                    let _ = sys.run(
                        "systemctl",
                        &["enable", "--now", "mydm-kiosk-unlock.service"],
                    );
                    changed = true;
                }
            } else if sys.exists(Path::new(UNLOCK_UNIT)) {
                let _ = sys.run(
                    "systemctl",
                    &["disable", "--now", "mydm-kiosk-unlock.service"],
                );
                let _ = sys.remove(Path::new(UNLOCK_UNIT));
                let _ = sys.remove(Path::new(LOGIND_FILE));
                changed = true;
            }
            if on("magic_sysrq") && write_if(sys, SYSCTL_FILE, "kernel.sysrq = 0\n", 0o644)? {
                let _ = sys.run("sysctl", &["-p", SYSCTL_FILE]);
                changed = true;
            }
            let auto = v["applies_to"].as_str() != Some("signed_in_users")
                && v["autologon"].as_bool() == Some(true);
            let user = users.first().cloned();
            if let Some(conf) = gdm_conf(sys) {
                let text = sys
                    .read_string(Path::new(conf))
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let want = gdm_with_autologin(&text, if auto { user.as_deref() } else { None });
                changed |= write_if(sys, conf, &want, 0o644)?;
            }
            if sys.exists(Path::new("/etc/lightdm/lightdm.conf"))
                || sys.exists(Path::new("/usr/sbin/lightdm"))
            {
                if auto {
                    changed |= write_if(
                        sys,
                        LIGHTDM_FILE,
                        &format!(
                            "[Seat:*]\nautologin-user={}\nautologin-session=mydm-kiosk\n",
                            user.unwrap_or_default()
                        ),
                        0o644,
                    )?;
                } else {
                    let _ = sys.remove(Path::new(LIGHTDM_FILE));
                }
            }
            Ok(())
        })();
        let record = json!({"created": created, "account": account_name(v), "users": users});
        match r {
            Ok(()) => Applied::ok(changed, Some(record)),
            Err(e) => Applied::failed(e, Some(record)),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        // A pause (offline exit) keeps the unlock console, so IT can tell when the kiosk is back.
        let pausing =
            record["created"].as_bool() == Some(false) && record["pausing"].as_bool() == Some(true);
        if sys.exists(Path::new(UNLOCK_UNIT)) && !pausing {
            let _ = sys.run(
                "systemctl",
                &["disable", "--now", "mydm-kiosk-unlock.service"],
            );
            let _ = sys.remove(Path::new(UNLOCK_UNIT));
            let _ = sys.remove(Path::new(LOGIND_FILE));
        }
        for p in [
            SESSION_FILE,
            SESSION_SCRIPT,
            POLKIT_RULE,
            SYSCTL_FILE,
            LIGHTDM_FILE,
        ] {
            let _ = sys.remove(Path::new(p));
        }
        let _ = sys.run("sysctl", &["--system"]);
        if let Some(conf) = gdm_conf(sys) {
            let text = sys
                .read_string(Path::new(conf))
                .ok()
                .flatten()
                .unwrap_or_default();
            let want = gdm_with_autologin(&text, None);
            if want != text {
                sys.write(Path::new(conf), want.as_bytes(), 0o644)
                    .map_err(|e| e.to_string())?;
            }
        }
        for u in record["users"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let _ = sys.remove(Path::new(&accounts_service(u)));
        }
        if record["created"].as_bool() == Some(true) {
            let name = record["account"].as_str().unwrap_or("kiosk");
            if name == "kiosk" || mdm_core::user_signin::valid_account_name(name) {
                let _ = sys.run("userdel", &["-r", name]);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn edge_single_app_with_autologon() {
        let v = json!({"mode": "single_app", "applies_to": "kiosk_account", "autologon": true,
            "apps": [{"name": "Site", "kind": "edge", "url": "https://shop.example/a?b=1&c=2"}]});
        let x = assigned_access_xml(&v).unwrap();
        assert!(x.contains("v4:ClassicAppPath=\"%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe\""), "{x}");
        assert!(
            x.contains("--kiosk https://shop.example/a?b=1&amp;c=2 --edge-kiosk-type=fullscreen")
        );
        assert!(x.contains("<AutoLogonAccount rs5:DisplayName=\"Kiosk\"/>"));
    }

    #[test]
    fn multi_app_for_signed_in_users() {
        let v = json!({"mode": "multi_app", "applies_to": "signed_in_users",
            "apps": [{"name": "Calc", "kind": "store", "aumid": "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"},
                     {"name": "Shop", "kind": "desktop", "path": "C:\\Shop\\shop.exe"}]});
        let x = assigned_access_xml(&v).unwrap();
        assert!(
            x.contains("<App AppUserModelId=\"Microsoft.WindowsCalculator_8wekyb3d8bbwe!App\"/>")
        );
        assert!(x.contains("<App DesktopAppPath=\"C:\\Shop\\shop.exe\"/>"));
        assert!(x.contains(&format!(
            "<UserGroup Type=\"LocalGroup\" Name=\"{KIOSK_GROUP}\"/>"
        )));
    }

    #[test]
    fn linux_session_quotes_arguments() {
        let v = json!({"mode": "single_app", "apps": [{"name": "Site", "path": "/usr/bin/firefox",
            "args": ["--kiosk", "https://x.example/it's"]}]});
        let s = session_script(&v).unwrap();
        assert!(s.contains("exec cage -s -- /bin/sh -c"));
        assert!(s.contains("while true"));
        assert!(!s.contains("it's;"), "{s}");
    }

    #[test]
    fn gdm_autologin_round_trip() {
        let base = "# GDM\n[daemon]\nWaylandEnable=true\n\n[security]\n";
        let on = gdm_with_autologin(base, Some("kiosk"));
        assert!(on.contains("[daemon]\nWaylandEnable=true\n\nAutomaticLoginEnable=true\nAutomaticLogin=kiosk\n[security]"), "{on}");
        let off = gdm_with_autologin(&on, None);
        assert_eq!(off, base);
    }

    #[test]
    fn linux_kiosk_account_and_session() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("id -u kiosk", 1, "");
        sys.put("/etc/gdm3/custom.conf", "[daemon]\n");
        let v = json!({"mode": "single_app", "applies_to": "kiosk_account", "autologon": true,
            "apps": [{"name": "Site", "path": "/usr/bin/firefox", "args": ["--kiosk", "https://x.example"]}]});
        let a = LinuxKiosk.apply(&sys, "k", &v, None);
        assert_eq!(
            a.state,
            mdm_core::policy::SettingState::Applied,
            "{:?}",
            a.detail
        );
        assert!(sys.ran().iter().any(|r| r.starts_with("useradd")));
        assert!(sys.file(SESSION_FILE).is_some());
        assert!(sys
            .file("/var/lib/AccountsService/users/kiosk")
            .unwrap()
            .contains("Session=mydm-kiosk"));
        assert!(sys
            .file("/etc/gdm3/custom.conf")
            .unwrap()
            .contains("AutomaticLogin=kiosk"));
        LinuxKiosk.remove(&sys, a.record.as_ref().unwrap()).unwrap();
        assert!(!sys
            .file("/etc/gdm3/custom.conf")
            .unwrap()
            .contains("AutomaticLogin"));
        assert!(sys.ran().iter().any(|r| r == "userdel -r kiosk"));
    }

    #[test]
    fn linux_multi_app_is_refused_for_now() {
        let sys = FakeSys::new(Platform::Linux);
        let v = json!({"mode": "multi_app", "apps": [{"name": "A", "path": "/usr/bin/a"}]});
        assert_eq!(
            LinuxKiosk.apply(&sys, "k", &v, None).state,
            mdm_core::policy::SettingState::Failed
        );
    }
}
