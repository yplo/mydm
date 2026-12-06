// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.screen_lock@1`: lock after the session is idle.
//!
//! Windows: the machine inactivity limit (`InactivityTimeoutSecs`), the value found first kept for
//! undo. Linux: GNOME settings in a system dconf database with locks, so users can't change them;
//! a device without dconf (no GNOME) reports unsupported.

use super::conf;
use super::{Applied, Plugin};
use crate::sys::{RegValue, Sys};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::Path;

pub struct ScreenLock;

const WIN_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const WIN_NAME: &str = "InactivityTimeoutSecs";
const PROFILE: &str = "/etc/dconf/profile/user";
const DB: &str = "/etc/dconf/db/local.d/90-mydm-screen-lock";
const LOCKS: &str = "/etc/dconf/db/local.d/locks/90-mydm-screen-lock";

impl Plugin for ScreenLock {
    fn name(&self) -> &'static str {
        "desktop.screen_lock"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let secs = value
            .get("idle_lock_secs")
            .and_then(Value::as_u64)
            .unwrap_or(900)
            .clamp(60, 7200);
        if sys.platform() == Platform::Windows {
            return windows(sys, secs as u32, prev);
        }
        linux(sys, secs, prev)
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if sys.platform() == Platform::Windows {
            let before: Option<RegValue> = serde_json::from_value(record["before"].clone())
                .ok()
                .flatten();
            return match before {
                Some(v) => sys.reg_set(WIN_KEY, WIN_NAME, &v),
                None => sys.reg_delete(WIN_KEY, WIN_NAME),
            }
            .map_err(|e| e.to_string());
        }
        for f in [DB, LOCKS] {
            sys.remove(Path::new(f)).map_err(|e| e.to_string())?;
        }
        if record["profile"] == "created" {
            sys.remove(Path::new(PROFILE)).map_err(|e| e.to_string())?;
        } else if record["profile"] == "edited" {
            conf::remove_keys(sys, PROFILE).map_err(|e| e.to_string())?;
        }
        let _ = sys.run("dconf", &["update"]);
        Ok(())
    }
}

fn windows(sys: &dyn Sys, secs: u32, prev: Option<&Value>) -> Applied {
    let cur = match sys.reg_get(WIN_KEY, WIN_NAME) {
        Ok(c) => c,
        Err(e) => return Applied::failed(e.to_string(), prev.cloned()),
    };
    let before = match prev {
        Some(p) => p["before"].clone(),
        None => serde_json::to_value(&cur).unwrap_or(Value::Null),
    };
    let record = Some(json!({"before": before}));
    if cur == Some(RegValue::Dword(secs)) {
        return Applied::ok(false, record);
    }
    match sys.reg_set(WIN_KEY, WIN_NAME, &RegValue::Dword(secs)) {
        Ok(()) => {
            let mut a = Applied::ok(true, record);
            a.detail = Some("takes effect at the next restart".into());
            a
        }
        Err(e) => Applied::failed(e.to_string(), record),
    }
}

fn linux(sys: &dyn Sys, secs: u64, prev: Option<&Value>) -> Applied {
    // Without dconf there is no GNOME session to lock.
    if let Err(e) = sys.run("dconf", &["help"]) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Applied {
                state: SettingState::Unsupported,
                detail: Some("no GNOME (dconf) on this device".into()),
                record: prev.cloned(),
            };
        }
    }
    let mut changed = false;
    let db = format!(
        "# Managed by the MyDM agent (desktop.screen_lock@1)\n[org/gnome/desktop/session]\nidle-delay=uint32 {secs}\n\n[org/gnome/desktop/screensaver]\nlock-enabled=true\nlock-delay=uint32 0\n"
    );
    let locks = "/org/gnome/desktop/session/idle-delay\n/org/gnome/desktop/screensaver/lock-enabled\n/org/gnome/desktop/screensaver/lock-delay\n";
    // The user profile must read the system database.
    let profile_state = prev
        .and_then(|p| p["profile"].as_str())
        .unwrap_or("kept")
        .to_string();
    let profile = match sys.read_string(Path::new(PROFILE)) {
        Ok(p) => p,
        Err(e) => return Applied::failed(e.to_string(), prev.cloned()),
    };
    let profile_state = match profile {
        None => {
            if let Err(e) = sys.write(
                Path::new(PROFILE),
                b"user-db:user\nsystem-db:local\n",
                0o644,
            ) {
                return Applied::failed(e.to_string(), prev.cloned());
            }
            changed = true;
            "created".to_string()
        }
        Some(p) if !p.lines().any(|l| l.trim() == "system-db:local") => {
            if let Err(e) = conf::apply_keys(
                sys,
                PROFILE,
                &[("system-db:local".into(), String::new())],
                "",
            ) {
                return Applied::failed(e.to_string(), prev.cloned());
            }
            changed = true;
            "edited".to_string()
        }
        Some(_) => profile_state,
    };
    let record = Some(json!({"profile": profile_state}));
    for (path, content) in [(DB, db.as_str()), (LOCKS, locks)] {
        match conf::apply_file(sys, path, content, 0o644) {
            Ok(c) => changed |= c,
            Err(e) => return Applied::failed(e.to_string(), record),
        }
    }
    if changed {
        match sys.run("dconf", &["update"]) {
            Ok(o) if o.ok() => {}
            Ok(o) => return Applied::failed(format!("dconf update failed: {}", o.text()), record),
            Err(e) => return Applied::failed(format!("dconf update: {e}"), record),
        }
    }
    Applied::ok(changed, record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn windows_sets_and_restores() {
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(WIN_KEY, WIN_NAME, &RegValue::Dword(1800))
            .unwrap();
        let a = ScreenLock.apply(&sys, "default", &json!({"idle_lock_secs": 300}), None);
        assert_eq!(a.state, SettingState::Applied);
        assert_eq!(
            sys.reg_get(WIN_KEY, WIN_NAME).unwrap(),
            Some(RegValue::Dword(300))
        );
        let rec = a.record.unwrap();
        assert_eq!(
            ScreenLock
                .apply(&sys, "default", &json!({"idle_lock_secs": 300}), Some(&rec))
                .state,
            SettingState::Compliant
        );
        ScreenLock.remove(&sys, &rec).unwrap();
        assert_eq!(
            sys.reg_get(WIN_KEY, WIN_NAME).unwrap(),
            Some(RegValue::Dword(1800))
        );
    }

    #[test]
    fn linux_dconf_and_profile() {
        let sys = FakeSys::new(Platform::Linux);
        let a = ScreenLock.apply(&sys, "default", &json!({"idle_lock_secs": 600}), None);
        assert_eq!(a.state, SettingState::Applied);
        assert!(sys.file(DB).unwrap().contains("idle-delay=uint32 600"));
        assert_eq!(
            sys.file(PROFILE).unwrap(),
            "user-db:user\nsystem-db:local\n"
        );
        assert!(sys.ran().contains(&"dconf update".to_string()));
        let rec = a.record.unwrap();
        assert_eq!(rec["profile"], "created");
        assert_eq!(
            ScreenLock
                .apply(&sys, "default", &json!({"idle_lock_secs": 600}), Some(&rec))
                .state,
            SettingState::Compliant
        );
        ScreenLock.remove(&sys, &rec).unwrap();
        assert!(sys.file(DB).is_none() && sys.file(LOCKS).is_none() && sys.file(PROFILE).is_none());
    }
}
