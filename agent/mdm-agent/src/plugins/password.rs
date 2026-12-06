// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.password@1`: local account password and lockout rules.
//!
//! Windows: the local security policy through `secedit` (export, compare, configure only what
//! differs; the values found first are kept for undo). Linux: pam_pwquality drop-in,
//! pwhistory.conf, faillock.conf and login.defs, edited through marked blocks. The agent never
//! edits the PAM stack: a rule whose module isn't enabled there is reported as failed, so the
//! console shows the device is not actually protected. FreeBSD: the `default` class of
//! `/etc/login.conf` (`plugins::freebsd::password_apply`).

use super::conf;
use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct Password;

const PWQUALITY: &str = "/etc/security/pwquality.conf.d/90-mydm.conf";
const PWHISTORY: &str = "/etc/security/pwhistory.conf";
const FAILLOCK: &str = "/etc/security/faillock.conf";
const LOGIN_DEFS: &str = "/etc/login.defs";
const PAM_FILES: &[&str] = &[
    "/etc/pam.d/common-password",
    "/etc/pam.d/common-auth",
    "/etc/pam.d/system-auth",
    "/etc/pam.d/password-auth",
];

impl Plugin for Password {
    fn name(&self) -> &'static str {
        "desktop.password"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        match sys.platform() {
            Platform::Windows => windows_apply(sys, value, prev),
            Platform::Freebsd => super::freebsd::password_apply(sys, value, prev),
            _ => linux_apply(sys, value, prev),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        match sys.platform() {
            Platform::Freebsd => super::freebsd::password_remove(sys, record),
            Platform::Windows => {
                let before: BTreeMap<String, String> =
                    serde_json::from_value(record["before"].clone()).unwrap_or_default();
                if before.is_empty() {
                    return Ok(());
                }
                secedit_configure(sys, &before)
            }
            _ => {
                for f in record["dropins"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    sys.remove(Path::new(f)).map_err(|e| format!("{f}: {e}"))?;
                }
                for f in record["keyed"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    conf::remove_keys(sys, f).map_err(|e| format!("{f}: {e}"))?;
                }
                Ok(())
            }
        }
    }
}

fn int(v: &Value, k: &str) -> Option<i64> {
    v.get(k).and_then(Value::as_i64)
}

// ---- Linux ----

fn linux_apply(sys: &dyn Sys, v: &Value, prev: Option<&Value>) -> Applied {
    let pam: String = PAM_FILES
        .iter()
        .filter_map(|f| sys.read_string(Path::new(f)).ok().flatten())
        .collect::<Vec<_>>()
        .join("\n");
    let enabled = |m: &str| {
        pam.lines()
            .any(|l| !l.trim_start().starts_with('#') && l.contains(m))
    };
    let mut changed = false;
    let mut missing = vec![];
    let mut notes = vec![];
    let mut dropins: Vec<&str> = vec![];
    let mut keyed: Vec<&str> = vec![];
    let mut err = None;
    let mut track = |r: std::io::Result<bool>| match r {
        Ok(c) => changed |= c,
        Err(e) => err = Some(e.to_string()),
    };

    // Length and character classes.
    let (minlen, complexity) = (
        int(v, "min_length"),
        v.get("complexity").and_then(Value::as_bool),
    );
    if minlen.is_some() || complexity.is_some() {
        let mut s = String::from("# Managed by the MyDM agent (desktop.password@1)\n");
        if let Some(n) = minlen {
            s += &format!("minlen = {n}\n");
        }
        if complexity == Some(true) {
            s += "minclass = 3\n";
        }
        s += "enforce_for_root\n";
        track(conf::apply_file(sys, PWQUALITY, &s, 0o644));
        dropins.push(PWQUALITY);
        if !enabled("pam_pwquality") {
            missing.push("pam_pwquality");
        }
    }
    if let Some(n) = int(v, "history") {
        track(conf::apply_keys(
            sys,
            PWHISTORY,
            &[
                ("remember".into(), n.to_string()),
                ("enforce_for_root".into(), String::new()),
            ],
            " = ",
        ));
        keyed.push(PWHISTORY);
        if n > 0 && !enabled("pam_pwhistory") {
            missing.push("pam_pwhistory");
        }
    }
    if let Some(n) = int(v, "lockout_threshold").filter(|n| *n > 0) {
        let unlock = int(v, "lockout_minutes").unwrap_or(15) * 60;
        let window = int(v, "lockout_window_minutes").unwrap_or(15) * 60;
        track(conf::apply_keys(
            sys,
            FAILLOCK,
            &[
                ("deny".into(), n.to_string()),
                ("unlock_time".into(), unlock.to_string()),
                ("fail_interval".into(), window.to_string()),
            ],
            " = ",
        ));
        keyed.push(FAILLOCK);
        if !enabled("pam_faillock") {
            missing.push("pam_faillock");
        }
    }
    let mut defs = vec![];
    if let Some(n) = int(v, "max_age_days") {
        defs.push((
            "PASS_MAX_DAYS".to_string(),
            if n == 0 {
                "99999".into()
            } else {
                n.to_string()
            },
        ));
    }
    if let Some(n) = int(v, "min_age_days") {
        defs.push(("PASS_MIN_DAYS".to_string(), n.to_string()));
    }
    if !defs.is_empty() {
        track(conf::apply_keys(sys, LOGIN_DEFS, &defs, " "));
        keyed.push(LOGIN_DEFS);
        notes.push("password age applies to accounts created from now on");
    }

    // Undo what an earlier version of this setting managed and this one no longer does.
    if let Some(p) = prev {
        for f in p["dropins"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !dropins.contains(&f) {
                track(sys.remove(Path::new(f)).map(|_| true));
            }
        }
        for f in p["keyed"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !keyed.contains(&f) {
                track(conf::remove_keys(sys, f).map(|_| true));
            }
        }
    }
    let record = Some(json!({"dropins": dropins, "keyed": keyed}));
    if let Some(e) = err {
        return Applied::failed(e, record);
    }
    if !missing.is_empty() {
        return Applied::failed(format!("configured, but not enforced: {} is not enabled in PAM (enable it with authselect or pam-auth-update)", missing.join(", ")), record);
    }
    let mut a = Applied::ok(changed, record);
    if !notes.is_empty() {
        a.detail = Some(notes.join("; "));
    }
    a
}

// ---- Windows ----

/// Where secedit writes its files; created when missing (see `security_policy::mdm_dir`).
fn mdm_dir() -> PathBuf {
    let dir =
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()))
            .join("MyDM");
    #[cfg(all(windows, not(test)))]
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// `[System Access]` values the setting asks for.
fn windows_desired(v: &Value) -> BTreeMap<String, String> {
    let mut d = BTreeMap::new();
    let mut put = |k: &str, n: Option<i64>| {
        if let Some(n) = n {
            d.insert(k.to_string(), n.to_string());
        }
    };
    put("MinimumPasswordLength", int(v, "min_length"));
    put(
        "PasswordComplexity",
        v.get("complexity").and_then(Value::as_bool).map(i64::from),
    );
    put("PasswordHistorySize", int(v, "history"));
    put(
        "MaximumPasswordAge",
        int(v, "max_age_days").map(|n| if n == 0 { -1 } else { n }),
    );
    put("MinimumPasswordAge", int(v, "min_age_days"));
    if let Some(n) = int(v, "lockout_threshold") {
        put("LockoutBadCount", Some(n));
        if n > 0 {
            put(
                "LockoutDuration",
                Some(int(v, "lockout_minutes").unwrap_or(15)),
            );
            put(
                "ResetLockoutCount",
                Some(int(v, "lockout_window_minutes").unwrap_or(15)),
            );
        }
    }
    d
}

pub fn decode_inf(b: &[u8]) -> String {
    if b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE {
        let u: Vec<u16> = b[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

/// `[System Access]` of a secedit export.
pub fn parse_system_access(inf: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut inside = false;
    for line in inf.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            inside = t.eq_ignore_ascii_case("[System Access]");
            continue;
        }
        if inside {
            if let Some((k, v)) = t.split_once('=') {
                out.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    out
}

fn secedit_export(sys: &dyn Sys) -> Result<BTreeMap<String, String>, String> {
    let path = mdm_dir().join("secedit-export.inf");
    let p = path.to_string_lossy().to_string();
    let o = sys
        .run(
            "secedit.exe",
            &["/export", "/cfg", &p, "/areas", "SECURITYPOLICY", "/quiet"],
        )
        .map_err(|e| format!("secedit: {e}"))?;
    if !o.ok() {
        return Err(format!("secedit /export failed: {}", o.text()));
    }
    let b = sys
        .read(&path)
        .map_err(|e| e.to_string())?
        .ok_or("secedit wrote no export")?;
    let _ = sys.remove(&path);
    Ok(parse_system_access(&decode_inf(&b)))
}

fn secedit_configure(sys: &dyn Sys, values: &BTreeMap<String, String>) -> Result<(), String> {
    let mut inf = String::from("[Unicode]\r\nUnicode=yes\r\n[System Access]\r\n");
    for (k, v) in values {
        inf += &format!("{k} = {v}\r\n");
    }
    inf += "[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n";
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(inf.encode_utf16().flat_map(|u| u.to_le_bytes()));
    let dir = mdm_dir();
    let cfg = dir.join("secedit-apply.inf");
    sys.write(&cfg, &bytes, 0o600).map_err(|e| e.to_string())?;
    let (c, db) = (
        cfg.to_string_lossy().to_string(),
        dir.join("secedit.sdb").to_string_lossy().to_string(),
    );
    let o = sys
        .run(
            "secedit.exe",
            &[
                "/configure",
                "/db",
                &db,
                "/cfg",
                &c,
                "/areas",
                "SECURITYPOLICY",
                "/quiet",
            ],
        )
        .map_err(|e| format!("secedit: {e}"))?;
    let _ = sys.remove(&cfg);
    if !o.ok() {
        return Err(format!("secedit /configure failed: {}", o.text()));
    }
    Ok(())
}

fn windows_apply(sys: &dyn Sys, v: &Value, prev: Option<&Value>) -> Applied {
    let desired = windows_desired(v);
    let mut before: BTreeMap<String, String> = prev
        .and_then(|p| serde_json::from_value(p["before"].clone()).ok())
        .unwrap_or_default();
    let current = match secedit_export(sys) {
        Ok(c) => c,
        Err(e) => return Applied::failed(e, prev.cloned()),
    };
    // Keys an earlier version managed but this one doesn't: give them back.
    let mut restore: BTreeMap<String, String> = before
        .iter()
        .filter(|(k, _)| !desired.contains_key(*k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    restore.retain(|k, v| current.get(k) != Some(v));
    let diff: BTreeMap<String, String> = desired
        .iter()
        .filter(|(k, v)| current.get(*k) != Some(*v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for k in diff.keys() {
        if let Some(old) = current.get(k) {
            before.entry(k.clone()).or_insert_with(|| old.clone());
        }
    }
    before.retain(|k, _| desired.contains_key(k));
    let record = Some(json!({"before": before}));
    if diff.is_empty() && restore.is_empty() {
        return Applied::ok(false, record);
    }
    let mut all = diff;
    all.extend(restore);
    match secedit_configure(sys, &all) {
        Ok(()) => Applied::ok(true, record),
        Err(e) => Applied {
            state: SettingState::Failed,
            detail: Some(e),
            record,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn linux_writes_and_undoes() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put(LOGIN_DEFS, "PASS_MAX_DAYS\t99999\n");
        sys.put(FAILLOCK, "# deny = 3\n");
        sys.put(
            "/etc/pam.d/common-password",
            "password requisite pam_pwquality.so retry=3\npassword required pam_pwhistory.so\n",
        );
        sys.put(
            "/etc/pam.d/common-auth",
            "auth required pam_faillock.so preauth\n",
        );
        let v = json!({"min_length": 12, "complexity": true, "history": 5, "max_age_days": 90, "lockout_threshold": 5});
        let a = Password.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(sys
            .file(PWQUALITY)
            .unwrap()
            .contains("minlen = 12\nminclass = 3\n"));
        assert!(sys
            .file(FAILLOCK)
            .unwrap()
            .contains("deny = 5\nunlock_time = 900\n"));
        assert!(sys
            .file(LOGIN_DEFS)
            .unwrap()
            .contains("#mydm# PASS_MAX_DAYS\t99999\n"));
        let rec = a.record.unwrap();
        assert_eq!(
            Password.apply(&sys, "default", &v, Some(&rec)).state,
            SettingState::Compliant
        );

        // A later version without lockout gives faillock.conf back.
        let v2 = json!({"min_length": 12});
        let a2 = Password.apply(&sys, "default", &v2, Some(&rec));
        assert_eq!(sys.file(FAILLOCK).unwrap(), "# deny = 3\n");
        Password.remove(&sys, &a2.record.unwrap()).unwrap();
        assert!(sys.file(PWQUALITY).is_none());
        assert_eq!(sys.file(LOGIN_DEFS).unwrap(), "PASS_MAX_DAYS\t99999\n");
    }

    #[test]
    fn linux_reports_missing_pam_modules() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put(
            "/etc/pam.d/common-password",
            "# password requisite pam_pwquality.so\n",
        );
        let a = Password.apply(
            &sys,
            "default",
            &json!({"min_length": 10, "lockout_threshold": 3}),
            None,
        );
        assert_eq!(a.state, SettingState::Failed);
        let d = a.detail.unwrap();
        assert!(
            d.contains("pam_pwquality") && d.contains("pam_faillock"),
            "{d}"
        );
    }

    #[test]
    fn windows_secedit_round_trip() {
        let sys = FakeSys::new(Platform::Windows);
        let export = mdm_dir().join("secedit-export.inf");
        let inf = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordAge = 0\r\nMaximumPasswordAge = 42\r\nMinimumPasswordLength = 0\r\nPasswordComplexity = 0\r\nPasswordHistorySize = 0\r\nLockoutBadCount = 0\r\n[Version]\r\n";
        let mut b = vec![0xFF, 0xFE];
        b.extend(inf.encode_utf16().flat_map(|u| u.to_le_bytes()));
        // secedit /export "writes" the file: put it before each run.
        sys.files.lock().unwrap().insert(export.clone(), b.clone());
        let v = json!({"min_length": 12, "complexity": true, "max_age_days": 0, "lockout_threshold": 5});
        let a = Password.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let rec = a.record.unwrap();
        assert_eq!(rec["before"]["MinimumPasswordLength"], "0");
        assert_eq!(rec["before"]["MaximumPasswordAge"], "42");
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.starts_with("secedit.exe /configure")));
        // The applied inf held the new values (removed after use, so check the parse helper).
        let want = windows_desired(&v);
        assert_eq!(want["MaximumPasswordAge"], "-1");
        assert_eq!(want["LockoutDuration"], "15");
        Password.remove(&sys, &rec).unwrap();
        assert_eq!(
            sys.ran()
                .iter()
                .filter(|c| c.starts_with("secedit.exe /configure"))
                .count(),
            2
        );
    }
}
