// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.time@1`: time servers and time zone (PLAN.md, Plugins: time sync).
//!
//! Linux: chrony where it is the time daemon (`/etc/chrony.conf`, on Debian and Ubuntu
//! `/etc/chrony/chrony.conf`): the agent's `server` lines go in a marked block there and the
//! distribution's `pool`/`server` lines, also those in `/etc/chrony/sources.d`, are commented out,
//! so undo gives the files back. Otherwise a systemd-timesyncd drop-in (FreeBSD: `ntpd` and `tzsetup`, in `freebsd.rs`); the time zone through `timedatectl`. Windows: the
//! Windows Time service's NtpServer/Type values (`w32tm /config`), the time zone through `tzutil`.
//! What was there before is recorded so removing the setting restores it.

use super::conf;
use super::{Applied, Plugin};
use crate::sys::{RegValue, Sys};
use mdm_core::Platform;
use serde_json::{json, Value};

pub struct Time;

const CHRONY: &str = "/etc/chrony.conf";
/// Debian and Ubuntu keep chrony's configuration here; Ubuntu's default time daemon since 25.10.
const CHRONY_DEBIAN: &str = "/etc/chrony/chrony.conf";
/// Their time sources may also sit in `*.sources` files here (Ubuntu's NTS pools since 25.10).
const CHRONY_SOURCES: &str = "/etc/chrony/sources.d";
const TIMESYNCD: &str = "/etc/systemd/timesyncd.conf.d/90-mydm.conf";
const W32: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters";

fn servers(v: &Value) -> Result<Vec<String>, String> {
    let list: Vec<String> = v["ntp_servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(String::from))
        .collect();
    for s in &list {
        if s.is_empty()
            || s.len() > 253
            || s.starts_with('-')
            || !s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c))
        {
            return Err(format!("invalid time server {s:?}"));
        }
    }
    Ok(list)
}

fn tz_ok(tz: &str, windows: bool) -> bool {
    !tz.is_empty()
        && tz.len() <= 64
        && !tz.starts_with('-')
        && tz.chars().all(|c| {
            c.is_ascii_alphanumeric() || "/_+-".contains(c) || (windows && " ().".contains(c))
        })
}

fn run_ok(sys: &dyn Sys, prog: &str, args: &[&str]) -> Result<String, String> {
    match sys.run(prog, args) {
        Ok(o) if o.ok() => Ok(o.stdout),
        Ok(o) => Err(format!("{prog}: {}", o.text())),
        Err(e) => Err(format!("{prog}: {e}")),
    }
}

/// chrony's configuration file and systemd unit, where chrony is the time daemon. A removed Debian
/// package leaves its configuration behind, so there the program must exist too.
fn chrony(sys: &dyn Sys) -> Option<(&'static str, &'static str)> {
    let has = |p: &str| sys.exists(std::path::Path::new(p));
    if has(CHRONY) {
        Some((CHRONY, "chronyd"))
    } else if has(CHRONY_DEBIAN) && sys.path_exists(std::path::Path::new("/usr/sbin/chronyd")) {
        Some((CHRONY_DEBIAN, "chrony"))
    } else {
        None
    }
}

fn chrony_source_files(sys: &dyn Sys) -> Vec<String> {
    sys.list_dir(std::path::Path::new(CHRONY_SOURCES))
        .unwrap_or_default()
        .into_iter()
        .filter(|f| f.ends_with(".sources"))
        .map(|f| format!("{CHRONY_SOURCES}/{f}"))
        .collect()
}

fn apply_linux(sys: &dyn Sys, value: &Value, rec: &mut Value) -> Result<bool, String> {
    let mut changed = false;
    let list = servers(value)?;
    if !list.is_empty() {
        if let Some((conf_file, unit)) = chrony(sys) {
            let keys: Vec<(String, String)> = list
                .iter()
                .map(|s| ("server".to_string(), format!("{s} iburst")))
                .collect();
            let cur = sys
                .read_string(std::path::Path::new(conf_file))
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            let new = conf::set_off(&cur, &keys, " ", &["pool"]);
            let mut edited = false;
            if new != cur {
                sys.write(std::path::Path::new(conf_file), new.as_bytes(), 0o644)
                    .map_err(|e| e.to_string())?;
                edited = true;
            }
            // The distribution's own pools in sources.d would be used beside the policy's servers.
            for f in chrony_source_files(sys) {
                let p = std::path::Path::new(&f);
                let cur = sys
                    .read_string(p)
                    .map_err(|e| e.to_string())?
                    .unwrap_or_default();
                let new = conf::set_off(&cur, &[], " ", &["pool", "server", "peer"]);
                if new != cur {
                    sys.write(p, new.as_bytes(), 0o644)
                        .map_err(|e| e.to_string())?;
                    edited = true;
                }
            }
            // Left from when this device still ran timesyncd (a release upgrade to chrony).
            if sys.exists(std::path::Path::new(TIMESYNCD)) {
                sys.remove(std::path::Path::new(TIMESYNCD))
                    .map_err(|e| e.to_string())?;
            }
            if edited {
                run_ok(sys, "systemctl", &["try-restart", unit])?;
                changed = true;
            }
            rec["ntp"] = json!("chrony");
        } else {
            let content = format!(
                "# Managed by the MyDM agent (desktop.time@1)\n[Time]\nNTP={}\n",
                list.join(" ")
            );
            if conf::apply_file(sys, TIMESYNCD, &content, 0o644).map_err(|e| e.to_string())? {
                run_ok(sys, "systemctl", &["try-restart", "systemd-timesyncd"])?;
                changed = true;
            }
            rec["ntp"] = json!("timesyncd");
        }
    }
    if let Some(tz) = value["timezone"].as_str() {
        if !tz_ok(tz, false) {
            return Err(format!("invalid time zone {tz:?}"));
        }
        let cur = run_ok(sys, "timedatectl", &["show", "-p", "Timezone", "--value"])?
            .trim()
            .to_string();
        if rec.get("tz_before").is_none() && !cur.is_empty() {
            rec["tz_before"] = json!(cur);
        }
        if cur != tz {
            run_ok(sys, "timedatectl", &["set-timezone", tz])?;
            changed = true;
        }
    }
    Ok(changed)
}

/// FreeBSD: `ntpd` servers and `tzsetup` (`plugins::freebsd::time_apply`).
fn apply_freebsd(sys: &dyn Sys, value: &Value, rec: &mut Value) -> Result<bool, String> {
    let list = servers(value)?;
    let tz = value["timezone"].as_str();
    if let Some(tz) = tz.filter(|t| !tz_ok(t, false)) {
        return Err(format!("invalid time zone {tz:?}"));
    }
    super::freebsd::time_apply(sys, &list, tz, rec)
}

fn remove_linux(sys: &dyn Sys, rec: &Value) -> Result<(), String> {
    match rec["ntp"].as_str() {
        Some("chrony") => {
            conf::remove_keys(sys, CHRONY).map_err(|e| e.to_string())?;
            conf::remove_keys(sys, CHRONY_DEBIAN).map_err(|e| e.to_string())?;
            for f in chrony_source_files(sys) {
                conf::remove_keys(sys, &f).map_err(|e| e.to_string())?;
            }
            let unit = chrony(sys).map_or("chronyd", |(_, u)| u);
            let _ = sys.run("systemctl", &["try-restart", unit]);
        }
        Some("timesyncd") => {
            sys.remove(std::path::Path::new(TIMESYNCD))
                .map_err(|e| e.to_string())?;
            let _ = sys.run("systemctl", &["try-restart", "systemd-timesyncd"]);
        }
        _ => {}
    }
    if let Some(tz) = rec["tz_before"].as_str().filter(|t| tz_ok(t, false)) {
        run_ok(sys, "timedatectl", &["set-timezone", tz])?;
    }
    Ok(())
}

fn reg_str(sys: &dyn Sys, name: &str) -> Option<String> {
    match sys.reg_get(W32, name).ok().flatten() {
        Some(RegValue::String(s)) | Some(RegValue::ExpandString(s)) => Some(s),
        _ => None,
    }
}

/// `w32tm /config /update` needs the service running; on Windows clients it is trigger-started
/// and often stopped. Already running is fine.
fn start_w32time(sys: &dyn Sys) {
    let _ = sys.run("sc.exe", &["config", "w32time", "start=", "auto"]);
    let _ = sys.run("net.exe", &["start", "w32time"]);
}

fn apply_windows(sys: &dyn Sys, value: &Value, rec: &mut Value) -> Result<bool, String> {
    let mut changed = false;
    let list = servers(value)?;
    if !list.is_empty() {
        // 0x8: client mode requests, the usual flag for manual peers.
        let peers = list
            .iter()
            .map(|s| format!("{s},0x8"))
            .collect::<Vec<_>>()
            .join(" ");
        let (cur, ty) = (reg_str(sys, "NtpServer"), reg_str(sys, "Type"));
        if rec.get("ntp_before").is_none() {
            rec["ntp_before"] = json!({"NtpServer": cur, "Type": ty});
        }
        rec["ntp"] = json!("w32time");
        if cur.as_deref() != Some(peers.as_str()) || ty.as_deref() != Some("NTP") {
            start_w32time(sys);
            run_ok(
                sys,
                "w32tm.exe",
                &[
                    "/config",
                    &format!("/manualpeerlist:{peers}"),
                    "/syncfromflags:manual",
                    "/update",
                ],
            )?;
            let _ = sys.run("w32tm.exe", &["/resync", "/nowait"]);
            changed = true;
        }
        rec["ntp"] = json!("w32time");
    }
    if let Some(tz) = value["windows_timezone"].as_str() {
        if !tz_ok(tz, true) {
            return Err(format!("invalid Windows time zone {tz:?}"));
        }
        let cur = run_ok(sys, "tzutil.exe", &["/g"])?.trim().to_string();
        if rec.get("tz_before").is_none() && !cur.is_empty() {
            rec["tz_before"] = json!(cur);
        }
        if !cur.eq_ignore_ascii_case(tz) {
            run_ok(sys, "tzutil.exe", &["/s", tz])?;
            changed = true;
        }
    }
    Ok(changed)
}

fn remove_windows(sys: &dyn Sys, rec: &Value) -> Result<(), String> {
    if rec["ntp"] == "w32time" {
        for name in ["NtpServer", "Type"] {
            match rec["ntp_before"][name].as_str() {
                Some(v) => sys.reg_set(W32, name, &RegValue::String(v.into())),
                None => sys.reg_delete(W32, name),
            }
            .map_err(|e| e.to_string())?;
        }
        start_w32time(sys);
        run_ok(sys, "w32tm.exe", &["/config", "/update"])?;
    }
    if let Some(tz) = rec["tz_before"].as_str().filter(|t| tz_ok(t, true)) {
        run_ok(sys, "tzutil.exe", &["/s", tz])?;
    }
    Ok(())
}

impl Plugin for Time {
    fn name(&self) -> &'static str {
        "desktop.time"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let mut rec = prev.cloned().unwrap_or_else(|| json!({}));
        let r = match sys.platform() {
            Platform::Windows => apply_windows(sys, value, &mut rec),
            Platform::Freebsd => apply_freebsd(sys, value, &mut rec),
            _ => apply_linux(sys, value, &mut rec),
        };
        // The record keeps what was there before even after a failure half way, so undo works.
        match r {
            Ok(changed) => Applied::ok(changed, Some(rec)),
            Err(e) => Applied::failed(e, Some(rec)),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        match sys.platform() {
            Platform::Windows => remove_windows(sys, record),
            Platform::Freebsd => super::freebsd::time_remove(sys, record),
            _ => remove_linux(sys, record),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;

    #[test]
    fn chrony_servers_replace_the_pool_and_undo_restores_it() {
        let sys = FakeSys::new(Platform::Linux);
        let orig = "pool 2.rocky.pool.ntp.org iburst\nsourcedir /run/chrony-dhcp\ndriftfile /var/lib/chrony/drift\n";
        sys.put(CHRONY, orig);
        sys.answer("timedatectl show", 0, "UTC\n");
        let v = json!({"ntp_servers": ["ntp1.lab", "10.0.0.1"], "timezone": "Asia/Singapore"});
        let r = Time.apply(&sys, "default", &v, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        let f = sys.file(CHRONY).unwrap();
        assert!(f.contains("#mydm# pool 2.rocky.pool.ntp.org iburst"));
        assert!(f.contains("server ntp1.lab iburst\nserver 10.0.0.1 iburst"));
        assert!(sys
            .ran()
            .contains(&"systemctl try-restart chronyd".to_string()));
        assert!(sys
            .ran()
            .contains(&"timedatectl set-timezone Asia/Singapore".to_string()));
        let rec = r.record.unwrap();
        assert_eq!(rec["tz_before"], "UTC");
        // Same again: compliant once the zone reads back.
        sys.answer("timedatectl show", 0, "Asia/Singapore\n");
        assert_eq!(
            Time.apply(&sys, "default", &v, Some(&rec)).state,
            SettingState::Compliant
        );
        Time.remove(&sys, &rec).unwrap();
        assert_eq!(sys.file(CHRONY).unwrap(), orig);
        assert!(sys
            .ran()
            .ends_with(&["timedatectl set-timezone UTC".to_string()]));
    }

    #[test]
    fn ubuntu_chrony_pools_in_sources_d_are_replaced_and_restored() {
        let sys = FakeSys::new(Platform::Linux);
        let conf = "sourcedir /run/chrony-dhcp\nsourcedir /etc/chrony/sources.d\nrtcsync\n";
        let pools = "# Use NTS by default\npool 1.ntp.ubuntu.com iburst maxsources 1 nts prefer\n";
        let file = "/etc/chrony/sources.d/ubuntu-ntp-pools.sources";
        sys.put(CHRONY_DEBIAN, conf);
        sys.put(file, pools);
        // The drop-in an agent wrote before a release upgrade brought chrony.
        sys.put(TIMESYNCD, "[Time]\nNTP=ntp.lab\n");
        let v = json!({"ntp_servers": ["ntp.lab"]});
        // The package removed, its configuration left: timesyncd stays the target.
        let r = Time.apply(&sys, "default", &v, None);
        assert_eq!(r.record.unwrap()["ntp"], "timesyncd");
        sys.put("/usr/sbin/chronyd", "");
        let r = Time.apply(&sys, "default", &v, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        assert!(sys
            .file(CHRONY_DEBIAN)
            .unwrap()
            .contains("server ntp.lab iburst\n"));
        assert!(sys
            .file(file)
            .unwrap()
            .contains("#mydm# pool 1.ntp.ubuntu.com"));
        assert!(sys.file(TIMESYNCD).is_none());
        assert!(sys
            .ran()
            .contains(&"systemctl try-restart chrony".to_string()));
        let rec = r.record.unwrap();
        assert_eq!(
            Time.apply(&sys, "default", &v, Some(&rec)).state,
            SettingState::Compliant
        );
        Time.remove(&sys, &rec).unwrap();
        assert_eq!(sys.file(CHRONY_DEBIAN).unwrap(), conf);
        assert_eq!(sys.file(file).unwrap(), pools);
    }

    #[test]
    fn timesyncd_drop_in() {
        let sys = FakeSys::new(Platform::Linux);
        let r = Time.apply(&sys, "default", &json!({"ntp_servers": ["ntp.lab"]}), None);
        assert_eq!(r.state, SettingState::Applied);
        assert!(sys.file(TIMESYNCD).unwrap().contains("NTP=ntp.lab\n"));
        Time.remove(&sys, &r.record.unwrap()).unwrap();
        assert!(sys.file(TIMESYNCD).is_none());
    }

    #[test]
    fn windows_w32time_and_tzutil() {
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(
            W32,
            "NtpServer",
            &RegValue::String("time.windows.com,0x9".into()),
        )
        .unwrap();
        sys.reg_set(W32, "Type", &RegValue::String("NTP".into()))
            .unwrap();
        sys.answer("tzutil.exe /g", 0, "Pacific Standard Time");
        let v = json!({"ntp_servers": ["ntp.lab"], "windows_timezone": "Singapore Standard Time"});
        let r = Time.apply(&sys, "default", &v, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        assert!(sys.ran().contains(
            &"w32tm.exe /config /manualpeerlist:ntp.lab,0x8 /syncfromflags:manual /update"
                .to_string()
        ));
        assert!(sys
            .ran()
            .contains(&"tzutil.exe /s Singapore Standard Time".to_string()));
        let rec = r.record.unwrap();
        Time.remove(&sys, &rec).unwrap();
        assert_eq!(
            sys.reg_get(W32, "NtpServer").unwrap(),
            Some(RegValue::String("time.windows.com,0x9".into()))
        );
        assert!(sys
            .ran()
            .contains(&"tzutil.exe /s Pacific Standard Time".to_string()));
    }

    #[test]
    fn a_failed_w32tm_is_still_undone() {
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(
            W32,
            "NtpServer",
            &RegValue::String("time.windows.com,0x9".into()),
        )
        .unwrap();
        sys.answer(
            "w32tm.exe /config /manualpeerlist",
            1,
            "The service has not been started.",
        );
        let r = Time.apply(&sys, "default", &json!({"ntp_servers": ["ntp.lab"]}), None);
        assert_eq!(r.state, SettingState::Failed);
        assert!(sys.ran().contains(&"net.exe start w32time".to_string()));
        let rec = r.record.unwrap();
        assert_eq!(rec["ntp_before"]["NtpServer"], "time.windows.com,0x9");
        Time.remove(&sys, &rec).unwrap();
        assert_eq!(
            sys.reg_get(W32, "NtpServer").unwrap(),
            Some(RegValue::String("time.windows.com,0x9".into()))
        );
    }

    #[test]
    fn refuses_injection() {
        let sys = FakeSys::new(Platform::Linux);
        let r = Time.apply(&sys, "d", &json!({"ntp_servers": ["a;rm -rf /"]}), None);
        assert_eq!(r.state, SettingState::Failed);
        let r = Time.apply(&sys, "d", &json!({"timezone": "--help"}), None);
        assert_eq!(r.state, SettingState::Failed);
    }
}
