// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.update_source@1`: point Windows Update at the MDM's built-in WSUS endpoint (PLAN.md,
//! "Distribution through the WSUS channel"; build plan phase 14). It writes the Windows Update
//! policy values Group Policy would write for a WSUS server, through the same undo records as
//! `windows.registry@1`, so removing the setting puts the previous values back.

use super::{registry::Registry, Applied, Plugin};
use crate::sys::Sys;
use mdm_core::Platform;
use serde_json::{json, Value};

pub struct UpdateSource;

const WU: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
const AU: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";

fn url_ok(u: &str) -> bool {
    (u.starts_with("https://") || u.starts_with("http://"))
        && u.len() <= 300
        && !u.chars().any(char::is_whitespace)
}

/// The registry values for this setting, as `windows.registry@1` items.
fn values(value: &Value) -> Result<Vec<Value>, String> {
    let server = value["server_url"]
        .as_str()
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| url_ok(s))
        .ok_or("server_url must be an http:// or https:// address")?;
    let content = match value["content_url"].as_str().filter(|s| !s.is_empty()) {
        Some(c) if url_ok(c) => c.trim_end_matches('/'),
        Some(_) => return Err("content_url must be an http:// or https:// address".into()),
        None => server,
    };
    let au_options = match value["install"].as_str().unwrap_or("automatic") {
        "automatic" => 4,
        "download_notify" => 3,
        "notify" => 2,
        other => return Err(format!("unknown install mode {other}")),
    };
    let hour = value["install_hour"].as_u64().unwrap_or(3).min(23);
    let block = value["block_internet"].as_bool().unwrap_or(true);
    let s = |key: &str, name: &str, data: &str| json!({"key": key, "name": name, "type": "string", "data": data});
    let d = |key: &str, name: &str, data: u64| json!({"key": key, "name": name, "type": "dword", "data": data});
    Ok(vec![
        s(WU, "WUServer", server),
        s(WU, "WUStatusServer", server),
        s(WU, "UpdateServiceUrlAlternate", content),
        d(
            WU,
            "DoNotConnectToWindowsUpdateInternetLocations",
            u64::from(block),
        ),
        d(AU, "UseWUServer", 1),
        d(AU, "NoAutoUpdate", 0),
        d(AU, "AUOptions", au_options),
        d(AU, "ScheduledInstallDay", 0),
        d(AU, "ScheduledInstallTime", hour),
    ])
}

impl Plugin for UpdateSource {
    fn name(&self) -> &'static str {
        "windows.update_source"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        match values(value) {
            Ok(v) => Registry.apply(sys, id, &json!({"values": v}), prev),
            // Keep what was set before, so a fixed setting or removal can still undo it.
            Err(e) => Applied::failed(e, prev.cloned()),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        Registry.remove(sys, record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{FakeSys, RegValue};
    use mdm_core::policy::SettingState;

    #[test]
    fn points_windows_update_at_the_mdm_and_puts_it_back() {
        let sys = FakeSys::new(Platform::Windows);
        // A WSUS server set by hand before enrollment comes back afterwards.
        sys.reg_set(
            WU,
            "WUServer",
            &RegValue::String("http://old-wsus:8530".into()),
        )
        .unwrap();
        let v = json!({"server_url": "https://mdm.example:8443/", "install_hour": 2});
        let a = UpdateSource.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let get = |k: &str, n: &str| sys.reg_get(k, n).unwrap();
        assert_eq!(
            get(WU, "WUServer"),
            Some(RegValue::String("https://mdm.example:8443".into()))
        );
        assert_eq!(
            get(WU, "UpdateServiceUrlAlternate"),
            Some(RegValue::String("https://mdm.example:8443".into()))
        );
        assert_eq!(
            get(WU, "DoNotConnectToWindowsUpdateInternetLocations"),
            Some(RegValue::Dword(1))
        );
        assert_eq!(get(AU, "UseWUServer"), Some(RegValue::Dword(1)));
        assert_eq!(get(AU, "AUOptions"), Some(RegValue::Dword(4)));
        assert_eq!(get(AU, "ScheduledInstallTime"), Some(RegValue::Dword(2)));
        let rec = a.record.unwrap();
        assert_eq!(
            UpdateSource.apply(&sys, "default", &v, Some(&rec)).state,
            SettingState::Compliant
        );

        UpdateSource.remove(&sys, &rec).unwrap();
        assert_eq!(
            get(WU, "WUServer"),
            Some(RegValue::String("http://old-wsus:8530".into()))
        );
        assert_eq!(get(AU, "UseWUServer"), None);
        assert_eq!(
            get(WU, "DoNotConnectToWindowsUpdateInternetLocations"),
            None
        );
    }

    #[test]
    fn refuses_bad_addresses_without_losing_the_undo_record() {
        let sys = FakeSys::new(Platform::Windows);
        let ok = UpdateSource.apply(
            &sys,
            "default",
            &json!({"server_url": "http://mdm:8081", "install": "notify", "block_internet": false}),
            None,
        );
        assert_eq!(
            sys.reg_get(AU, "AUOptions").unwrap(),
            Some(RegValue::Dword(2))
        );
        assert_eq!(
            sys.reg_get(WU, "DoNotConnectToWindowsUpdateInternetLocations")
                .unwrap(),
            Some(RegValue::Dword(0))
        );
        let rec = ok.record.unwrap();
        let bad = UpdateSource.apply(
            &sys,
            "default",
            &json!({"server_url": "ftp://x"}),
            Some(&rec),
        );
        assert_eq!(bad.state, SettingState::Failed);
        assert_eq!(bad.record.as_ref(), Some(&rec));
    }
}
