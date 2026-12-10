// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.device_sso@1` (contract §41): browsers pick the device-user certificate by themselves
//! at the server's certificate sign-in address, and only there (`AutoSelectCertificateForUrls` of
//! Chrome, Edge and Chromium). The sessions and certificates are `crate::device_sso` and the tray.
//!
//! Windows: one numbered value per browser in its machine policy key, at the next free number, so
//! entries an admin set elsewhere stay. Linux: a file of our own in each browser's managed policy
//! folder; browsers don't join the same policy from two files, so another file that sets it is
//! reported, never changed. Firefox has no such policy per address: people there get the normal
//! sign-in page.

use super::{Applied, Plugin};
use crate::sys::{RegValue, Sys};
use mdm_core::device_sso::{auto_select_entry, origin, Browser, Setting, SETTING_NAME};
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub struct DeviceSso;

const POLICY: &str = "AutoSelectCertificateForUrls";
const LINUX_FILE: &str = "mydm-device-sso.json";
/// Numbers looked at in a browser's policy key.
const MAX_ENTRIES: u32 = 500;

fn win_key(b: Browser) -> Option<String> {
    let vendor = match b {
        Browser::Chrome => r"Google\Chrome",
        Browser::Edge => r"Microsoft\Edge",
        Browser::Chromium => "Chromium",
        Browser::Unknown => return None,
    };
    Some(format!(r"HKLM\SOFTWARE\Policies\{vendor}\{POLICY}"))
}

fn linux_dirs(b: Browser) -> &'static [&'static str] {
    match b {
        Browser::Chrome => &["/etc/opt/chrome/policies/managed"],
        Browser::Edge => &["/etc/opt/edge/policies/managed"],
        Browser::Chromium => &[
            "/etc/chromium/policies/managed",
            "/etc/chromium-browser/policies/managed",
        ],
        Browser::Unknown => &[],
    }
}

/// Our value in one browser's key: kept, written again or added. `(number, changed)`; no number
/// when somebody else set the very same entry.
fn win_set(
    sys: &dyn Sys,
    key: &str,
    want: &str,
    held: Option<(&str, &str)>,
) -> Result<(Option<String>, bool), String> {
    let get = |n: &str| sys.reg_get(key, n).map_err(|e| format!("{key}\\{n}: {e}"));
    let is = |v: &Option<RegValue>, s: &str| matches!(v, Some(RegValue::String(x)) if x == s);
    if let Some((name, data)) = held {
        let cur = get(name)?;
        if is(&cur, want) {
            return Ok((Some(name.to_string()), false));
        }
        // Gone, or still our older address: ours to write. Anything else is somebody else's now.
        if cur.is_none() || is(&cur, data) {
            sys.reg_set(key, name, &RegValue::String(want.into()))
                .map_err(|e| format!("{key}\\{name}: {e}"))?;
            return Ok((Some(name.to_string()), true));
        }
    }
    let mut free = None;
    for n in 1..=MAX_ENTRIES {
        let name = n.to_string();
        let cur = get(&name)?;
        if is(&cur, want) {
            return Ok((None, false));
        }
        if cur.is_none() {
            free = free.or(Some(name));
            // Browsers read every value of the key, whatever its number; a gap this long is the
            // end of the list.
            if n > 50 {
                break;
            }
        }
    }
    let name = free.ok_or_else(|| format!("{key}: no free number"))?;
    sys.reg_set(key, &name, &RegValue::String(want.into()))
        .map_err(|e| format!("{key}\\{name}: {e}"))?;
    Ok((Some(name), true))
}

fn win_unset(sys: &dyn Sys, item: &Value) -> Result<bool, String> {
    let (Some(key), Some(name), Some(data)) = (
        item["key"].as_str(),
        item["name"].as_str(),
        item["data"].as_str(),
    ) else {
        return Ok(false);
    };
    match sys.reg_get(key, name) {
        Ok(Some(RegValue::String(s))) if s == data => sys
            .reg_delete(key, name)
            .map(|_| true)
            .map_err(|e| format!("{key}\\{name}: {e}")),
        Ok(_) => Ok(false),
        Err(e) => Err(format!("{key}\\{name}: {e}")),
    }
}

/// Another managed policy file that sets the same policy.
fn other_file(sys: &dyn Sys, dir: &Path) -> Option<String> {
    sys.list_dir(dir).ok()?.into_iter().find(|f| {
        f != LINUX_FILE
            && f.ends_with(".json")
            && sys
                .read_string(&dir.join(f))
                .ok()
                .flatten()
                .is_some_and(|t| t.contains(&format!("\"{POLICY}\"")))
    })
}

fn items_of(record: Option<&Value>) -> Vec<Value> {
    record
        .and_then(|r| r["items"].as_array().cloned())
        .unwrap_or_default()
}

fn undo(sys: &dyn Sys, item: &Value) -> Result<bool, String> {
    if let Some(f) = item["file"].as_str() {
        // Only ever our own file in a folder of ours above.
        let p = PathBuf::from(f);
        if !f.ends_with(&format!("/{LINUX_FILE}")) || !sys.exists(&p) {
            return Ok(false);
        }
        return sys
            .remove(&p)
            .map(|_| true)
            .map_err(|e| format!("{f}: {e}"));
    }
    win_unset(sys, item)
}

impl Plugin for DeviceSso {
    fn name(&self) -> &'static str {
        SETTING_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let held = items_of(prev);
        let s: Setting = match serde_json::from_value(value.clone()) {
            Ok(s) => s,
            Err(e) => return Applied::failed(e.to_string(), prev.cloned()),
        };
        let mut items: Vec<Value> = vec![];
        let mut errors: Vec<String> = vec![];
        let mut changed = false;
        if s.enabled {
            let Some(o) = origin(&s.url) else {
                return Applied::failed(
                    "the server has no certificate sign-in address (MDM_SSO_DEVICE_URL)",
                    prev.cloned(),
                );
            };
            let want = auto_select_entry(&o);
            let mut browsers = s.browsers.clone();
            browsers.dedup();
            for b in browsers {
                if sys.platform() == Platform::Windows {
                    let Some(key) = win_key(b) else { continue };
                    if items.iter().any(|i| i["key"] == json!(key)) {
                        continue;
                    }
                    let before = held.iter().find(|i| i["key"] == json!(key));
                    let pair =
                        before.and_then(|i| Some((i["name"].as_str()?, i["data"].as_str()?)));
                    match win_set(sys, &key, &want, pair) {
                        Ok((name, c)) => {
                            changed |= c;
                            if let Some(name) = name {
                                items.push(json!({"key": key, "name": name, "data": want}));
                            }
                        }
                        Err(e) => {
                            errors.push(e);
                            items.extend(before.cloned());
                        }
                    }
                    continue;
                }
                let text = format!("{}\n", json!({POLICY: [want]}));
                for dir in linux_dirs(b) {
                    let dir = Path::new(dir);
                    let file = format!("{}/{LINUX_FILE}", dir.display());
                    if items.iter().any(|i| i["file"] == json!(file)) {
                        continue;
                    }
                    if let Some(f) = other_file(sys, dir) {
                        errors.push(format!(
                            "{}/{f} sets {POLICY} too; add {want} there or remove it",
                            dir.display()
                        ));
                    }
                    let p = PathBuf::from(&file);
                    match sys.read_string(&p) {
                        Ok(Some(t)) if t == text => {}
                        _ => match sys.write(&p, text.as_bytes(), 0o644) {
                            Ok(()) => changed = true,
                            Err(e) => {
                                errors.push(format!("{file}: {e}"));
                                continue;
                            }
                        },
                    }
                    items.push(json!({"file": file}));
                }
            }
        }
        for h in &held {
            let kept = items
                .iter()
                .any(|i| i["file"] == h["file"] && i["key"] == h["key"] && i["name"] == h["name"]);
            if !kept {
                match undo(sys, h) {
                    Ok(c) => changed |= c,
                    Err(e) => {
                        errors.push(e);
                        items.push(h.clone());
                    }
                }
            }
        }
        let record = Some(json!({"items": items}));
        if errors.is_empty() {
            Applied::ok(changed, record)
        } else {
            Applied::failed(errors.join("; "), record)
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        for i in items_of(Some(record)) {
            undo(sys, &i)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;

    const URL: &str = "https://sso-device.example.org";
    const CHROME: &str = r"HKLM\SOFTWARE\Policies\Google\Chrome\AutoSelectCertificateForUrls";
    const EDGE: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Edge\AutoSelectCertificateForUrls";

    fn s(v: &str) -> RegValue {
        RegValue::String(v.into())
    }

    #[test]
    fn windows_adds_beside_what_is_there_and_takes_only_its_own_away() {
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(CHROME, "1", &s("admin's own")).unwrap();
        let v = json!({"url": URL, "browsers": ["chrome", "edge"]});
        let a = DeviceSso.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let want = auto_select_entry(URL);
        assert_eq!(sys.reg_get(CHROME, "1").unwrap(), Some(s("admin's own")));
        assert_eq!(sys.reg_get(CHROME, "2").unwrap(), Some(s(&want)));
        assert_eq!(sys.reg_get(EDGE, "1").unwrap(), Some(s(&want)));
        let rec = a.record.unwrap();
        let again = DeviceSso.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(again.state, SettingState::Compliant);

        // Deleted by hand: back at its number. Taken by somebody else: the next free one.
        sys.reg_delete(EDGE, "1").unwrap();
        sys.reg_set(CHROME, "2", &s("somebody else's")).unwrap();
        let a = DeviceSso.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(a.state, SettingState::Applied);
        assert_eq!(sys.reg_get(EDGE, "1").unwrap(), Some(s(&want)));
        assert_eq!(sys.reg_get(CHROME, "3").unwrap(), Some(s(&want)));
        let rec = a.record.unwrap();

        // A new address replaces ours in place; a browser left out loses it.
        let v2 = json!({"url": "https://new.example.org", "browsers": ["chrome"]});
        let a = DeviceSso.apply(&sys, "default", &v2, Some(&rec));
        assert_eq!(
            sys.reg_get(CHROME, "3").unwrap(),
            Some(s(&auto_select_entry("https://new.example.org")))
        );
        assert_eq!(sys.reg_get(EDGE, "1").unwrap(), None);
        DeviceSso.remove(&sys, &a.record.unwrap()).unwrap();
        assert_eq!(sys.reg_get(CHROME, "3").unwrap(), None);
        assert_eq!(sys.reg_get(CHROME, "1").unwrap(), Some(s("admin's own")));
        assert_eq!(
            sys.reg_get(CHROME, "2").unwrap(),
            Some(s("somebody else's"))
        );
    }

    #[test]
    fn linux_writes_its_own_file_and_reports_another_one() {
        let sys = FakeSys::new(Platform::Linux);
        let v = json!({"url": URL, "browsers": ["chrome", "chromium", "netscape"]});
        let a = DeviceSso.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let f = "/etc/opt/chrome/policies/managed/mydm-device-sso.json";
        let t: Value = serde_json::from_str(&sys.file(f).unwrap()).unwrap();
        assert_eq!(t[POLICY], json!([auto_select_entry(URL)]));
        assert!(sys
            .file("/etc/opt/edge/policies/managed/mydm-device-sso.json")
            .is_none());
        let rec = a.record.unwrap();
        let other = "/etc/opt/chrome/policies/managed/corp.json";
        let corp = r#"{"AutoSelectCertificateForUrls": []}"#;
        sys.put(other, corp);
        let a = DeviceSso.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("corp.json"));
        // Turned off: our files go, the other one stays.
        let off = json!({"enabled": false, "url": URL});
        let a = DeviceSso.apply(&sys, "default", &off, a.record.as_ref());
        assert_eq!(a.state, SettingState::Applied);
        assert!(sys.file(f).is_none());
        assert_eq!(sys.file(other).unwrap(), corp);
    }

    #[test]
    fn no_address_changes_nothing() {
        let sys = FakeSys::new(Platform::Windows);
        for u in ["", "http://x", "https://*.example.org"] {
            let a = DeviceSso.apply(&sys, "default", &json!({ "url": u }), None);
            assert_eq!(a.state, SettingState::Failed, "{u}");
        }
        assert!(sys.registry.lock().unwrap().is_empty());
    }
}
