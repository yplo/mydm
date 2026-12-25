// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `linux.sysctl@1`: kernel parameters in `/etc/sysctl.d/90-mydm-<id>.conf`, loaded at once. The
//! live values under `/proc/sys` are the compliance check, so a parameter changed by hand is put
//! back at the next sync. The live value each parameter had before the agent first set it is kept
//! in the record, so removing the setting puts it back (unless another sysctl file sets it).

use super::conf;
use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::Platform;
use serde_json::{json, Map, Value};
use std::path::Path;

pub struct Sysctl;

fn proc_path(key: &str) -> String {
    format!("/proc/sys/{}", key.replace('.', "/"))
}

/// Compare as the kernel prints: whitespace-separated fields.
fn same(live: &str, want: &str) -> bool {
    live.split_whitespace().eq(want.split_whitespace())
}

/// A parameter name as sysctl prints it (never an option or a path).
fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && !k.starts_with('-')
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
        && !k.contains("..")
}

/// Put back the values found before, then reload every file there is, which wins.
fn put_back(sys: &dyn Sys, before: &Map<String, Value>) {
    for (k, v) in before {
        if let Some(v) = v.as_str().filter(|v| valid_key(k) && !v.contains('\n')) {
            let _ = sys.run("sysctl", &["-w", &format!("{k}={v}")]);
        }
    }
    let _ = sys.run("sysctl", &["--system"]);
}

impl Plugin for Sysctl {
    fn name(&self) -> &'static str {
        "linux.sysctl"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        // The id goes in the file name; the record remembers which file this setting owns.
        let file = prev
            .and_then(|p| p["file"].as_str())
            .map(String::from)
            .unwrap_or_else(|| format!("/etc/sysctl.d/90-mydm-{}.conf", conf::file_id(id)));
        let mut want: Vec<(String, String)> = value["values"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.as_str()
                        .map(String::from)
                        .unwrap_or_else(|| v.to_string()),
                )
            })
            .collect();
        want.sort();
        let live = |k: &str| sys.read_string(Path::new(&proc_path(k))).ok().flatten();
        // The live values found before the first change (kept across runs; new keys added).
        let mut before = prev
            .and_then(|p| p["before"].as_object().cloned())
            .unwrap_or_default();
        for (k, _) in &want {
            if !before.contains_key(k) {
                if let Some(l) = live(k) {
                    before.insert(k.clone(), json!(l.trim()));
                }
            }
        }
        // Parameters an earlier version of the setting named and this one doesn't.
        let dropped = conf::take_dropped(&mut before, &want);
        let record = Some(json!({"file": file, "before": before}));
        let content = std::iter::once("# Managed by the MyDM agent (linux.sysctl@1)\n".to_string())
            .chain(want.iter().map(|(k, v)| format!("{k} = {v}\n")))
            .collect::<String>();
        let wrote = match conf::apply_file(sys, &file, &content, 0o644) {
            Ok(c) => c,
            Err(e) => return Applied::failed(e.to_string(), record),
        };
        if !dropped.is_empty() {
            put_back(sys, &dropped);
        }
        let drift = want
            .iter()
            .any(|(k, v)| !live(k).is_some_and(|l| same(&l, v)));
        if !wrote && !drift {
            return Applied::ok(!dropped.is_empty(), record);
        }
        let out = sys.run("sysctl", &["-p", &file]);
        let bad: Vec<String> = want
            .iter()
            .filter(|(k, v)| !live(k).is_some_and(|l| same(&l, v)))
            .map(|(k, v)| match live(k) {
                None => format!("{k}: unknown parameter"),
                Some(l) => format!("{k}: is {} (wanted {v})", l.trim()),
            })
            .collect();
        if !bad.is_empty() {
            let why = match out {
                Ok(o) if !o.ok() => format!(" (sysctl: {})", o.text()),
                Err(e) => format!(" (sysctl: {e})"),
                _ => String::new(),
            };
            return Applied::failed(format!("{}{why}", bad.join("; ")), record);
        }
        Applied::ok(true, record)
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if let Some(f) = record["file"].as_str() {
            sys.remove(Path::new(f)).map_err(|e| e.to_string())?;
            if let Some(before) = record["before"].as_object() {
                put_back(sys, before);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;

    #[test]
    fn writes_loads_and_checks_live_values() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/proc/sys/net/ipv4/ip_forward", "1\n");
        sys.put("/proc/sys/kernel/kptr_restrict", "0\n");
        let v = json!({"values": {"net.ipv4.ip_forward": 0, "kernel.kptr_restrict": "2"}});
        // sysctl -p "loads" nothing in the fake, so the live values still differ: failed, with why.
        let a = Sysctl.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a
            .detail
            .as_deref()
            .unwrap()
            .contains("ip_forward: is 1 (wanted 0)"));
        let file = "/etc/sysctl.d/90-mydm-default.conf";
        assert_eq!(sys.file(file).unwrap(), "# Managed by the MyDM agent (linux.sysctl@1)\nkernel.kptr_restrict = 2\nnet.ipv4.ip_forward = 0\n");
        assert!(sys.ran().contains(&format!("sysctl -p {file}")));
        // Once the kernel has the values, it is compliant and nothing runs.
        sys.put("/proc/sys/net/ipv4/ip_forward", "0\n");
        sys.put("/proc/sys/kernel/kptr_restrict", "2\n");
        let n = sys.ran().len();
        let rec = a.record.unwrap();
        assert_eq!(
            Sysctl.apply(&sys, "default", &v, Some(&rec)).state,
            SettingState::Compliant
        );
        assert_eq!(sys.ran().len(), n);
        assert_eq!(rec["before"]["net.ipv4.ip_forward"], "1");
        Sysctl.remove(&sys, &rec).unwrap();
        assert!(sys.file(file).is_none());
        // The values found before go back, then the other files are reloaded.
        let ran = sys.ran();
        assert!(
            ran.contains(&"sysctl -w net.ipv4.ip_forward=1".to_string()),
            "{ran:?}"
        );
        assert!(ran.contains(&"sysctl -w kernel.kptr_restrict=0".to_string()));
        assert_eq!(ran.last().unwrap(), "sysctl --system");
    }

    #[test]
    fn a_parameter_the_setting_no_longer_names_goes_back() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/proc/sys/net/ipv4/ip_forward", "0\n");
        sys.put("/proc/sys/kernel/kptr_restrict", "2\n");
        let prev = json!({"file": "/etc/sysctl.d/90-mydm-default.conf",
            "before": {"net.ipv4.ip_forward": "1", "kernel.kptr_restrict": "1"}});
        let v = json!({"values": {"kernel.kptr_restrict": 2}});
        let a = Sysctl.apply(&sys, "default", &v, Some(&prev));
        assert_eq!(a.state, SettingState::Applied);
        let ran = sys.ran();
        assert_eq!(ran[0], "sysctl -w net.ipv4.ip_forward=1", "{ran:?}");
        assert_eq!(ran[1], "sysctl --system", "{ran:?}");
        assert!(!ran.iter().any(|r| r.contains("kptr_restrict=")), "{ran:?}");
        let rec = a.record.unwrap();
        assert_eq!(rec["before"], json!({"kernel.kptr_restrict": "1"}));
        // Once is enough.
        let n = sys.ran().len();
        assert_eq!(
            Sysctl.apply(&sys, "default", &v, Some(&rec)).state,
            SettingState::Compliant
        );
        assert_eq!(sys.ran().len(), n);
    }
}
