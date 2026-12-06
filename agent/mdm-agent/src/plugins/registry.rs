// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.registry@1`: machine-wide registry values. The value found before the agent first
//! changed each one is kept, so dropping the setting (or an item from it) restores it, or deletes
//! the value when there was none.

use super::{Applied, Plugin};
use crate::sys::{RegValue, Sys};
use mdm_core::Platform;
use serde_json::{json, Value};

pub struct Registry;

fn wanted(item: &Value) -> Option<(String, String, RegValue)> {
    let key = item["key"].as_str()?.to_string();
    if !key.to_ascii_uppercase().starts_with("HKLM\\") {
        return None;
    }
    let name = item["name"].as_str()?.to_string();
    let d = &item["data"];
    let v = match item["type"].as_str()? {
        "dword" => RegValue::Dword(u32::try_from(d.as_u64()?).ok()?),
        "qword" => RegValue::Qword(d.as_u64()?),
        "string" => RegValue::String(d.as_str()?.into()),
        "expand_string" => RegValue::ExpandString(d.as_str()?.into()),
        "multi_string" => RegValue::MultiString(
            d.as_array()?
                .iter()
                .map(|s| s.as_str().map(String::from))
                .collect::<Option<_>>()?,
        ),
        _ => return None,
    };
    Some((key, name, v))
}

fn same_target(a: &Value, key: &str, name: &str) -> bool {
    a["key"]
        .as_str()
        .is_some_and(|k| k.eq_ignore_ascii_case(key))
        && a["name"]
            .as_str()
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
}

fn restore(sys: &dyn Sys, item: &Value) -> std::io::Result<()> {
    let (key, name) = (
        item["key"].as_str().unwrap_or_default(),
        item["name"].as_str().unwrap_or_default(),
    );
    match serde_json::from_value::<Option<RegValue>>(item["before"].clone())
        .ok()
        .flatten()
    {
        Some(v) => sys.reg_set(key, name, &v),
        None => sys.reg_delete(key, name),
    }
}

impl Plugin for Registry {
    fn name(&self) -> &'static str {
        "windows.registry"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let held: Vec<Value> = prev
            .and_then(|p| p["items"].as_array().cloned())
            .unwrap_or_default();
        let mut items: Vec<Value> = vec![];
        let mut changed = false;
        let mut errors = vec![];
        for item in value["values"].as_array().into_iter().flatten() {
            let Some((key, name, want)) = wanted(item) else {
                errors.push(format!("invalid item {item}"));
                continue;
            };
            let cur = match sys.reg_get(&key, &name) {
                Ok(c) => c,
                Err(e) => {
                    errors.push(format!("{key}\\{name}: {e}"));
                    continue;
                }
            };
            let before = held
                .iter()
                .find(|h| same_target(h, &key, &name))
                .map(|h| h["before"].clone())
                .unwrap_or_else(|| serde_json::to_value(&cur).unwrap_or(Value::Null));
            items.push(json!({"key": key, "name": name, "before": before}));
            if cur.as_ref() != Some(&want) {
                match sys.reg_set(&key, &name, &want) {
                    Ok(()) => changed = true,
                    Err(e) => errors.push(format!("{key}\\{name}: {e}")),
                }
            }
        }
        // Items an earlier version set and this one doesn't: put them back.
        for h in &held {
            let (k, n) = (
                h["key"].as_str().unwrap_or_default(),
                h["name"].as_str().unwrap_or_default(),
            );
            if !items.iter().any(|i| same_target(i, k, n)) {
                match restore(sys, h) {
                    Ok(()) => changed = true,
                    Err(e) => {
                        errors.push(format!("restoring {k}\\{n}: {e}"));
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
        for item in record["items"].as_array().into_iter().flatten() {
            restore(sys, item).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;

    const K: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization";

    #[test]
    fn sets_restores_and_deletes() {
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(K, "NoLockScreen", &RegValue::Dword(0)).unwrap();
        let v = json!({"values": [
            {"key": K, "name": "NoLockScreen", "type": "dword", "data": 1},
            {"key": K, "name": "LockScreenImage", "type": "string", "data": "C:\\img.jpg"}
        ]});
        let a = Registry.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Applied);
        assert_eq!(
            sys.reg_get(K, "NoLockScreen").unwrap(),
            Some(RegValue::Dword(1))
        );
        let rec = a.record.unwrap();
        assert_eq!(
            Registry.apply(&sys, "default", &v, Some(&rec)).state,
            SettingState::Compliant
        );

        // Dropping one item restores it; the remaining one keeps its original "before".
        let v2 = json!({"values": [{"key": K, "name": "LockScreenImage", "type": "string", "data": "C:\\other.jpg"}]});
        let a2 = Registry.apply(&sys, "default", &v2, Some(&rec));
        assert_eq!(
            sys.reg_get(K, "NoLockScreen").unwrap(),
            Some(RegValue::Dword(0))
        );
        let rec2 = a2.record.unwrap();
        assert_eq!(rec2["items"][0]["before"], Value::Null);
        Registry.remove(&sys, &rec2).unwrap();
        assert_eq!(sys.reg_get(K, "LockScreenImage").unwrap(), None);
    }

    #[test]
    fn only_hklm() {
        let sys = FakeSys::new(Platform::Windows);
        let a = Registry.apply(
            &sys,
            "default",
            &json!({"values": [{"key": "HKCU\\X", "name": "a", "type": "dword", "data": 1}]}),
            None,
        );
        assert_eq!(a.state, SettingState::Failed);
    }
}
