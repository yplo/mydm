// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.admin_templates@1`: Administrative Template policies by name (docs/contracts/v1.md
//! §16; PLAN.md, "Windows group policy without a domain"). The server resolved each policy into
//! registry values from the imported ADMX files; the agent never reads templates. It writes the
//! values of computer policies into the machine Registry.pol and those of user policies into the
//! one for all users, with the same keep-and-restore rules as `windows.group_policy@1`, and names
//! the policies that are not in effect in its report.

use super::group_policy::{apply_entries, live_matches, remove_items, wanted};
use super::regpol::Entry;
use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};

pub struct AdminTemplates;

struct Pol {
    title: String,
    machine: bool,
    entries: Vec<Entry>,
}

fn policies(value: &Value) -> Result<Vec<Pol>, String> {
    let mut out = vec![];
    for p in value["policies"].as_array().into_iter().flatten() {
        let id = p["id"].as_str().unwrap_or("?");
        let title = p["title"].as_str().filter(|t| !t.is_empty()).unwrap_or(id);
        let mut entries = vec![];
        for v in p["values"].as_array().into_iter().flatten() {
            entries.push(wanted(v).map_err(|e| format!("{title}: {e}"))?);
        }
        out.push(Pol {
            title: title.to_string(),
            machine: p["class"].as_str() != Some("user"),
            entries,
        });
    }
    Ok(out)
}

fn held(prev: Option<&Value>, class: &str) -> Vec<Value> {
    prev.and_then(|p| p[class].as_array().cloned())
        .unwrap_or_default()
}

impl Plugin for AdminTemplates {
    fn name(&self) -> &'static str {
        "windows.admin_templates"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let pols = match policies(value) {
            Ok(p) => p,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let mut record = json!({"machine": [], "user": []});
        let mut changed = false;
        let mut errors = vec![];
        for (class, machine) in [("machine", true), ("user", false)] {
            let want: Vec<Entry> = pols
                .iter()
                .filter(|p| p.machine == machine)
                .flat_map(|p| p.entries.iter().cloned())
                .collect();
            let held = held(prev, class);
            if want.is_empty() && held.is_empty() {
                continue;
            }
            let (items, r) = apply_entries(sys, machine, &want, &held);
            record[class] = json!(items);
            match r {
                Ok(c) => changed |= c,
                Err(e) => errors.push(e),
            }
        }
        let record = Some(record);
        if errors.is_empty() {
            return Applied::ok(changed, record);
        }
        // Name the computer policies whose values are not in effect.
        let off: Vec<&str> = pols
            .iter()
            .filter(|p| p.machine && !p.entries.iter().all(|e| live_matches(sys, e)))
            .map(|p| p.title.as_str())
            .collect();
        let mut detail = errors.join("; ");
        if !off.is_empty() {
            detail = format!(
                "not in effect: {}{}; {detail}",
                off.iter().take(10).copied().collect::<Vec<_>>().join(", "),
                if off.len() > 10 { ", …" } else { "" }
            );
        }
        Applied {
            state: SettingState::Failed,
            detail: Some(detail),
            record,
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        for (class, machine) in [("machine", true), ("user", false)] {
            let items = held(Some(record), class);
            if !items.is_empty() {
                remove_items(sys, machine, &items)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::group_policy::{pol_path, GP_DIR};
    use super::super::regpol;
    use super::*;
    use crate::sys::{FakeSys, RegValue};
    use std::path::Path;

    const K: &str = r"Software\Policies\Lab";

    fn value() -> Value {
        json!({"policies": [
            {"id": "MyDM.Lab:Camera", "class": "machine", "state": "enabled", "title": "Turn off the camera",
             "values": [{"key": K, "name": "NoCamera", "type": "dword", "data": 1}]},
            {"id": "MyDM.Lab:Sites", "class": "machine", "state": "enabled", "title": "Sites",
             "values": [{"key": r"Software\Policies\Lab\Sites", "name": "", "type": "delete_all"},
                        {"key": r"Software\Policies\Lab\Sites", "name": "1", "type": "string", "data": "a"}]},
            {"id": "MyDM.Lab:Banner", "class": "user", "state": "disabled", "title": "Banner",
             "values": [{"key": K, "name": "Banner", "type": "delete"}]}]})
    }

    fn pol(sys: &FakeSys, machine: bool) -> Vec<Entry> {
        regpol::decode(&sys.files.lock().unwrap()[Path::new(&pol_path(machine))]).unwrap()
    }

    #[test]
    fn writes_machine_and_user_policy_and_undoes_both() {
        let sys = FakeSys::new(Platform::Windows);
        sys.put(&format!(r"{GP_DIR}\gpt.ini"), "[General]\r\nVersion=0\r\n");
        let r = AdminTemplates.apply(&sys, "default", &value(), None);
        // The fake gpupdate sets nothing, so the live check fails; the files are right.
        let m = pol(&sys, true);
        assert_eq!(
            m.iter().map(|e| e.value.as_str()).collect::<Vec<_>>(),
            ["NoCamera", "**delvals.", "1"]
        );
        assert_eq!(pol(&sys, false)[0].value, "**del.Banner");
        let ran = sys.ran();
        assert!(ran.contains(&"gpupdate.exe /target:computer /force".to_string()));
        assert!(ran.contains(&"gpupdate.exe /target:user /force".to_string()));
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        let rec = r.record.unwrap();
        // gpupdate applied the values: compliant, nothing runs.
        sys.reg_set(&format!(r"HKLM\{K}"), "NoCamera", &RegValue::Dword(1))
            .unwrap();
        sys.reg_set(
            r"HKLM\Software\Policies\Lab\Sites",
            "1",
            &RegValue::String("a".into()),
        )
        .unwrap();
        let n = sys.ran().len();
        let again = AdminTemplates.apply(&sys, "default", &value(), Some(&rec));
        assert_eq!(again.state, SettingState::Compliant, "{:?}", again.detail);
        assert_eq!(sys.ran().len(), n);
        // Changed by hand and gpupdate can't fix it: the report names the policy.
        sys.reg_set(&format!(r"HKLM\{K}"), "NoCamera", &RegValue::Dword(0))
            .unwrap();
        let drift = AdminTemplates.apply(&sys, "default", &value(), Some(&rec));
        assert_eq!(drift.state, SettingState::Failed);
        assert!(
            drift
                .detail
                .as_deref()
                .unwrap()
                .starts_with("not in effect: Turn off the camera"),
            "{:?}",
            drift.detail
        );
        // Dropping one policy puts its entries back (none were there before).
        let mut fewer = value();
        fewer["policies"].as_array_mut().unwrap().remove(1);
        let r2 = AdminTemplates.apply(&sys, "default", &fewer, Some(&rec));
        assert_eq!(pol(&sys, true).len(), 1, "{:?}", r2.detail);
        assert_eq!(
            sys.reg_get(r"HKLM\Software\Policies\Lab\Sites", "1")
                .unwrap(),
            None,
            "the dropped policy's live value is gone too"
        );
        // Unenroll: both files are empty again.
        AdminTemplates.remove(&sys, &r2.record.unwrap()).unwrap();
        assert!(pol(&sys, true).is_empty());
        assert!(pol(&sys, false).is_empty());
    }
}
