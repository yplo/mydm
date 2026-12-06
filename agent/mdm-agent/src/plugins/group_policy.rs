// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.group_policy@1`: local group policy without a domain (PLAN.md, "Windows group policy
//! without a domain"): the agent writes the local `Registry.pol` (machine, or the one for all
//! users) natively, bumps `gpt.ini` so Windows sees a new version, and runs `gpupdate`. Settings
//! then show in the Local Group Policy Editor and `gpresult` as normal policy.
//!
//! Only the agent's own entries are touched: the entry each one replaced is recorded, so dropping
//! the setting (or a value from it) restores the file. Drift: the file is checked every sync, and
//! for machine policy also the live HKLM value, which `gpupdate /force` puts back.

use super::regpol::{self, Entry};
use super::{Applied, Plugin};
use crate::sys::{RegValue, Sys};
use mdm_core::Platform;
use serde_json::{json, Value};
use std::path::Path;

pub struct GroupPolicy;

pub(super) const GP_DIR: &str = r"C:\Windows\System32\GroupPolicy";
/// Registry client-side extension and its admin-templates tool (machine and user snap-ins).
const CSE_MACHINE: &str =
    "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]";
const CSE_USER: &str =
    "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F73-3407-48AE-BA88-E8213C6761F1}]";

pub(super) fn pol_path(machine: bool) -> String {
    format!(
        r"{GP_DIR}\{}\Registry.pol",
        if machine { "Machine" } else { "User" }
    )
}

pub(super) fn wanted(item: &Value) -> Result<Entry, String> {
    let key = item["key"]
        .as_str()
        .unwrap_or_default()
        .trim_matches('\\')
        .to_string();
    let name = item["name"].as_str().unwrap_or_default().to_string();
    let hive = key
        .split('\\')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    if key.is_empty() || key.len() > 255 || hive.starts_with("HK") || key.contains('\0') {
        return Err(format!(
            "invalid key {key:?} (relative to HKLM or HKCU, without the hive)"
        ));
    }
    if name.len() > 255 || name.starts_with("**") || name.contains('\0') {
        return Err(format!("invalid value name {name:?}"));
    }
    let d = &item["data"];
    let (ty, data) = match item["type"].as_str() {
        Some("dword") => (
            regpol::REG_DWORD,
            u32::try_from(d.as_u64().ok_or("dword data must be a number")?)
                .map_err(|_| "dword out of range")?
                .to_le_bytes()
                .to_vec(),
        ),
        Some("qword") => (
            regpol::REG_QWORD,
            d.as_u64()
                .ok_or("qword data must be a number")?
                .to_le_bytes()
                .to_vec(),
        ),
        Some("string") => (
            regpol::REG_SZ,
            regpol::string_data(d.as_str().ok_or("string data")?),
        ),
        Some("expand_string") => (
            regpol::REG_EXPAND_SZ,
            regpol::string_data(d.as_str().ok_or("string data")?),
        ),
        Some("multi_string") => (
            regpol::REG_MULTI_SZ,
            regpol::multi_string_data(
                &d.as_array()
                    .ok_or("multi_string data must be a list")?
                    .iter()
                    .map(|s| s.as_str().map(String::from).ok_or("strings only"))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        ),
        // A list policy replaces the whole key: `**delvals.` first (windows.admin_templates@1).
        Some("delete_all") => {
            return Ok(Entry {
                key,
                value: "**delvals.".into(),
                ty: regpol::REG_SZ,
                data: regpol::string_data(" "),
            })
        }
        // "Disabled"/"Not configured" that removes a value an older policy set.
        Some("delete") => {
            return Ok(Entry {
                key,
                value: format!("**del.{name}"),
                ty: regpol::REG_SZ,
                data: regpol::string_data(" "),
            })
        }
        t => return Err(format!("unknown type {t:?}")),
    };
    Ok(Entry {
        key,
        value: name,
        ty,
        data,
    })
}

fn same(a: &Entry, key: &str, value: &str) -> bool {
    a.key.eq_ignore_ascii_case(key) && a.value.eq_ignore_ascii_case(value)
}

fn entry_json(e: &Entry) -> Value {
    json!({"key": e.key, "value": e.value, "ty": e.ty, "data": hex::encode(&e.data)})
}

fn entry_from(v: &Value) -> Option<Entry> {
    Some(Entry {
        key: v["key"].as_str()?.to_string(),
        value: v["value"].as_str()?.to_string(),
        ty: u32::try_from(v["ty"].as_u64()?).ok()?,
        data: hex::decode(v["data"].as_str()?).ok()?,
    })
}

/// `gpt.ini` with the version bumped (machine: low word, user: high word) and the registry
/// extension listed.
pub fn bump_gpt(ini: &str, machine: bool) -> String {
    let mut version: u32 = 0;
    let (ext_key, cse) = if machine {
        ("gPCMachineExtensionNames", CSE_MACHINE)
    } else {
        ("gPCUserExtensionNames", CSE_USER)
    };
    let mut ext: Option<String> = None;
    let mut others = vec![];
    for line in ini.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("Version=") {
            version = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix(&format!("{ext_key}=")) {
            ext = Some(v.trim().to_string());
        } else if !l.is_empty() && !l.eq_ignore_ascii_case("[General]") {
            others.push(line.to_string());
        }
    }
    let (user, mach) = (version >> 16, version & 0xffff);
    let version = if machine {
        (user << 16) | ((mach + 1) & 0xffff)
    } else {
        (((user + 1) & 0xffff) << 16) | mach
    };
    let ext = match ext {
        Some(e) if e.contains(&cse[1..cse.len() - 1]) => e,
        Some(e) if !e.is_empty() => format!("{e}{cse}"),
        _ => cse.to_string(),
    };
    let mut out = String::from("[General]\r\n");
    for l in others {
        out += &l;
        out += "\r\n";
    }
    out += &format!("{ext_key}={ext}\r\nVersion={version}\r\n");
    out
}

fn write_policy(sys: &dyn Sys, machine: bool, entries: &[Entry]) -> Result<(), String> {
    sys.write(
        Path::new(&pol_path(machine)),
        &regpol::encode(entries),
        0o644,
    )
    .map_err(|e| e.to_string())?;
    let gpt = format!(r"{GP_DIR}\gpt.ini");
    let ini = sys
        .read_string(Path::new(&gpt))
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    sys.write(Path::new(&gpt), bump_gpt(&ini, machine).as_bytes(), 0o644)
        .map_err(|e| e.to_string())?;
    refresh(sys, machine)
}

fn refresh(sys: &dyn Sys, machine: bool) -> Result<(), String> {
    let target = if machine {
        "/target:computer"
    } else {
        "/target:user"
    };
    match sys.run("gpupdate.exe", &[target, "/force"]) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("gpupdate: {}", o.text())),
        Err(e) => Err(format!("gpupdate: {e}")),
    }
}

fn read_entries(sys: &dyn Sys, machine: bool) -> Result<Vec<Entry>, String> {
    match sys.read(Path::new(&pol_path(machine))) {
        Ok(Some(b)) => regpol::decode(&b),
        Ok(None) => Ok(vec![]),
        Err(e) => Err(e.to_string()),
    }
}

/// The live HKLM value matches the entry (machine policy only; deletes are not checked).
pub(super) fn live_matches(sys: &dyn Sys, e: &Entry) -> bool {
    if e.value.starts_with("**") {
        return true;
    }
    let key = format!(r"HKLM\{}", e.key);
    let got = sys.reg_get(&key, &e.value).ok().flatten();
    let utf16 = |d: &[u8]| {
        let u: Vec<u16> = d
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]))
            .collect();
        String::from_utf16_lossy(&u)
            .trim_end_matches('\0')
            .to_string()
    };
    match (e.ty, got) {
        (regpol::REG_DWORD, Some(RegValue::Dword(v))) => e.data == v.to_le_bytes(),
        (regpol::REG_QWORD, Some(RegValue::Qword(v))) => e.data == v.to_le_bytes(),
        (regpol::REG_SZ, Some(RegValue::String(v)))
        | (regpol::REG_EXPAND_SZ, Some(RegValue::ExpandString(v))) => utf16(&e.data) == v,
        (regpol::REG_MULTI_SZ, Some(RegValue::MultiString(_))) => true,
        _ => false,
    }
}

/// Bring one Registry.pol (machine or users) to `want`, keeping everything else in the file.
/// `held` is what an earlier run of the same setting managed (with what each entry replaced);
/// entries it held and `want` drops are put back. Returns the new held items and whether
/// anything changed; on error the items are still returned so the record stays complete.
pub(super) fn apply_entries(
    sys: &dyn Sys,
    machine: bool,
    want: &[Entry],
    held: &[Value],
) -> (Vec<Value>, Result<bool, String>) {
    let mut entries = match read_entries(sys, machine) {
        Ok(e) => e,
        Err(e) => return (held.to_vec(), Err(e)),
    };
    let original = entries.clone();
    let mut items: Vec<Value> = vec![];
    // Values an earlier version of this setting managed and this one doesn't: put back.
    for h in held {
        let (k, v) = (
            h["key"].as_str().unwrap_or_default(),
            h["value"].as_str().unwrap_or_default(),
        );
        if want.iter().any(|w| same(w, k, v)) {
            continue;
        }
        entries.retain(|e| !same(e, k, v));
        match entry_from(&h["before"]) {
            Some(b) => entries.push(b),
            // Nobody had set it: clear the live value too, as remove_items does.
            None if machine && !v.starts_with("**") => {
                let _ = sys.reg_delete(&format!(r"HKLM\{k}"), v);
            }
            None => {}
        }
    }
    for w in want {
        let before = held
            .iter()
            .find(|h| {
                same(
                    w,
                    h["key"].as_str().unwrap_or_default(),
                    h["value"].as_str().unwrap_or_default(),
                )
            })
            .map(|h| h["before"].clone())
            .unwrap_or_else(|| {
                entries
                    .iter()
                    .find(|e| same(e, &w.key, &w.value))
                    .map(entry_json)
                    .unwrap_or(Value::Null)
            });
        items.push(json!({"key": w.key, "value": w.value, "before": before}));
        match entries.iter_mut().find(|e| same(e, &w.key, &w.value)) {
            Some(e) => *e = w.clone(),
            None => entries.push(w.clone()),
        }
    }
    if entries != original {
        return (items, write_policy(sys, machine, &entries).map(|()| true));
    }
    // File is right; machine values changed in the registry by hand come back with a refresh.
    if machine && !want.iter().all(|w| live_matches(sys, w)) {
        let r = match refresh(sys, machine) {
            Ok(()) if want.iter().all(|w| live_matches(sys, w)) => Ok(true),
            Ok(()) => Err("gpupdate ran but the registry still differs".to_string()),
            Err(e) => Err(e),
        };
        return (items, r);
    }
    (items, Ok(false))
}

/// Undo `items` (from [`apply_entries`]) in one Registry.pol.
pub(super) fn remove_items(sys: &dyn Sys, machine: bool, items: &[Value]) -> Result<(), String> {
    let mut entries = read_entries(sys, machine)?;
    let original = entries.clone();
    for h in items {
        let (k, v) = (
            h["key"].as_str().unwrap_or_default(),
            h["value"].as_str().unwrap_or_default(),
        );
        let at = entries.iter().position(|e| same(e, k, v));
        match (at, entry_from(&h["before"])) {
            (Some(i), Some(b)) => entries[i] = b,
            (Some(i), None) => {
                entries.remove(i);
                // A policy value the agent added stays in the registry after its entry goes:
                // remove it too, as Windows does when a GPO stops applying.
                if machine && !v.starts_with("**") {
                    let _ = sys.reg_delete(&format!(r"HKLM\{k}"), v);
                }
            }
            (None, Some(b)) => entries.push(b),
            (None, None) => {}
        }
    }
    if entries != original {
        write_policy(sys, machine, &entries)?;
    }
    Ok(())
}

impl Plugin for GroupPolicy {
    fn name(&self) -> &'static str {
        "windows.group_policy"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let machine = value["scope"].as_str() != Some("users");
        let mut want = vec![];
        for item in value["values"].as_array().into_iter().flatten() {
            match wanted(item) {
                Ok(e) => want.push(e),
                Err(e) => return Applied::failed(e, prev.cloned()),
            }
        }
        // The record: scope and, per managed (key, value), what the file had before (or null).
        let held: Vec<Value> = prev
            .filter(|p| p["machine"].as_bool() == Some(machine))
            .and_then(|p| p["items"].as_array().cloned())
            .unwrap_or_default();
        let (items, r) = apply_entries(sys, machine, &want, &held);
        let record = Some(json!({"machine": machine, "items": items}));
        match r {
            Ok(changed) => Applied::ok(changed, record),
            Err(e) => Applied::failed(e, record),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let machine = record["machine"].as_bool().unwrap_or(true);
        let items = record["items"].as_array().cloned().unwrap_or_default();
        remove_items(sys, machine, &items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::SettingState;

    const CAM: &str = r"Software\Policies\Microsoft\Windows\Personalization";

    #[test]
    fn writes_policy_keeps_foreign_entries_and_restores_them() {
        let sys = FakeSys::new(Platform::Windows);
        // Someone else's local policy, one value of which the MDM will override.
        let foreign = vec![
            Entry {
                key: r"Software\Policies\Other".into(),
                value: "Keep".into(),
                ty: regpol::REG_DWORD,
                data: 7u32.to_le_bytes().to_vec(),
            },
            Entry {
                key: CAM.into(),
                value: "NoLockScreenCamera".into(),
                ty: regpol::REG_DWORD,
                data: 0u32.to_le_bytes().to_vec(),
            },
        ];
        sys.files
            .lock()
            .unwrap()
            .insert(pol_path(true).into(), regpol::encode(&foreign));
        sys.put(
            &format!(r"{GP_DIR}\gpt.ini"),
            "[General]\r\nVersion=65537\r\n",
        );
        let v = json!({"values": [
            {"key": CAM, "name": "NoLockScreenCamera", "type": "dword", "data": 1},
            {"key": r"Software\Policies\Microsoft\Edge", "name": "HomepageLocation", "type": "string", "data": "https://intranet"},
        ]});
        let r = GroupPolicy.apply(&sys, "default", &v, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        let pol = regpol::decode(&sys.files.lock().unwrap()[Path::new(&pol_path(true))]).unwrap();
        assert_eq!(pol.len(), 3);
        assert_eq!(pol[1].data, 1u32.to_le_bytes());
        let gpt = sys.file(&format!(r"{GP_DIR}\gpt.ini")).unwrap();
        assert!(gpt.contains("Version=65538"), "{gpt}");
        assert!(gpt.contains(CSE_MACHINE));
        assert!(sys
            .ran()
            .contains(&"gpupdate.exe /target:computer /force".to_string()));
        // gpupdate put the values in the registry: compliant, nothing runs.
        sys.reg_set(
            &format!(r"HKLM\{CAM}"),
            "NoLockScreenCamera",
            &RegValue::Dword(1),
        )
        .unwrap();
        sys.reg_set(
            r"HKLM\Software\Policies\Microsoft\Edge",
            "HomepageLocation",
            &RegValue::String("https://intranet".into()),
        )
        .unwrap();
        let rec = r.record.unwrap();
        let n = sys.ran().len();
        assert_eq!(
            GroupPolicy.apply(&sys, "default", &v, Some(&rec)).state,
            SettingState::Compliant
        );
        assert_eq!(sys.ran().len(), n);
        // Changed by hand in the registry: a refresh is run.
        sys.reg_set(
            &format!(r"HKLM\{CAM}"),
            "NoLockScreenCamera",
            &RegValue::Dword(0),
        )
        .unwrap();
        let r2 = GroupPolicy.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(sys.ran().len(), n + 1);
        assert_eq!(
            r2.state,
            SettingState::Failed,
            "the fake gpupdate changes nothing"
        );
        // Undo: the foreign value comes back, the MDM's own entry goes.
        GroupPolicy.remove(&sys, &rec).unwrap();
        let pol = regpol::decode(&sys.files.lock().unwrap()[Path::new(&pol_path(true))]).unwrap();
        assert_eq!(pol, foreign);
        assert_eq!(
            sys.reg_get(r"HKLM\Software\Policies\Microsoft\Edge", "HomepageLocation")
                .unwrap(),
            None
        );
    }

    #[test]
    fn refuses_hives_and_instructions() {
        assert!(wanted(
            &json!({"key": r"HKLM\Software\X", "name": "a", "type": "dword", "data": 1})
        )
        .is_err());
        assert!(wanted(
            &json!({"key": r"Software\X", "name": "**del.a", "type": "dword", "data": 1})
        )
        .is_err());
        assert_eq!(
            wanted(&json!({"key": r"Software\X", "name": "a", "type": "delete"}))
                .unwrap()
                .value,
            "**del.a"
        );
    }

    #[test]
    fn gpt_ini_user_version_and_extensions() {
        let g = bump_gpt(
            "[General]\r\ngPCUserExtensionNames=[{AAA}{BBB}]\r\nVersion=3\r\ndisplayName=Local\r\n",
            false,
        );
        assert!(g.contains("Version=65539"), "{g}");
        assert!(
            g.contains(&format!("gPCUserExtensionNames=[{{AAA}}{{BBB}}]{CSE_USER}")),
            "{g}"
        );
        assert!(g.contains("displayName=Local"));
    }
}
