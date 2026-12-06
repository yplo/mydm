// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.security_policy@1`: the Security Settings part of local group policy
//! (docs/contracts/v1.md §16; PLAN.md, "Windows group policy without a domain"):
//! account policies and local account options (`secedit`, `[System Access]`), user rights
//! (`secedit`, `[Privilege Rights]`), advanced audit policy (`auditpol`, by subcategory GUID, so
//! it works in every display language) and registry-based security options (through the
//! `windows.registry@1` code). The value each item had before the agent first changed it is
//! recorded and put back when the item or the setting is dropped.

use super::password::decode_inf;
use super::registry::Registry;
use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub struct SecurityPolicy;

const ACCESS: &str = "System Access";
const RIGHTS: &str = "Privilege Rights";
const STRING_KEYS: [&str; 2] = ["NewAdministratorName", "NewGuestName"];

/// Where secedit and auditpol write their files. Created when missing: an agent run outside the
/// installed service (a lab copy, `--dir` elsewhere) has no `%ProgramData%\MDM`, and secedit then
/// fails without a message (found on a fresh Windows Server 2025 VM, 1 Dec 2026).
fn mdm_dir() -> PathBuf {
    let dir =
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()))
            .join("MyDM");
    #[cfg(all(windows, not(test)))]
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Every `[Section]` of an INF as key → value (values as written, trimmed).
pub fn parse_inf(inf: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut out: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut cur: Option<String> = None;
    for line in inf.lines() {
        let t = line.trim();
        if let Some(name) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            cur = Some(name.to_string());
            out.entry(name.to_string()).or_default();
            continue;
        }
        if let (Some(c), Some((k, v))) = (&cur, t.split_once('=')) {
            out.entry(c.clone())
                .or_default()
                .insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

/// A user-rights list as a comparable set: `*S-1-…` upper case.
fn rights_set(v: &str) -> BTreeSet<String> {
    v.split(',')
        .map(|s| s.trim().trim_start_matches('*').to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .map(|s| format!("*{s}"))
        .collect()
}

fn rights_text(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join(",")
}

/// `[System Access]` and `[Privilege Rights]` values the setting asks for.
fn desired(v: &Value) -> Result<BTreeMap<&'static str, BTreeMap<String, String>>, String> {
    let mut access = BTreeMap::new();
    for (k, x) in v["account"].as_object().into_iter().flatten() {
        if !k.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(format!("invalid account policy name {k:?}"));
        }
        let text = match x {
            Value::Bool(b) => u8::from(*b).to_string(),
            Value::Number(n) if n.is_i64() => n.to_string(),
            Value::String(s) if STRING_KEYS.contains(&k.as_str()) => {
                if s.is_empty() || s.len() > 20 || s.contains(['"', '\r', '\n', '[', ']', '=']) {
                    return Err(format!("{k}: not a usable account name"));
                }
                format!("\"{s}\"")
            }
            _ => return Err(format!("{k}: unexpected value {x}")),
        };
        access.insert(k.clone(), text);
    }
    let mut rights = BTreeMap::new();
    for r in v["user_rights"].as_array().into_iter().flatten() {
        let right = r["right"].as_str().unwrap_or_default();
        if !right.starts_with("Se") || !right.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(format!("invalid user right {right:?}"));
        }
        let mut set = BTreeSet::new();
        for p in r["principals"].as_array().into_iter().flatten() {
            let p = p.as_str().unwrap_or_default();
            let sid = p.trim_start_matches('*');
            let ok = sid.starts_with("S-1-")
                && sid.len() <= 200
                && sid[4..]
                    .split('-')
                    .all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
            if !ok {
                return Err(format!("{right}: {p:?} is not a SID (*S-1-…)"));
            }
            set.insert(format!("*{}", sid.to_ascii_uppercase()));
        }
        rights.insert(right.to_string(), rights_text(&set));
    }
    Ok(BTreeMap::from([(ACCESS, access), (RIGHTS, rights)]))
}

fn same_value(section: &str, a: &str, b: &str) -> bool {
    if section == RIGHTS {
        rights_set(a) == rights_set(b)
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

pub(crate) fn secedit_export(
    sys: &dyn Sys,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, String> {
    let path = mdm_dir().join("secpol-export.inf");
    let p = path.to_string_lossy().to_string();
    let o = sys
        .run(
            "secedit.exe",
            &[
                "/export",
                "/cfg",
                &p,
                "/areas",
                "SECURITYPOLICY",
                "USER_RIGHTS",
                "/quiet",
            ],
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
    Ok(parse_inf(&decode_inf(&b)))
}

fn secedit_configure(
    sys: &dyn Sys,
    values: &BTreeMap<&'static str, BTreeMap<String, String>>,
) -> Result<(), String> {
    let mut inf = String::from("[Unicode]\r\nUnicode=yes\r\n");
    let mut areas = vec![];
    for (section, area) in [(ACCESS, "SECURITYPOLICY"), (RIGHTS, "USER_RIGHTS")] {
        let Some(m) = values.get(section).filter(|m| !m.is_empty()) else {
            continue;
        };
        areas.push(area);
        inf += &format!("[{section}]\r\n");
        for (k, v) in m {
            inf += &format!("{k} = {v}\r\n");
        }
    }
    if areas.is_empty() {
        return Ok(());
    }
    inf += "[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n";
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(inf.encode_utf16().flat_map(|u| u.to_le_bytes()));
    let dir = mdm_dir();
    let cfg = dir.join("secpol-apply.inf");
    sys.write(&cfg, &bytes, 0o600).map_err(|e| e.to_string())?;
    let (c, db) = (
        cfg.to_string_lossy().to_string(),
        dir.join("secpol.sdb").to_string_lossy().to_string(),
    );
    let mut args = vec!["/configure", "/db", &db, "/cfg", &c, "/areas"];
    args.extend(areas);
    args.push("/quiet");
    let o = sys
        .run("secedit.exe", &args)
        .map_err(|e| format!("secedit: {e}"));
    let _ = sys.remove(&cfg);
    let _ = sys.remove(&dir.join("secpol.sdb"));
    let o = o?;
    if !o.ok() {
        return Err(format!("secedit /configure failed: {}", o.text()));
    }
    Ok(())
}

// ---- audit policy ----

/// Setting value as auditpol reports it: 0 none, 1 success, 2 failure, 3 both.
fn audit_code(s: &str) -> Option<u8> {
    match s {
        "none" => Some(0),
        "success" => Some(1),
        "failure" => Some(2),
        "success_and_failure" => Some(3),
        _ => None,
    }
}

pub(crate) fn guid(s: &str) -> Option<String> {
    let g = s.trim().trim_matches(['{', '}']).to_ascii_lowercase();
    (g.len() == 36
        && g.chars().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        }))
    .then_some(g)
}

/// `auditpol /get /category:* /r`: subcategory GUID → setting value. The CSV header names the
/// columns; "Setting Value" is a number in every language, the "Inclusion Setting" text is the
/// fallback for English systems.
pub fn parse_auditpol(csv: &str) -> BTreeMap<String, u8> {
    let mut out = BTreeMap::new();
    let mut lines = csv.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(header) = lines.next() else {
        return out;
    };
    let cols: Vec<&str> = header.split(',').map(str::trim).collect();
    let gi = cols
        .iter()
        .position(|c| c.eq_ignore_ascii_case("Subcategory GUID"));
    let vi = cols
        .iter()
        .position(|c| c.eq_ignore_ascii_case("Setting Value"));
    let ii = cols
        .iter()
        .position(|c| c.eq_ignore_ascii_case("Inclusion Setting"));
    for l in lines {
        let f: Vec<&str> = l.split(',').map(str::trim).collect();
        // The GUID column, or the first field that looks like one.
        let g = gi
            .and_then(|i| f.get(i))
            .and_then(|s| guid(s))
            .or_else(|| f.iter().find_map(|s| guid(s)));
        let Some(g) = g else { continue };
        let v = vi
            .and_then(|i| f.get(i))
            .and_then(|s| s.parse::<u8>().ok())
            .or_else(
                || match ii.and_then(|i| f.get(i)).map(|s| s.to_ascii_lowercase()) {
                    Some(s) if s == "success and failure" => Some(3),
                    Some(s) if s == "success" => Some(1),
                    Some(s) if s == "failure" => Some(2),
                    Some(s) if s == "no auditing" => Some(0),
                    _ => None,
                },
            );
        if let Some(v) = v.filter(|v| *v <= 3) {
            out.insert(g, v);
        }
    }
    out
}

/// The audit policy by subcategory GUID. `auditpol /backup` writes a CSV with the numeric
/// "Setting Value" column in every display language; `/get /r` (the fallback) leaves it out on
/// current Windows 11 builds, where only the English "Inclusion Setting" text can be read.
pub(crate) fn audit_get(sys: &dyn Sys) -> Result<BTreeMap<String, u8>, String> {
    let path = mdm_dir().join("auditpol-backup.csv");
    let p = path.to_string_lossy().to_string();
    let file = format!("/file:{p}");
    if let Ok(o) = sys.run("auditpol.exe", &["/backup", &file]) {
        if o.ok() {
            if let Ok(Some(b)) = sys.read(&path) {
                let _ = sys.remove(&path);
                let m = parse_auditpol(&decode_inf(&b));
                if !m.is_empty() {
                    return Ok(m);
                }
            }
        }
    }
    let o = sys
        .run("auditpol.exe", &["/get", "/category:*", "/r"])
        .map_err(|e| format!("auditpol: {e}"))?;
    if !o.ok() {
        return Err(format!("auditpol /get failed: {}", o.text()));
    }
    Ok(parse_auditpol(&o.stdout))
}

fn audit_set(sys: &dyn Sys, g: &str, v: u8) -> Result<(), String> {
    let sub = format!("/subcategory:{{{g}}}");
    let s = if v & 1 != 0 {
        "/success:enable"
    } else {
        "/success:disable"
    };
    let f = if v & 2 != 0 {
        "/failure:enable"
    } else {
        "/failure:disable"
    };
    match sys.run("auditpol.exe", &["/set", &sub, s, f]) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("auditpol /set {g}: {}", o.text())),
        Err(e) => Err(format!("auditpol: {e}")),
    }
}

// ---- registry options ----

fn options_value(v: &Value) -> Value {
    let items: Vec<Value> = v["security_options"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|i| {
            let mut i = i.clone();
            let key = i["key"]
                .as_str()
                .unwrap_or_default()
                .trim_matches('\\')
                .to_string();
            // Keys are below HKLM; a key naming a hive is refused by the registry code.
            i["key"] = json!(if key.to_ascii_uppercase().starts_with("HK") {
                format!("bad:{key}")
            } else {
                format!("HKLM\\{key}")
            });
            i
        })
        .collect();
    json!({"values": items})
}

impl Plugin for SecurityPolicy {
    fn name(&self) -> &'static str {
        "windows.security_policy"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let want = match desired(value) {
            Ok(w) => w,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let mut errors = vec![];
        let mut changed = false;
        let mut record = prev.cloned().unwrap_or_else(|| json!({}));

        // secedit: account policy and user rights.
        let held: BTreeMap<String, Map<String, Value>> = [ACCESS, RIGHTS]
            .iter()
            .map(|s| {
                (
                    s.to_string(),
                    record["secedit"][*s]
                        .as_object()
                        .cloned()
                        .unwrap_or_default(),
                )
            })
            .collect();
        let needs_secedit =
            want.values().any(|m| !m.is_empty()) || held.values().any(|m| !m.is_empty());
        if needs_secedit {
            match secedit_export(sys) {
                Err(e) => errors.push(e),
                Ok(cur) => {
                    let mut apply: BTreeMap<&'static str, BTreeMap<String, String>> =
                        BTreeMap::new();
                    let mut new_held = json!({});
                    for section in [ACCESS, RIGHTS] {
                        let cur_s = cur.get(section).cloned().unwrap_or_default();
                        let want_s = &want[section];
                        let mut keep = Map::new();
                        for (k, v) in want_s {
                            let now = cur_s.get(k);
                            // What the PC had before the agent's first change (null: not set).
                            let before = held[section]
                                .get(k)
                                .cloned()
                                .unwrap_or_else(|| now.map(|n| json!(n)).unwrap_or(Value::Null));
                            keep.insert(k.clone(), before);
                            let same = match now {
                                Some(n) => same_value(section, n, v),
                                None => section == RIGHTS && v.is_empty(),
                            };
                            if !same {
                                apply
                                    .entry(section)
                                    .or_default()
                                    .insert(k.clone(), v.clone());
                            }
                        }
                        // Dropped items: put back what was there.
                        for (k, before) in &held[section] {
                            if want_s.contains_key(k) {
                                continue;
                            }
                            let back = match before {
                                Value::String(s) => s.clone(),
                                // A right nobody held: nobody again. An account value that
                                // wasn't in the export has nothing to go back to.
                                _ if section == RIGHTS => String::new(),
                                _ => continue,
                            };
                            if !cur_s.get(k).is_some_and(|n| same_value(section, n, &back)) {
                                apply.entry(section).or_default().insert(k.clone(), back);
                            }
                        }
                        new_held[section] = Value::Object(keep);
                    }
                    record["secedit"] = new_held;
                    if !apply.is_empty() {
                        match secedit_configure(sys, &apply) {
                            Ok(()) => changed = true,
                            Err(e) => errors.push(e),
                        }
                    }
                }
            }
        }

        // auditpol: advanced audit policy.
        let mut want_audit = BTreeMap::new();
        for a in value["audit"].as_array().into_iter().flatten() {
            match (
                a["subcategory"].as_str().and_then(guid),
                a["audit"].as_str().and_then(audit_code),
            ) {
                (Some(g), Some(c)) => {
                    want_audit.insert(g, c);
                }
                _ => errors.push(format!("invalid audit item {a}")),
            }
        }
        let held_audit = record["audit"].as_object().cloned().unwrap_or_default();
        if !want_audit.is_empty() || !held_audit.is_empty() {
            match audit_get(sys) {
                Err(e) => errors.push(e),
                Ok(cur) => {
                    let mut keep = Map::new();
                    for (g, c) in &want_audit {
                        let before = held_audit
                            .get(g)
                            .cloned()
                            .unwrap_or_else(|| cur.get(g).map(|v| json!(v)).unwrap_or(json!(0)));
                        keep.insert(g.clone(), before);
                        if cur.get(g) != Some(c) {
                            match audit_set(sys, g, *c) {
                                Ok(()) => changed = true,
                                Err(e) => errors.push(e),
                            }
                        }
                    }
                    for (g, before) in &held_audit {
                        if want_audit.contains_key(g) {
                            continue;
                        }
                        let b = before.as_u64().unwrap_or(0) as u8;
                        if cur.get(g) != Some(&b) {
                            match audit_set(sys, g, b) {
                                Ok(()) => changed = true,
                                Err(e) => {
                                    errors.push(e);
                                    keep.insert(g.clone(), before.clone());
                                }
                            }
                        }
                    }
                    record["audit"] = Value::Object(keep);
                }
            }
        }

        // Registry-based security options.
        let opts = options_value(value);
        let held_opts = record.get("options").cloned();
        if !opts["values"].as_array().is_some_and(Vec::is_empty) || held_opts.is_some() {
            let a = Registry.apply(sys, "security_options", &opts, held_opts.as_ref());
            match a.state {
                SettingState::Applied => changed = true,
                SettingState::Failed => errors.push(a.detail.unwrap_or_default()),
                _ => {}
            }
            record["options"] = a.record.unwrap_or(Value::Null);
        }

        let record = Some(record);
        if errors.is_empty() {
            Applied::ok(changed, record)
        } else {
            Applied::failed(errors.join("; "), record)
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        // Applying an empty setting puts every held item back.
        let a = self.apply(sys, "default", &json!({}), Some(record));
        match a.state {
            SettingState::Failed => Err(a.detail.unwrap_or_default()),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{FakeSys, RegValue};

    const LOGON: &str = "0cce9215-69ae-11d9-bed3-505054503030";

    fn export(sys: &FakeSys, access: &str, rights: &str) {
        let inf = format!(
            "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\n{access}[Event Audit]\r\n[Privilege Rights]\r\n{rights}[Version]\r\n"
        );
        let mut b = vec![0xFF, 0xFE];
        b.extend(inf.encode_utf16().flat_map(|u| u.to_le_bytes()));
        sys.files
            .lock()
            .unwrap()
            .insert(mdm_dir().join("secpol-export.inf"), b);
    }

    fn configured(sys: &FakeSys) -> Vec<String> {
        sys.ran()
            .into_iter()
            .filter(|c| {
                c.starts_with("secedit.exe /configure") || c.starts_with("auditpol.exe /set")
            })
            .collect()
    }

    const AUDIT_CSV: &str = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\nPC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success,,1\r\nPC,System,Logoff,{0CCE9216-69AE-11D9-BED3-505054503030},Success,,1\r\n";

    #[test]
    fn parses_inf_and_auditpol() {
        let m = parse_inf("[System Access]\r\nMinimumPasswordLength = 8\r\nNewGuestName = \"Guest\"\r\n[Privilege Rights]\r\nSeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-545\r\n");
        assert_eq!(m[ACCESS]["NewGuestName"], "\"Guest\"");
        assert!(same_value(
            RIGHTS,
            &m[RIGHTS]["SeShutdownPrivilege"],
            "*s-1-5-32-545,*S-1-5-32-544"
        ));
        let a = parse_auditpol(AUDIT_CSV);
        assert_eq!(a[LOGON], 1);
        // Windows 11 /get /r: no Setting Value column, English text read instead.
        let w11 = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\r\nPC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,\r\r\n";
        assert_eq!(parse_auditpol(w11)[LOGON], 3);
        // Localised text with no Setting Value column: the GUID is still found, the value isn't guessed.
        assert!(parse_auditpol(
            "A,B,C,D,E\r\nPC,System,Anmelden,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg\r\n"
        )
        .is_empty());
    }

    #[test]
    fn applies_checks_drift_and_restores() {
        let sys = FakeSys::new(Platform::Windows);
        export(
            &sys,
            "MinimumPasswordLength = 0\r\nEnableGuestAccount = 1\r\n",
            "SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-545\r\n",
        );
        sys.answer("secedit.exe", 0, "");
        sys.answer("auditpol.exe", 0, AUDIT_CSV);
        sys.reg_set(
            r"HKLM\System\CurrentControlSet\Control\Lsa",
            "LimitBlankPasswordUse",
            &RegValue::Dword(0),
        )
        .unwrap();
        let v = json!({
            "account": {"MinimumPasswordLength": 12, "EnableGuestAccount": false, "NewGuestName": "Visitor"},
            "user_rights": [{"right": "SeShutdownPrivilege", "principals": ["*S-1-5-32-544"]},
                            {"right": "SeRemoteShutdownPrivilege", "principals": []}],
            "audit": [{"subcategory": LOGON, "audit": "success_and_failure"}],
            "security_options": [{"key": r"System\CurrentControlSet\Control\Lsa", "name": "LimitBlankPasswordUse", "type": "dword", "data": 1}]
        });
        let r = SecurityPolicy.apply(&sys, "default", &v, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        let c = configured(&sys);
        assert_eq!(c.len(), 2, "{c:?}");
        assert!(c[0].contains("/areas SECURITYPOLICY USER_RIGHTS"), "{c:?}");
        assert!(c[1].contains(
            "/subcategory:{0cce9215-69ae-11d9-bed3-505054503030} /success:enable /failure:enable"
        ));
        assert_eq!(
            sys.reg_get(
                r"HKLM\System\CurrentControlSet\Control\Lsa",
                "LimitBlankPasswordUse"
            )
            .unwrap(),
            Some(RegValue::Dword(1))
        );
        let rec = r.record.unwrap();
        assert_eq!(rec["secedit"][ACCESS]["MinimumPasswordLength"], "0");
        assert_eq!(rec["secedit"][ACCESS]["NewGuestName"], Value::Null);
        assert_eq!(
            rec["secedit"][RIGHTS]["SeRemoteShutdownPrivilege"],
            Value::Null
        );
        assert_eq!(rec["audit"][LOGON], 1);

        // The PC now matches (rights in another order and case): compliant, nothing runs.
        export(&sys, "MinimumPasswordLength = 12\r\nEnableGuestAccount = 0\r\nNewGuestName = \"Visitor\"\r\n", "SeShutdownPrivilege = *s-1-5-32-544\r\n");
        sys.answer(
            "auditpol.exe",
            0,
            &AUDIT_CSV.replace(
                "Success,,1\r\nPC,System,Logoff",
                "Success and Failure,,3\r\nPC,System,Logoff",
            ),
        );
        let n = configured(&sys).len();
        let r2 = SecurityPolicy.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(r2.state, SettingState::Compliant, "{:?}", r2.detail);
        assert_eq!(configured(&sys).len(), n);

        // Unenroll: the old values go back.
        export(&sys, "MinimumPasswordLength = 12\r\nEnableGuestAccount = 0\r\nNewGuestName = \"Visitor\"\r\n", "SeShutdownPrivilege = *s-1-5-32-544\r\n");
        SecurityPolicy.remove(&sys, &r2.record.unwrap()).unwrap();
        let c = configured(&sys);
        let inf_written = c.iter().any(|x| x.starts_with("secedit.exe /configure"));
        assert!(inf_written);
        assert!(
            c.last()
                .unwrap()
                .contains("/success:enable /failure:disable"),
            "{c:?}"
        );
        assert_eq!(
            sys.reg_get(
                r"HKLM\System\CurrentControlSet\Control\Lsa",
                "LimitBlankPasswordUse"
            )
            .unwrap(),
            Some(RegValue::Dword(0))
        );
    }

    #[test]
    fn refuses_bad_values() {
        let sys = FakeSys::new(Platform::Windows);
        for v in [
            json!({"user_rights": [{"right": "SeShutdownPrivilege", "principals": ["Guest"]}]}),
            json!({"account": {"NewGuestName": "a\"b"}}),
            json!({"account": {"Min Length": 1}}),
        ] {
            assert_eq!(
                SecurityPolicy.apply(&sys, "default", &v, None).state,
                SettingState::Failed,
                "{v}"
            );
        }
    }
}
