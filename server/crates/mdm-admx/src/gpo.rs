// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Import of Microsoft's security baselines (PLAN.md, "Compliance configuration", Microsoft
//! security baselines): an admin uploads a Security Compliance Toolkit zip or one GPO backup
//! folder, and this module turns the GPOs in it into a policy template (template_format 1) with
//! the enforcing settings and an audit-mode `desktop.compliance_profile@1` testing every one.
//! MyDM never ships Microsoft's files; the site imports the release it wants.
//!
//! Read from each GPO backup (`…/DomainSysvol/GPO/…`): `Machine/registry.pol` and
//! `User/registry.pol` (`mdm_core::regpol`), `Machine/microsoft/windows nt/SecEdit/GptTmpl.inf`
//! (UTF-16 INI as `secedit` writes it) and `Machine/microsoft/windows nt/Audit/audit.csv`
//! (advanced audit policy). Anything MyDM has no setting for becomes a report-only rule (checked,
//! not changed) or, when it can't be checked either, a [`Skipped`] entry: never dropped silently.

use mdm_core::regpol::{self, Entry};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::Read;

/// The framework name rules carry in `references` (compliance by framework).
pub const FRAMEWORK: &str = "ms_security_baseline";

/// Rights `windows.security_policy@1` accepts (its schema's enum; `mdm-api` tests they match).
pub const USER_RIGHTS: &[&str] = &[
    "SeTrustedCredManAccessPrivilege",
    "SeNetworkLogonRight",
    "SeTcbPrivilege",
    "SeMachineAccountPrivilege",
    "SeIncreaseQuotaPrivilege",
    "SeInteractiveLogonRight",
    "SeRemoteInteractiveLogonRight",
    "SeBackupPrivilege",
    "SeChangeNotifyPrivilege",
    "SeSystemtimePrivilege",
    "SeTimeZonePrivilege",
    "SeCreatePagefilePrivilege",
    "SeCreateTokenPrivilege",
    "SeCreateGlobalPrivilege",
    "SeCreatePermanentPrivilege",
    "SeCreateSymbolicLinkPrivilege",
    "SeDebugPrivilege",
    "SeDenyNetworkLogonRight",
    "SeDenyBatchLogonRight",
    "SeDenyServiceLogonRight",
    "SeDenyInteractiveLogonRight",
    "SeDenyRemoteInteractiveLogonRight",
    "SeEnableDelegationPrivilege",
    "SeRemoteShutdownPrivilege",
    "SeAuditPrivilege",
    "SeImpersonatePrivilege",
    "SeIncreaseWorkingSetPrivilege",
    "SeIncreaseBasePriorityPrivilege",
    "SeLoadDriverPrivilege",
    "SeLockMemoryPrivilege",
    "SeBatchLogonRight",
    "SeServiceLogonRight",
    "SeSecurityPrivilege",
    "SeRelabelPrivilege",
    "SeSystemEnvironmentPrivilege",
    "SeDelegateSessionUserImpersonatePrivilege",
    "SeManageVolumePrivilege",
    "SeProfileSingleProcessPrivilege",
    "SeSystemProfilePrivilege",
    "SeUndockPrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeRestorePrivilege",
    "SeShutdownPrivilege",
    "SeSyncAgentPrivilege",
    "SeTakeOwnershipPrivilege",
];

/// `[System Access]` keys `windows.security_policy@1` `account` takes, with their schema range.
enum AccountKind {
    Int(i64, i64),
    Bool,
    Name,
}

fn account_kind(key: &str) -> Option<AccountKind> {
    use AccountKind::*;
    Some(match key {
        "MinimumPasswordLength" => Int(0, 14),
        "MaximumPasswordAge" => Int(-1, 999),
        "MinimumPasswordAge" => Int(0, 998),
        "PasswordHistorySize" => Int(0, 24),
        "LockoutBadCount" => Int(0, 999),
        "LockoutDuration" => Int(-1, 99999),
        "ResetLockoutCount" => Int(1, 99999),
        "PasswordComplexity"
        | "ClearTextPassword"
        | "AllowAdministratorLockout"
        | "EnableAdminAccount"
        | "EnableGuestAccount"
        | "LSAAnonymousNameLookup"
        | "ForceLogoffWhenHourExpire" => Bool,
        "NewAdministratorName" | "NewGuestName" => Name,
        _ => return None,
    })
}

/// Advanced audit subcategories are `{0CCE9210-…}` to `{0CCE924A-…}` (the schema's enum).
fn audit_subcategory(guid: &str) -> Option<String> {
    let g = guid
        .trim()
        .trim_matches(|c| c == '{' || c == '}')
        .to_ascii_lowercase();
    let n = g
        .strip_prefix("0cce92")?
        .strip_suffix("-69ae-11d9-bed3-505054503030")?;
    let n = u8::from_str_radix(n, 16).ok()?;
    (0x10..=0x4a).contains(&n).then_some(g)
}

/// The files of one GPO backup.
#[derive(Debug, Default, Clone)]
pub struct Gpo {
    /// Display name from `bkupInfo.xml` (e.g. "MSFT Windows 11 25H2 - Computer"), else the folder.
    pub name: String,
    pub machine_pol: Option<Vec<u8>>,
    pub user_pol: Option<Vec<u8>>,
    pub gpt_tmpl: Option<Vec<u8>>,
    pub audit_csv: Option<Vec<u8>>,
}

impl Gpo {
    fn is_empty(&self) -> bool {
        self.machine_pol.is_none()
            && self.user_pol.is_none()
            && self.gpt_tmpl.is_none()
            && self.audit_csv.is_none()
    }
}

const MAX_FILES: usize = 50_000;
const MAX_FILE: u64 = 16 << 20;
const MAX_TOTAL: u64 = 256 << 20;

/// What a path inside a backup is, by its part after `DomainSysvol/GPO/` (lower case).
enum Part {
    MachinePol,
    UserPol,
    GptTmpl,
    Audit,
}

fn part(rest: &str) -> Option<Part> {
    match rest {
        "machine/registry.pol" => Some(Part::MachinePol),
        "user/registry.pol" => Some(Part::UserPol),
        "machine/microsoft/windows nt/secedit/gpttmpl.inf" => Some(Part::GptTmpl),
        "machine/microsoft/windows nt/audit/audit.csv" => Some(Part::Audit),
        _ => None,
    }
}

/// Sorts files (path, bytes) into GPO backups. Paths use `/` or `\`; a backup is the folder above
/// `DomainSysvol`. Files outside a backup and other files in it are ignored.
pub fn collect<I: IntoIterator<Item = (String, Vec<u8>)>>(files: I) -> Vec<Gpo> {
    let mut by_dir: BTreeMap<String, Gpo> = BTreeMap::new();
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for (path, bytes) in files {
        let p = path.replace('\\', "/");
        let lower = p.to_ascii_lowercase();
        if let Some(dir) = lower.strip_suffix("bkupinfo.xml") {
            if let Some(n) = display_name(&bytes) {
                names.insert(dir.trim_end_matches('/').to_string(), n);
            }
            continue;
        }
        let Some(at) = lower.find("domainsysvol/gpo/") else {
            continue;
        };
        let Some(kind) = part(&lower[at + "domainsysvol/gpo/".len()..]) else {
            continue;
        };
        let dir = lower[..at].trim_end_matches('/').to_string();
        let g = by_dir.entry(dir.clone()).or_insert_with(|| Gpo {
            name: p[..at]
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("GPO")
                .to_string(),
            ..Default::default()
        });
        match kind {
            Part::MachinePol => g.machine_pol = Some(bytes),
            Part::UserPol => g.user_pol = Some(bytes),
            Part::GptTmpl => g.gpt_tmpl = Some(bytes),
            Part::Audit => g.audit_csv = Some(bytes),
        }
    }
    by_dir
        .into_iter()
        .filter(|(_, g)| !g.is_empty())
        .map(|(dir, mut g)| {
            if let Some(n) = names.remove(&dir) {
                g.name = n;
            }
            g
        })
        .collect()
}

/// `<GPODisplayName><![CDATA[…]]></GPODisplayName>` from `bkupInfo.xml` (UTF-8 or UTF-16).
fn display_name(bytes: &[u8]) -> Option<String> {
    let text = crate::decode_text(bytes).ok()?;
    let doc = roxmltree::Document::parse(&text).ok()?;
    let n = doc
        .descendants()
        .find(|n| n.tag_name().name() == "GPODisplayName")?
        .text()?
        .trim()
        .to_string();
    (!n.is_empty()).then_some(n)
}

/// The GPO backups in a Security Compliance Toolkit zip. Only the files [`collect`] needs are
/// read, each at most 16 MB and 256 MB in all.
pub fn from_zip(bytes: &[u8]) -> Result<Vec<Gpo>, String> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|e| format!("not a zip file: {e}"))?;
    if zip.len() > MAX_FILES {
        return Err("the zip has too many files".into());
    }
    let mut files = vec![];
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|e| format!("damaged zip: {e}"))?;
        if !f.is_file() {
            continue;
        }
        let name = f.name().replace('\\', "/");
        let lower = name.to_ascii_lowercase();
        let wanted = lower.ends_with("bkupinfo.xml")
            || lower
                .find("domainsysvol/gpo/")
                .is_some_and(|at| part(&lower[at + "domainsysvol/gpo/".len()..]).is_some());
        if !wanted {
            continue;
        }
        if f.size() > MAX_FILE {
            return Err(format!("{name}: too large"));
        }
        total += f.size();
        if total > MAX_TOTAL {
            return Err("the zip's policy files are too large".into());
        }
        let mut buf = Vec::with_capacity(f.size() as usize);
        f.by_ref()
            .take(MAX_FILE + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("{name}: {e}"))?;
        if buf.len() as u64 > MAX_FILE {
            return Err(format!("{name}: too large"));
        }
        files.push((name, buf));
    }
    let gpos = collect(files);
    if gpos.is_empty() {
        return Err("no GPO backup found (expected …/DomainSysvol/GPO/Machine/registry.pol, GptTmpl.inf or audit.csv)".into());
    }
    Ok(gpos)
}

/// `GptTmpl.inf`: `(section, key, value)` in file order. Comments (`;`) and blank lines skipped.
pub fn parse_inf(text: &str) -> Vec<(String, String, String)> {
    let mut out = vec![];
    let mut section = String::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with(';') {
            continue;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.trim().to_string();
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            out.push((section.clone(), k.trim().to_string(), v.trim().to_string()));
        } else {
            // `[Service General Setting]` lines have no `=`: `"Name",4,""`.
            out.push((section.clone(), l.to_string(), String::new()));
        }
    }
    out
}

/// One row of `audit.csv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    pub subcategory: String,
    pub guid: String,
    /// 0 none, 1 success, 2 failure, 3 both.
    pub value: u8,
}

/// `audit.csv` as the Group Policy editor writes it: `Machine Name,Policy Target,Subcategory,
/// Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value`. Rows without a
/// subcategory GUID (audit options) are left out.
pub fn parse_audit_csv(text: &str) -> Vec<AuditRow> {
    let mut out = vec![];
    let mut lines = text.lines();
    let Some(head) = lines.next() else {
        return out;
    };
    let cols: Vec<String> = split_csv(head)
        .into_iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let at = |name: &str| cols.iter().position(|c| c == name);
    let (Some(sub), Some(guid), Some(val)) = (
        at("subcategory"),
        at("subcategory guid"),
        at("setting value"),
    ) else {
        return out;
    };
    for line in lines {
        let f = split_csv(line);
        let (Some(s), Some(g), Some(v)) = (f.get(sub), f.get(guid), f.get(val)) else {
            continue;
        };
        if g.trim().is_empty() {
            continue;
        }
        let Ok(value) = v.trim().parse::<u8>() else {
            continue;
        };
        out.push(AuditRow {
            subcategory: s.trim().to_string(),
            guid: g.trim().to_string(),
            value,
        });
    }
    out
}

fn split_csv(line: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Something in the baseline MyDM neither sets nor checks, with the reason.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Skipped {
    pub gpo: String,
    pub item: String,
    pub reason: String,
}

/// The result of an import: a policy template plus what it couldn't carry.
#[derive(Debug, Clone, Serialize)]
pub struct Baseline {
    /// GPO names that went into it.
    pub gpos: Vec<String>,
    /// template_format 1: `{template_format, id, name, description, category, platforms, settings}`.
    pub template: Value,
    /// Rules in the compliance profile, how many are enforced by a setting of the template, how
    /// many only checked, and how many settings are enforced without a check (per-user values).
    pub rules: usize,
    pub enforced: usize,
    pub report_only: usize,
    pub enforced_unchecked: usize,
    pub skipped: Vec<Skipped>,
}

/// A setting id of one imported baseline: `prefix` with the baseline's own part of its template id
/// (`ms-baseline-windows-11-v25h2` gives `ms-admin-templates-windows-11-v25h2`), at most 100
/// characters.
pub fn setting_id(prefix: &str, template_id: &str) -> String {
    let own = template_id
        .strip_prefix("ms-baseline-")
        .unwrap_or(template_id);
    let mut id = format!("{prefix}-{own}");
    id.truncate(100);
    id.trim_end_matches('-').to_string()
}

/// Names the import: template id and name, and the release the rules cite.
#[derive(Debug, Clone)]
pub struct Options {
    pub id: String,
    pub name: String,
    /// e.g. "Windows 11 25H2"; rules cite `<release> / <setting path>`.
    pub release: String,
}

struct Builder {
    release: String,
    rules: Vec<Value>,
    rule_ids: BTreeMap<String, usize>,
    /// `windows.service@1` values by setting id.
    services: BTreeMap<String, Value>,
    machine: BTreeMap<(String, String), Value>,
    user: BTreeMap<(String, String), Value>,
    account: Map<String, Value>,
    rights: BTreeMap<String, Vec<String>>,
    audit: BTreeMap<String, String>,
    secopts: BTreeMap<(String, String), Value>,
    skipped: Vec<Skipped>,
    enforced: usize,
    report_only: usize,
}

impl Builder {
    fn skip(&mut self, gpo: &str, item: impl Into<String>, reason: impl Into<String>) {
        self.skipped.push(Skipped {
            gpo: gpo.to_string(),
            item: item.into(),
            reason: reason.into(),
        });
    }

    /// Adds a rule (a later GPO's rule for the same setting replaces the earlier one, as a later
    /// GPO wins in Windows).
    fn rule(&mut self, id: String, title: String, path: &str, check: Value, fix: Option<Value>) {
        let mut r = json!({
            "id": id,
            "title": title,
            "reference": path,
            "severity": "medium",
            "check": check,
            "references": [{"framework": FRAMEWORK, "id": format!("{} / {}", self.release, path)}],
        });
        if let Some(f) = fix {
            r["remediation"] = f;
        }
        if let Some(&i) = self.rule_ids.get(&id) {
            let was_fixed = self.rules[i].get("remediation").is_some();
            let is_fixed = r.get("remediation").is_some();
            self.count(was_fixed, -1);
            self.count(is_fixed, 1);
            self.rules[i] = r;
        } else {
            self.count(r.get("remediation").is_some(), 1);
            self.rule_ids.insert(id, self.rules.len());
            self.rules.push(r);
        }
    }

    fn count(&mut self, fixed: bool, d: isize) {
        let c = if fixed {
            &mut self.enforced
        } else {
            &mut self.report_only
        };
        *c = c.saturating_add_signed(d);
    }

    fn registry_pol(&mut self, gpo: &str, bytes: &[u8], user: bool) {
        let entries = match regpol::decode(bytes) {
            Ok(e) => e,
            Err(e) => {
                let file = if user { "User" } else { "Machine" };
                self.skip(gpo, format!("{file}/registry.pol"), e);
                return;
            }
        };
        for e in entries {
            self.pol_entry(gpo, e, user);
        }
    }

    fn pol_entry(&mut self, gpo: &str, e: Entry, user: bool) {
        let path = format!("{}\\{}", e.key, e.value);
        let hive = if user { "HKCU" } else { "HKLM" };
        if let Some(name) = e.value.strip_prefix("**del.") {
            let v = json!({"key": e.key, "name": name, "type": "delete"});
            let check = json!({"type": "registry", "hive": "HKLM", "key": e.key, "value_name": name, "expect": {"op": "absent"}});
            return self.pol_value(user, &e.key, name, v, check);
        }
        if e.value.starts_with("**") || e.value.is_empty() && e.data.is_empty() {
            // **delvals., **DeleteKeys, **SecureKey and bare keys: no MyDM setting deletes all
            // values of a key or sets key permissions.
            if !e.value.is_empty() {
                self.skip(
                    gpo,
                    format!("{hive}\\{path}"),
                    "registry instruction MyDM doesn't carry",
                );
            }
            return;
        }
        let (ty, data, expect) = match e.ty {
            regpol::REG_DWORD if e.data.len() >= 4 => {
                let v = u32::from_le_bytes(e.data[..4].try_into().unwrap()) as i64;
                ("dword", json!(v), json!({"op": "equals", "value": v}))
            }
            regpol::REG_QWORD if e.data.len() >= 8 => {
                let v = u64::from_le_bytes(e.data[..8].try_into().unwrap());
                let v = i64::try_from(v).unwrap_or(i64::MAX);
                ("qword", json!(v), json!({"op": "equals", "value": v}))
            }
            regpol::REG_SZ | regpol::REG_EXPAND_SZ => {
                let s = utf16_string(&e.data);
                let t = if e.ty == regpol::REG_SZ {
                    "string"
                } else {
                    "expand_string"
                };
                (t, json!(s), json!({"op": "equals", "value": s}))
            }
            regpol::REG_MULTI_SZ => {
                let items = utf16_multi(&e.data);
                (
                    "multi_string",
                    json!(items),
                    json!({"op": "set_equals", "values": items}),
                )
            }
            t => {
                self.skip(
                    gpo,
                    format!("{hive}\\{path}"),
                    format!("registry type {t} (only numbers and text are carried)"),
                );
                return;
            }
        };
        let v = json!({"key": e.key, "name": e.value, "type": ty, "data": data});
        let check = json!({"type": "registry", "hive": "HKLM", "key": e.key, "value_name": e.value, "expect": expect});
        let (key, name) = (e.key.clone(), e.value.clone());
        self.pol_value(user, &key, &name, v, check);
    }

    fn pol_value(&mut self, user: bool, key: &str, name: &str, v: Value, check: Value) {
        let k = (key.to_ascii_lowercase(), name.to_ascii_lowercase());
        if user {
            // Per-user values are enforced for every user; the agent can't check them per user.
            self.user.insert(k, v);
            return;
        }
        self.machine.insert(k, v.clone());
        let id = format!("reg:{}\\{}", key, name).to_ascii_lowercase();
        let title = format!("HKLM\\{key}\\{name}");
        let fix = json!({"setting_type": "windows.group_policy@1", "value": {"values": [v]}});
        self.rule(id, title, &format!("{key}\\{name}"), check, Some(fix));
    }

    fn gpt_tmpl(&mut self, gpo: &str, bytes: &[u8]) {
        let text = match crate::decode_text(bytes) {
            Ok(t) => t,
            Err(e) => return self.skip(gpo, "GptTmpl.inf", e),
        };
        for (section, key, value) in parse_inf(&text) {
            match section.as_str() {
                "Unicode" | "Version" => {}
                "System Access" => self.system_access(gpo, &key, &value),
                "Privilege Rights" => self.privilege(gpo, &key, &value),
                "Registry Values" => self.registry_value(gpo, &key, &value),
                "Service General Setting" => self.service(gpo, &key),
                "Kerberos Policy" => self.skip(
                    gpo,
                    format!("[Kerberos Policy] {key}"),
                    "applies to domain controllers only",
                ),
                other => self.skip(
                    gpo,
                    format!("[{other}] {key}"),
                    "security template section MyDM doesn't carry",
                ),
            }
        }
    }

    fn system_access(&mut self, gpo: &str, key: &str, value: &str) {
        let path = format!("Account policies / {key}");
        let id = format!("secedit:system access:{key}").to_ascii_lowercase();
        let unquoted = value.trim_matches('"').to_string();
        let n = value.parse::<i64>().ok();
        let check_val = match n {
            Some(n) => json!(n),
            None => json!(unquoted),
        };
        let check = json!({"type": "security_policy", "section": "System Access", "key": key,
                           "expect": {"op": "equals", "value": check_val}});
        let fix_value = match (account_kind(key), n) {
            (Some(AccountKind::Int(lo, hi)), Some(n)) if (lo..=hi).contains(&n) => Some(json!(n)),
            (Some(AccountKind::Bool), Some(n @ (0 | 1))) => Some(json!(n == 1)),
            (Some(AccountKind::Name), _)
                if (1..=20).contains(&unquoted.chars().count())
                    && !unquoted.contains(|c: char| "\"\\/[]:;|=,+*?<>@".contains(c)) =>
            {
                Some(json!(unquoted))
            }
            _ => None,
        };
        if fix_value.is_none() {
            self.skip_note(
                gpo,
                &path,
                "account policy value MyDM doesn't set; checked only",
            );
        }
        let fix = fix_value.map(|v| {
            self.account.insert(key.to_string(), v.clone());
            json!({"setting_type": "windows.security_policy@1", "value": {"account": {key: v}}})
        });
        self.rule(
            id,
            format!("Account policy {key} = {unquoted}"),
            &path,
            check,
            fix,
        );
    }

    fn privilege(&mut self, gpo: &str, right: &str, value: &str) {
        let sids: Vec<String> = value
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let path = format!("User rights / {right}");
        let id = format!("secedit:privilege rights:{right}").to_ascii_lowercase();
        let check = json!({"type": "security_policy", "section": "Privilege Rights", "key": right,
                           "expect": {"op": "set_equals", "values": sids}});
        let all_sids = sids.iter().all(|s| {
            let s = s.trim_start_matches('*');
            s.starts_with("S-1-")
                && s[4..]
                    .split('-')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        });
        let fix = if !USER_RIGHTS.contains(&right) {
            self.skip_note(gpo, &path, "user right MyDM doesn't set; checked only");
            None
        } else if !all_sids {
            self.skip_note(
                gpo,
                &path,
                "names an account by name, not SID; checked only",
            );
            None
        } else {
            let sids: Vec<String> = sids
                .iter()
                .map(|s| format!("*{}", s.trim_start_matches('*')))
                .collect();
            self.rights.insert(right.to_string(), sids.clone());
            Some(json!({"setting_type": "windows.security_policy@1",
                        "value": {"user_rights": [{"right": right, "principals": sids}]}}))
        };
        self.rule(id, format!("User right {right}"), &path, check, fix);
    }

    /// Report-only notes go in `skipped` too, so the preview says why a rule has no fix.
    fn skip_note(&mut self, gpo: &str, item: &str, reason: &str) {
        self.skip(gpo, item.to_string(), reason.to_string());
    }

    /// `MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse=4,1`.
    fn registry_value(&mut self, gpo: &str, path: &str, value: &str) {
        let Some(rest) = path
            .strip_prefix("MACHINE\\")
            .or_else(|| path.strip_prefix("machine\\"))
        else {
            return self.skip(gpo, path, "registry value outside HKLM");
        };
        let Some((key, name)) = rest.rsplit_once('\\') else {
            return self.skip(gpo, path, "registry value without a key");
        };
        let (ty, data) = value.split_once(',').unwrap_or((value, ""));
        let item = format!("Security options / HKLM\\{rest}");
        let id = format!("reg:{rest}").to_ascii_lowercase();
        let (stype, data, expect) = match ty.trim() {
            "4" => match data.trim().parse::<i64>() {
                Ok(n) => ("dword", json!(n), json!({"op": "equals", "value": n})),
                Err(_) => return self.skip(gpo, item, "number that doesn't parse"),
            },
            "1" | "2" => {
                let s = data.trim().trim_matches('"').to_string();
                (
                    if ty.trim() == "1" {
                        "string"
                    } else {
                        "expand_string"
                    },
                    json!(s),
                    json!({"op": "equals", "value": s}),
                )
            }
            "7" => {
                let items: Vec<String> = data
                    .split(',')
                    .map(|s| s.trim().trim_matches('"').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                (
                    "multi_string",
                    json!(items),
                    json!({"op": "set_equals", "values": items}),
                )
            }
            t => {
                return self.skip(
                    gpo,
                    item,
                    format!("registry type {t} (only numbers and text are carried)"),
                );
            }
        };
        let check = json!({"type": "registry", "hive": "HKLM", "key": key, "value_name": name, "expect": expect});
        // windows.security_policy@1 security_options takes dword, string and multi_string.
        let fix = if stype == "expand_string" {
            self.skip_note(
                gpo,
                &item,
                "expandable text MyDM's security options don't set; checked only",
            );
            None
        } else {
            let v = json!({"key": key, "name": name, "type": stype, "data": data});
            self.secopts.insert(
                (key.to_ascii_lowercase(), name.to_ascii_lowercase()),
                v.clone(),
            );
            Some(
                json!({"setting_type": "windows.security_policy@1", "value": {"security_options": [v]}}),
            )
        };
        self.rule(id, format!("HKLM\\{rest}"), &item, check, fix);
    }

    /// `"Name",4,"D:…"`: the service's start type (2 automatic, 3 manual, 4 disabled). Its
    /// permissions are left out.
    fn service(&mut self, gpo: &str, line: &str) {
        let f = split_csv(line);
        let (Some(name), Some(start)) = (
            f.first(),
            f.get(1).and_then(|s| s.trim().parse::<u8>().ok()),
        ) else {
            return self.skip(
                gpo,
                format!("[Service General Setting] {line}"),
                "line that doesn't parse",
            );
        };
        let name = name.trim().to_string();
        let path = format!("System services / {name}");
        let mode = match start {
            2 => "automatic",
            3 => "manual",
            4 => "disabled",
            _ => return self.skip(gpo, path, format!("start type {start}")),
        };
        if f.get(2).is_some_and(|s| !s.trim().is_empty()) {
            self.skip_note(
                gpo,
                &format!("{path} (permissions)"),
                "service permissions MyDM doesn't set",
            );
        }
        // Disabled may also mean "not installed" (a baseline lists services some editions lack).
        let check = json!({"type": "service", "name": name, "expect": {"start": mode, "absent_ok": mode == "disabled"}});
        // The service's own setting carries it out and leaves a service that isn't installed alone. It
        // can't be a remediation: those are merged per setting type, and this is one per service.
        let id = name.to_ascii_lowercase();
        let mut value = json!({"name": name, "startup": mode});
        if mode == "disabled" {
            value["state"] = json!("stopped");
        }
        // Not one the server would refuse or ask about at publish (a critical service).
        let enforce = mdm_core::services::check_setting(&id, &value).is_ok_and(|w| w.is_empty());
        let rule = format!("service:{id}");
        let known = self.rule_ids.contains_key(&rule);
        self.rule(
            rule,
            format!("Service {name} start type {mode}"),
            &path,
            check,
            None,
        );
        // Counted once as enforced, though the rule itself has no remediation.
        if known && self.services.remove(&id).is_some() {
            self.count(true, -1);
            self.count(false, 1);
        }
        if enforce {
            self.services.insert(id, value);
            self.count(false, -1);
            self.count(true, 1);
        }
    }

    fn audit_csv(&mut self, gpo: &str, bytes: &[u8]) {
        let text = match crate::decode_text(bytes) {
            Ok(t) => t,
            Err(e) => return self.skip(gpo, "audit.csv", e),
        };
        for row in parse_audit_csv(&text) {
            let path = format!("Advanced audit policy / {}", row.subcategory);
            let (success, failure) = (row.value & 1 != 0, row.value & 2 != 0);
            let check = json!({"type": "audit_policy",
                               "subcategory": format!("{{{}}}", row.guid.trim_matches(|c| c == '{' || c == '}').to_ascii_uppercase()),
                               "expect": {"success": success, "failure": failure}});
            let audit = match (success, failure) {
                (true, true) => "success_and_failure",
                (true, false) => "success",
                (false, true) => "failure",
                (false, false) => "none",
            };
            let fix = match audit_subcategory(&row.guid) {
                Some(g) => {
                    self.audit.insert(g.clone(), audit.to_string());
                    Some(json!({"setting_type": "windows.security_policy@1",
                                "value": {"audit": [{"subcategory": g, "audit": audit}]}}))
                }
                None => {
                    self.skip_note(
                        gpo,
                        &path,
                        "audit subcategory MyDM doesn't set; checked only",
                    );
                    None
                }
            };
            self.rule(
                format!("audit:{}", row.guid.trim_matches(|c| c == '{' || c == '}'))
                    .to_ascii_lowercase(),
                format!("Audit {}: {}", row.subcategory, audit.replace('_', " ")),
                &path,
                check,
                fix,
            );
        }
    }
}

fn utf16_units(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

fn utf16_string(data: &[u8]) -> String {
    let u = utf16_units(data);
    let end = u.iter().position(|&c| c == 0).unwrap_or(u.len());
    String::from_utf16_lossy(&u[..end])
}

fn utf16_multi(data: &[u8]) -> Vec<String> {
    utf16_units(data)
        .split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// Settings of one type above this many values are split (the schemas allow 500 per setting).
const CHUNK: usize = 500;

/// Turns GPO backups into a template. Later GPOs win where two set the same value.
pub fn convert(gpos: &[Gpo], opts: &Options) -> Result<Baseline, String> {
    if gpos.is_empty() {
        return Err("no GPO to import".into());
    }
    let mut b = Builder {
        release: opts.release.clone(),
        rules: vec![],
        rule_ids: BTreeMap::new(),
        services: BTreeMap::new(),
        machine: BTreeMap::new(),
        user: BTreeMap::new(),
        account: Map::new(),
        rights: BTreeMap::new(),
        audit: BTreeMap::new(),
        secopts: BTreeMap::new(),
        skipped: vec![],
        enforced: 0,
        report_only: 0,
    };
    for g in gpos {
        if let Some(p) = &g.machine_pol {
            b.registry_pol(&g.name, p, false);
        }
        if let Some(p) = &g.user_pol {
            b.registry_pol(&g.name, p, true);
        }
        if let Some(t) = &g.gpt_tmpl {
            b.gpt_tmpl(&g.name, t);
        }
        if let Some(a) = &g.audit_csv {
            b.audit_csv(&g.name, a);
        }
    }
    let mut settings = vec![];
    let mut sp = Map::new();
    if !b.account.is_empty() {
        sp.insert("account".into(), Value::Object(b.account.clone()));
    }
    if !b.rights.is_empty() {
        sp.insert(
            "user_rights".into(),
            b.rights
                .iter()
                .map(|(r, p)| json!({"right": r, "principals": p}))
                .collect(),
        );
    }
    if !b.audit.is_empty() {
        sp.insert(
            "audit".into(),
            b.audit
                .iter()
                .map(|(g, a)| json!({"subcategory": g, "audit": a}))
                .collect(),
        );
    }
    if !b.secopts.is_empty() {
        let v: Vec<Value> = b.secopts.values().cloned().collect();
        if v.len() > 200 {
            return Err("more than 200 security options".into());
        }
        sp.insert("security_options".into(), Value::Array(v));
    }
    // Each baseline's own setting ids, so that several baselines can be assigned to one group:
    // settings of the same type and id would replace each other in the merge (owner, 31 Dec 2026).
    let own = |prefix: &str| setting_id(prefix, &opts.id);
    if !sp.is_empty() {
        settings.push(
            json!({"type": "windows.security_policy@1", "id": own("ms-security"), "value": sp}),
        );
    }
    let (machine_id, user_id) = (own("ms-admin-templates"), own("ms-user"));
    for (scope, values, prefix) in [
        ("machine", &b.machine, machine_id.as_str()),
        ("users", &b.user, user_id.as_str()),
    ] {
        let all: Vec<Value> = values.values().cloned().collect();
        for (i, chunk) in all.chunks(CHUNK).enumerate() {
            let id = if i == 0 {
                prefix.to_string()
            } else {
                format!("{prefix}-{}", i + 1)
            };
            let mut v = json!({"values": chunk});
            if scope == "users" {
                v["scope"] = json!("users");
            }
            settings.push(json!({"type": "windows.group_policy@1", "id": id, "value": v}));
        }
    }
    for (id, value) in &b.services {
        settings.push(json!({"type": mdm_core::services::SETTING_TYPE, "id": id, "value": value}));
    }
    // A rule's remediation must be keyed to a setting type the template has once; group policy
    // split into several settings (or the per-user one beside the machine one) can't be.
    if b.machine.len() > CHUNK {
        for r in b.rules.iter_mut() {
            if r["remediation"]["setting_type"] == "windows.group_policy@1" {
                r.as_object_mut().unwrap().remove("remediation");
            }
        }
    }
    let rules = b.rules.len();
    let profile = json!({
        "mode": "audit",
        "profile": {
            "id": opts.id,
            "version": 1,
            "name": opts.name,
            "benchmark": {"title": "Microsoft security baseline", "version": opts.release},
            "rules": b.rules,
            // Only the Windows (or the app) this baseline is for is tested (contract §89).
            "applies_to": mdm_core::compliance::applies::for_ms_baseline(&format!("{} {}", opts.release, opts.name)),
        }
    });
    if rules > 0 {
        settings.push(
            // The type also runs on Linux and FreeBSD; a Windows baseline doesn't.
            json!({"type": "desktop.compliance_profile@1", "id": own("ms-baseline"), "platforms": ["windows"], "value": profile}),
        );
    }
    let names: Vec<String> = gpos.iter().map(|g| g.name.clone()).collect();
    let template = json!({
        "template_format": 1,
        "id": opts.id,
        "name": opts.name,
        "description": format!(
            "Imported from Microsoft's security baseline {} ({}). {} settings are tested and reported on the Compliance page: {} enforced by this policy, {} report-only; {} per-user values are enforced without a test. Assign it to a test group first.",
            opts.release, names.join(", "), rules, b.enforced, b.report_only, b.user.len()
        ),
        "category": "Security",
        "platforms": ["windows"],
        "settings": settings,
    });
    Ok(Baseline {
        gpos: names,
        template,
        rules,
        enforced: b.enforced,
        report_only: b.report_only,
        enforced_unchecked: b.user.len(),
        skipped: b.skipped,
    })
}

/// A release name from GPO names: "MSFT Windows 11 25H2 - Computer" -> "Windows 11 25H2".
pub fn guess_release(gpos: &[Gpo]) -> String {
    let first = gpos.first().map(|g| g.name.as_str()).unwrap_or("");
    let s = first.strip_prefix("MSFT ").unwrap_or(first);
    let s = s.split(" - ").next().unwrap_or(s).trim();
    if s.is_empty() {
        "imported".into()
    } else {
        s.to_string()
    }
}

/// Encodes entries back into a `Registry.pol` (tests and fixtures).
pub fn encode_pol(entries: &[Entry]) -> Vec<u8> {
    regpol::encode(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn utf16_bom(s: &str) -> Vec<u8> {
        let mut out = vec![0xff, 0xfe];
        out.extend(s.encode_utf16().flat_map(|u| u.to_le_bytes()));
        out
    }

    fn dword(key: &str, name: &str, v: u32) -> Entry {
        Entry {
            key: key.into(),
            value: name.into(),
            ty: regpol::REG_DWORD,
            data: v.to_le_bytes().to_vec(),
        }
    }

    const INF: &str = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 14\r\nPasswordComplexity = 1\r\nLockoutBadCount = 3\r\nNewGuestName = \"Visitor\"\r\nRequireLogonToChangePassword = 0\r\n[Privilege Rights]\r\nSeNetworkLogonRight = *S-1-5-32-544,*S-1-5-32-555\r\nSeDebugPrivilege = *S-1-5-32-544\r\nSeTrustedCredManAccessPrivilege = \r\n[Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse=4,1\r\nMACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\ScRemoveOption=1,\"1\"\r\nMACHINE\\System\\CurrentControlSet\\Control\\SecurePipeServers\\Winreg\\AllowedExactPaths\\Machine=7,System\\CurrentControlSet\\Control\\ProductOptions,Software\\Microsoft\\Windows NT\\CurrentVersion\r\n[Service General Setting]\r\n\"XboxGipSvc\",4,\"\"\r\n[Kerberos Policy]\r\nMaxTicketAge = 10\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n";

    const CSV: &str = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n,System,Audit Credential Validation,{0cce923f-69ae-11d9-bed3-505054503030},Success and Failure,,3\r\n,System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3\r\n,System,Audit Logoff,{0cce9216-69ae-11d9-bed3-505054503030},Success,,1\r\n,System,Option:CrashOnAuditFail,,Disabled,,0\r\n";

    fn computer_files(root: &str) -> Vec<(String, Vec<u8>)> {
        let machine = regpol::encode(&[
            dword(
                r"Software\Policies\Microsoft\Windows\Personalization",
                "NoLockScreenCamera",
                1,
            ),
            Entry {
                key: r"Software\Policies\Microsoft\Windows NT\Printers".into(),
                value: "**del.RedirectionGuardPolicy".into(),
                ty: regpol::REG_SZ,
                data: regpol::string_data(" "),
            },
            Entry {
                key: r"Software\Policies\Microsoft\Windows\Explorer".into(),
                value: "**delvals.".into(),
                ty: regpol::REG_SZ,
                data: regpol::string_data(" "),
            },
            Entry {
                key: r"Software\Policies\Example".into(),
                value: "List".into(),
                ty: regpol::REG_MULTI_SZ,
                data: regpol::multi_string_data(&["a".into(), "b".into()]),
            },
            Entry {
                key: r"Software\Policies\Example".into(),
                value: "Blob".into(),
                ty: 3,
                data: vec![1, 2, 3],
            },
        ]);
        let user = regpol::encode(&[dword(
            r"Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications",
            "NoToastApplicationNotificationOnLockScreen",
            1,
        )]);
        let base = format!("{root}/GPOs/{{1A2B}}");
        vec![
            (
                format!("{base}/bkupInfo.xml"),
                br#"<?xml version="1.0" encoding="utf-8"?><BackupInst xmlns="http://www.microsoft.com/GroupPolicy/GPOOperations/Manifest"><GPODisplayName><![CDATA[MSFT Windows 11 25H2 - Computer]]></GPODisplayName></BackupInst>"#.to_vec(),
            ),
            (format!("{base}/DomainSysvol/GPO/Machine/registry.pol"), machine),
            (format!("{base}/DomainSysvol/GPO/User/registry.pol"), user),
            (
                format!("{base}/DomainSysvol/GPO/Machine/microsoft/windows nt/SecEdit/GptTmpl.inf"),
                utf16_bom(INF),
            ),
            (
                format!("{base}/DomainSysvol/GPO/Machine/microsoft/windows nt/Audit/audit.csv"),
                CSV.as_bytes().to_vec(),
            ),
            (format!("{base}/gpreport.xml"), b"<x/>".to_vec()),
        ]
    }

    fn opts() -> Options {
        Options {
            id: "ms-test".into(),
            name: "Test baseline".into(),
            release: "Windows 11 25H2".into(),
        }
    }

    #[test]
    fn baselines_have_setting_ids_of_their_own() {
        assert_eq!(
            setting_id(
                "ms-baseline",
                "ms-baseline-microsoft-edge-v151-security-baseline"
            ),
            "ms-baseline-microsoft-edge-v151-security-baseline"
        );
        assert_eq!(
            setting_id("ms-admin-templates", "ms-baseline-windows-11-v26h2"),
            "ms-admin-templates-windows-11-v26h2"
        );
        assert_eq!(setting_id("ms-user", "custom"), "ms-user-custom");
        assert!(setting_id("ms-admin-templates", &"x".repeat(200)).len() <= 100);
    }

    #[test]
    fn parses_inf_and_audit_csv() {
        let rows = parse_inf(INF);
        assert!(rows.contains(&(
            "System Access".into(),
            "MinimumPasswordLength".into(),
            "14".into()
        )));
        assert!(rows.contains(&(
            "Service General Setting".into(),
            "\"XboxGipSvc\",4,\"\"".into(),
            "".into()
        )));
        let a = parse_audit_csv(CSV);
        assert_eq!(a.len(), 3, "the option row has no GUID");
        assert_eq!(a[2].value, 1);
        assert_eq!(
            audit_subcategory("{0CCE9215-69AE-11D9-BED3-505054503030}").as_deref(),
            Some("0cce9215-69ae-11d9-bed3-505054503030")
        );
        assert_eq!(
            audit_subcategory("{0cce9250-69ae-11d9-bed3-505054503030}"),
            None
        );
    }

    #[test]
    fn collects_backups_and_names() {
        let gpos = collect(computer_files("MSFT Windows 11 25H2/GPOs/.."));
        assert_eq!(gpos.len(), 1);
        assert_eq!(gpos[0].name, "MSFT Windows 11 25H2 - Computer");
        assert!(gpos[0].machine_pol.is_some() && gpos[0].user_pol.is_some());
        assert_eq!(guess_release(&gpos), "Windows 11 25H2");
    }

    #[test]
    fn converts_into_settings_and_rules() {
        let gpos = collect(computer_files("x"));
        let b = convert(&gpos, &opts()).unwrap();
        let t = &b.template;
        let setting = |id: &str| {
            let id = setting_id(id, &opts().id);
            t["settings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["id"] == id.as_str())
                .cloned()
                .unwrap_or(Value::Null)
        };
        let sp = setting("ms-security")["value"].clone();
        assert_eq!(sp["account"]["MinimumPasswordLength"], 14);
        assert_eq!(sp["account"]["PasswordComplexity"], true);
        assert_eq!(sp["account"]["NewGuestName"], "Visitor");
        assert!(sp["account"].get("RequireLogonToChangePassword").is_none());
        let rights = sp["user_rights"].as_array().unwrap();
        assert!(rights.contains(&json!({"right": "SeNetworkLogonRight", "principals": ["*S-1-5-32-544", "*S-1-5-32-555"]})));
        assert!(
            rights.contains(&json!({"right": "SeTrustedCredManAccessPrivilege", "principals": []})),
            "No One"
        );
        assert!(sp["audit"].as_array().unwrap().contains(
            &json!({"subcategory": "0cce9216-69ae-11d9-bed3-505054503030", "audit": "success"})
        ));
        let opts_ = sp["security_options"].as_array().unwrap();
        assert!(opts_.contains(&json!({"key": r"System\CurrentControlSet\Control\Lsa", "name": "LimitBlankPasswordUse", "type": "dword", "data": 1})));
        assert!(opts_
            .iter()
            .any(|o| o["type"] == "multi_string" && o["data"].as_array().unwrap().len() == 2));
        let gp = setting("ms-admin-templates")["value"]["values"].clone();
        assert!(gp.as_array().unwrap().contains(&json!({"key": r"Software\Policies\Microsoft\Windows\Personalization", "name": "NoLockScreenCamera", "type": "dword", "data": 1})));
        assert!(gp.as_array().unwrap().contains(&json!({"key": r"Software\Policies\Microsoft\Windows NT\Printers", "name": "RedirectionGuardPolicy", "type": "delete"})));
        assert_eq!(setting("ms-user")["value"]["scope"], "users");

        let rules = setting("ms-baseline")["value"]["profile"]["rules"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(rules.len(), b.rules);
        assert_eq!(b.rules, b.enforced + b.report_only);
        let rule = |id: &str| {
            rules
                .iter()
                .find(|r| r["id"] == id)
                .cloned()
                .unwrap_or_else(|| panic!("no rule {id}"))
        };
        let r = rule(r"reg:software\policies\microsoft\windows\personalization\nolockscreencamera");
        assert_eq!(r["check"]["expect"], json!({"op": "equals", "value": 1}));
        assert_eq!(r["references"][0]["framework"], FRAMEWORK);
        assert!(r["references"][0]["id"]
            .as_str()
            .unwrap()
            .starts_with("Windows 11 25H2 / "));
        assert!(r["remediation"].is_object());
        assert_eq!(
            rule(r"reg:software\policies\microsoft\windows nt\printers\redirectionguardpolicy")
                ["check"]["expect"]["op"],
            "absent"
        );
        // RequireLogonToChangePassword: checked, not set.
        assert!(rule("secedit:system access:requirelogontochangepassword")
            .get("remediation")
            .is_none());
        // Services: one setting each, under the service's own name, and the rule only checks.
        let service = t["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["type"] == "windows.service@1")
            .unwrap();
        assert_eq!(service["id"], "xboxgipsvc");
        assert_eq!(
            service["value"],
            json!({"name": "XboxGipSvc", "startup": "disabled", "state": "stopped"})
        );
        let s = rule("service:xboxgipsvc");
        assert_eq!(
            s["check"]["expect"],
            json!({"start": "disabled", "absent_ok": true})
        );
        assert!(s.get("remediation").is_none());
        assert_eq!(
            rule("audit:0cce9215-69ae-11d9-bed3-505054503030")["check"]["expect"],
            json!({"success": true, "failure": true})
        );
        // Never silently dropped.
        let skipped: Vec<&str> = b.skipped.iter().map(|s| s.item.as_str()).collect();
        assert!(
            skipped.iter().any(|s| s.contains("**delvals.")),
            "{skipped:?}"
        );
        assert!(skipped.iter().any(|s| s.contains("Blob")), "{skipped:?}");
        assert!(
            skipped.iter().any(|s| s.contains("Kerberos")),
            "{skipped:?}"
        );
        assert_eq!(b.enforced_unchecked, 1);

        // Every rule parses as a compliance rule and every remediation names the template's types.
        let types: Vec<String> = t["settings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["type"].as_str().unwrap().to_string())
            .collect();
        for r in &rules {
            let parsed: mdm_core::compliance::Rule = serde_json::from_value(r.clone()).unwrap();
            assert_ne!(parsed.check.kind(), "unknown", "{r}");
            if let Some(rem) = parsed.remediation {
                assert!(types.contains(&rem.setting_type), "{}", rem.setting_type);
            }
        }
    }

    #[test]
    fn later_gpo_wins() {
        let mut a = collect(computer_files("a"));
        let mut b = a[0].clone();
        b.name = "Second".into();
        b.machine_pol = Some(regpol::encode(&[dword(
            r"Software\Policies\Microsoft\Windows\Personalization",
            "NoLockScreenCamera",
            0,
        )]));
        b.user_pol = None;
        b.gpt_tmpl = None;
        b.audit_csv = None;
        a.push(b);
        let out = convert(&a, &opts()).unwrap();
        let gp = out.template["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == setting_id("ms-admin-templates", &opts().id).as_str())
            .unwrap()
            .clone();
        assert!(gp["value"]["values"].as_array().unwrap().contains(&json!({"key": r"Software\Policies\Microsoft\Windows\Personalization", "name": "NoLockScreenCamera", "type": "dword", "data": 0})));
        let n = out.template["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == setting_id("ms-baseline", &opts().id).as_str())
            .unwrap()["value"]["profile"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["id"].as_str().unwrap().ends_with("nolockscreencamera"))
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn reads_a_zip_and_refuses_other_files() {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default();
            for (name, data) in computer_files("Windows 11 v25H2 Security Baseline") {
                z.start_file(name, o).unwrap();
                z.write_all(&data).unwrap();
            }
            z.start_file("Documentation/readme.txt", o).unwrap();
            z.write_all(b"hello").unwrap();
            z.finish().unwrap();
        }
        let gpos = from_zip(buf.get_ref()).unwrap();
        assert_eq!(gpos.len(), 1);
        assert!(from_zip(b"not a zip").is_err());
        let mut empty = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut empty);
            z.start_file("readme.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            z.finish().unwrap();
        }
        assert!(from_zip(empty.get_ref())
            .unwrap_err()
            .contains("no GPO backup"));
    }
}
