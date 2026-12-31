// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The setting `desktop.compliance_profile@1` (docs/contracts/v1.md §20; PLAN.md, Compliance
//! configuration): test the device against a profile from the signed policy, in audit or
//! enforce mode, and keep the result for the server.
//!
//! - **When:** after a change of the setting, every `check_interval_hours`, and when the
//!   `compliance_check` command asked for it. Between runs the plugin reports the last result
//!   without testing again, so a sync round stays cheap.
//! - **Enforce:** the remediations of failing rules (and of rules it fixed before, so a fix stays
//!   in place once the rule passes) are applied through the other plugins under the setting id
//!   `compliance:<id>`, then the device is tested again. A setting type the policy itself sets
//!   wins over a remediation for it. Remediations dropped from the plan, a switch to audit mode or
//!   removing the setting undo them like any setting.
//! - **Results:** the latest report waits in the plugin's record until [`upload`] sends it to
//!   `POST /device/v1/compliance/results`; offline it waits for the next round online.
//!
//! The round passes this device's ID, the policy's other setting types and the force flag to the
//! plugin through [`prepare`] (fields starting with `_` in the value, never signed).

use crate::compliance::AgentProbe;
use crate::plugins::{Applied, Plugin};
use crate::sys::Sys;
use chrono::{DateTime, Duration, Utc};
use mdm_core::compliance::setting::{
    trim_report, ComplianceSetting, Mode, ResultsRequest, SETTING_NAME,
};
use mdm_core::compliance::{
    evaluate, remediation_plan, ProfileState, Report, RuleOutcome, RuleResult,
};
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const DEVICE: &str = "_device_id";
const POLICY_TYPES: &str = "_policy_types";
const FORCE: &str = "_force";

/// What the plugin keeps between runs (the undo record of the setting).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Record {
    #[serde(default)]
    pub value_sha256: String,
    #[serde(default)]
    pub last_run: Option<DateTime<Utc>>,
    #[serde(default)]
    pub state: Option<SettingState>,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub report: Option<Report>,
    /// The report was sent (or the server can't take it).
    #[serde(default)]
    pub uploaded: bool,
    /// Test at the next round whatever the schedule says (`compliance_check`).
    #[serde(default)]
    pub force: bool,
    /// Setting type → the remediating plugin's own undo record.
    #[serde(default)]
    pub remediation: BTreeMap<String, Value>,
    /// Rules whose remediation is applied.
    #[serde(default)]
    pub remediated_rules: BTreeSet<String>,
}

/// Fills in what the plugin can't see itself, in every compliance setting of the merged policy:
/// this device's ID (for per-device exceptions), the policy's other setting types (they win over
/// remediations) and whether a test was asked for.
pub fn prepare(merged: &mut MergedPolicy, device_id: &str, applied: &BTreeMap<String, Value>) {
    let others: Vec<String> = merged
        .settings
        .iter()
        .map(|m| m.setting.type_name().to_string())
        .filter(|t| t != SETTING_NAME)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for m in &mut merged.settings {
        let s = &mut m.setting;
        if s.type_name() != SETTING_NAME {
            continue;
        }
        let force = applied
            .get(&format!("{SETTING_NAME}#{}", s.id))
            .and_then(|r| r.get("force"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(o) = s.value.as_object_mut() {
            o.insert(DEVICE.into(), json!(device_id));
            o.insert(POLICY_TYPES.into(), json!(others));
            o.insert(FORCE.into(), json!(force));
        }
    }
}

/// `compliance_check`: test at the next policy round (all compliance settings, or one).
pub fn force(applied: &mut BTreeMap<String, Value>, setting_id: Option<&str>) -> usize {
    let mut n = 0;
    for (key, rec) in applied.iter_mut() {
        let Some(id) = key.strip_prefix(&format!("{SETTING_NAME}#")) else {
            continue;
        };
        if setting_id.is_some_and(|s| s != id) {
            continue;
        }
        if let Some(o) = rec.as_object_mut() {
            o.insert("force".into(), json!(true));
            n += 1;
        }
    }
    n
}

/// Reports waiting to be sent, as (setting id, request).
pub fn pending_uploads(applied: &BTreeMap<String, Value>) -> Vec<(String, ResultsRequest)> {
    applied
        .iter()
        .filter_map(|(key, rec)| {
            let id = key.strip_prefix(&format!("{SETTING_NAME}#"))?;
            let r: Record = serde_json::from_value(rec.clone()).ok()?;
            let report = r.report.filter(|_| !r.uploaded)?;
            Some((
                key.clone(),
                ResultsRequest {
                    setting_id: id.to_string(),
                    report,
                    test_only: false,
                },
            ))
        })
        .collect()
}

pub fn mark_uploaded(applied: &mut BTreeMap<String, Value>, key: &str) {
    if let Some(o) = applied.get_mut(key).and_then(Value::as_object_mut) {
        o.insert("uploaded".into(), json!(true));
    }
}

/// Sends waiting reports. An older server (`404`) or a refused report (`400`) is marked sent so
/// it isn't retried every round; the setting state in the normal report still says how it went.
pub async fn upload(
    client: &crate::net::Client,
    applied: &mut BTreeMap<String, Value>,
) -> Vec<String> {
    let mut problems = vec![];
    for (key, req) in pending_uploads(applied) {
        match client.post("/device/v1/compliance/results", &req).await {
            Ok(r) if r.status.is_success() => mark_uploaded(applied, &key),
            Ok(r)
                if r.status == reqwest::StatusCode::NOT_FOUND
                    || r.status == reqwest::StatusCode::BAD_REQUEST =>
            {
                if r.status == reqwest::StatusCode::BAD_REQUEST {
                    problems.push(format!(
                        "compliance results for `{}` refused",
                        req.setting_id
                    ));
                }
                mark_uploaded(applied, &key);
            }
            Ok(r) => problems.push(format!("compliance results: server answered {}", r.status)),
            Err(e) => problems.push(format!("compliance results: {e:#}")),
        }
    }
    problems
}

fn value_hash(value: &Value) -> String {
    let mut v = value.clone();
    if let Some(o) = v.as_object_mut() {
        o.retain(|k, _| !k.starts_with('_'));
    }
    let bytes = mdm_core::canonical::canonicalize(&v).unwrap_or_else(|_| v.to_string().into());
    hex::encode(Sha256::digest(bytes))
}

pub struct ComplianceProfile;

fn others() -> Vec<Box<dyn Plugin>> {
    crate::plugins::all()
        .into_iter()
        .filter(|p| p.name() != SETTING_NAME)
        .collect()
}

fn summary(report: &Report) -> String {
    let score = report
        .score
        .map(|s| format!("score {s}%"))
        .unwrap_or_else(|| "no scored rules".into());
    let mut parts = vec![score];
    if report.counts.fail > 0 {
        parts.push(format!(
            "{} rule{} failing",
            report.counts.fail,
            if report.counts.fail == 1 { "" } else { "s" }
        ));
    }
    if report.counts.error > 0 {
        parts.push(format!("{} could not be checked", report.counts.error));
    }
    parts.join(", ")
}

/// How the detail of a failing audit-mode profile starts (the server softens older agents' reports
/// the same way: mdm-device `audit_only`).
pub const AUDIT_PREFIX: &str = mdm_core::compliance::setting::AUDIT_PREFIX;

/// Why a profile doesn't apply to this device; `None` when it does (mdm_core::compliance::applies).
fn not_here(sys: &dyn Sys, a: &mdm_core::compliance::applies::AppliesTo) -> Option<String> {
    use crate::sys::RegValue;
    use mdm_core::compliance::applies::{check, DeviceFacts, Presence};
    let windows = sys.platform() == Platform::Windows;
    let server = if windows {
        match sys.reg_get(
            r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions",
            "ProductType",
        ) {
            Ok(Some(RegValue::String(t))) => Some(!t.eq_ignore_ascii_case("WinNT")),
            _ => None,
        }
    } else {
        None
    };
    let facts = DeviceFacts {
        windows_build: crate::winver::build(sys),
        windows_server: server,
    };
    let present = |p: &Presence| match (&p.key, &p.file) {
        (Some(k), _) => sys.reg_key_exists(k).unwrap_or(false),
        (None, Some(f)) => std::path::Path::new(&expand_env(f)).exists(),
        (None, None) => true,
    };
    check(a, &facts, &present).err()
}

/// `%NAME%` replaced by the service's environment (Program Files and the like).
fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(j) => {
                let name = &after[..j];
                out.push_str(&std::env::var(name).unwrap_or_else(|_| format!("%{name}%")));
                rest = &after[j + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

impl ComplianceProfile {
    /// Applies the remediations for `targets`; returns notes for the detail and whether
    /// anything changed. Undoes remediations no longer wanted.
    fn remediate(
        &self,
        sys: &dyn Sys,
        id: &str,
        setting: &ComplianceSetting,
        report: &Report,
        policy_types: &BTreeSet<String>,
        rec: &mut Record,
    ) -> (Vec<String>, bool) {
        let enforce = setting.mode == Mode::Enforce;
        let plugins = others();
        let platform = sys.platform();
        let mut notes = vec![];
        let mut changed = false;
        let mut keep: BTreeMap<String, Value> = BTreeMap::new();
        let mut remediated = BTreeSet::new();
        if enforce {
            let exempt_or_off: BTreeSet<&str> = report
                .results
                .iter()
                .filter(|r| {
                    matches!(
                        r.outcome,
                        RuleOutcome::Exempt | RuleOutcome::Disabled | RuleOutcome::NotApplicable
                    )
                })
                .map(|r| r.rule_id.as_str())
                .collect();
            let targets: BTreeSet<String> = report
                .results
                .iter()
                .filter(|r| {
                    !exempt_or_off.contains(r.rule_id.as_str())
                        && (r.outcome == RuleOutcome::Fail
                            || rec.remediated_rules.contains(&r.rule_id))
                })
                .map(|r| r.rule_id.clone())
                .collect();
            // The plan from a report in which every target fails.
            let synthetic = Report {
                results: targets
                    .iter()
                    .map(|r| RuleResult {
                        rule_id: r.clone(),
                        outcome: RuleOutcome::Fail,
                        actual: None,
                        detail: None,
                    })
                    .collect(),
                ..report.clone()
            };
            let plan = remediation_plan(&setting.profile, &synthetic);
            for c in &plan.conflicts {
                notes.push(format!(
                    "rule {} wants a different {} for {}",
                    c.rule_id, c.field, c.setting_type
                ));
            }
            let rules_of = |ty: &str| -> Vec<String> {
                setting
                    .profile
                    .tailored_rules()
                    .into_iter()
                    .filter(|r| {
                        targets.contains(&r.id)
                            && r.remediation.as_ref().is_some_and(|m| m.setting_type == ty)
                    })
                    .map(|r| r.id)
                    .collect()
            };
            for (ty, value) in &plan.settings {
                let (name, major) = ty.split_once('@').unwrap_or((ty, ""));
                if policy_types.contains(name) {
                    notes.push(format!("policy sets {name}, so its fix is not applied"));
                    continue;
                }
                let major: Option<u32> = major.parse().ok();
                let Some(p) = plugins.iter().find(|p| {
                    p.name() == name
                        && major.is_some_and(|m| p.majors().contains(&m))
                        && p.platforms().contains(&platform)
                }) else {
                    notes.push(format!("{ty}: not supported by this agent"));
                    continue;
                };
                let a = p.apply(
                    sys,
                    &format!("compliance:{id}"),
                    value,
                    rec.remediation.get(ty.as_str()),
                );
                if a.state == SettingState::Applied {
                    changed = true;
                }
                if a.state == SettingState::Failed {
                    notes.push(format!(
                        "{ty}: {}",
                        a.detail.unwrap_or_else(|| "failed".into())
                    ));
                }
                if let Some(r) = a.record {
                    keep.insert(ty.clone(), r);
                }
                if matches!(a.state, SettingState::Applied | SettingState::Compliant) {
                    remediated.extend(rules_of(ty));
                }
            }
            if !plan.manual.is_empty() {
                notes.push(format!(
                    "{} failing rule{} without an automatic fix",
                    plan.manual.len(),
                    if plan.manual.len() == 1 { "" } else { "s" }
                ));
            }
        }
        // Undo what is no longer wanted.
        for (ty, record) in std::mem::take(&mut rec.remediation) {
            if keep.contains_key(&ty) {
                continue;
            }
            let name = ty.split('@').next().unwrap_or_default();
            if let Some(p) = plugins.iter().find(|p| p.name() == name) {
                if let Err(e) = p.remove(sys, &record) {
                    notes.push(format!("{ty}: could not undo: {e}"));
                    keep.insert(ty, record);
                } else {
                    changed = true;
                }
            }
        }
        rec.remediation = keep;
        rec.remediated_rules = remediated;
        (notes, changed)
    }
}

impl Plugin for ComplianceProfile {
    fn name(&self) -> &'static str {
        SETTING_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }

    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let mut rec: Record = prev
            .and_then(|p| serde_json::from_value(p.clone()).ok())
            .unwrap_or_default();
        let setting: ComplianceSetting = match serde_json::from_value(value.clone()) {
            Ok(s) => s,
            Err(e) => return Applied::failed(format!("invalid profile: {e}"), prev.cloned()),
        };
        if let Err(e) = setting.validate() {
            return Applied::failed(format!("invalid profile: {e}"), prev.cloned());
        }
        if setting.mode == Mode::Unknown {
            return Applied {
                state: SettingState::Unsupported,
                detail: Some("mode not supported by this agent".into()),
                record: prev.cloned(),
            };
        }
        let now = Utc::now();
        let hash = value_hash(value);
        let forced = value.get(FORCE).and_then(Value::as_bool).unwrap_or(false) || rec.force;
        let due = forced
            || rec.value_sha256 != hash
            || rec.state.is_none()
            || rec.last_run.is_none_or(|t| {
                now - t >= Duration::hours(setting.check_interval_hours as i64)
                    || t > now + Duration::minutes(5)
            });
        if !due {
            return Applied {
                state: rec.state.unwrap_or(SettingState::Unknown),
                detail: rec.detail.clone(),
                record: serde_json::to_value(&rec).ok(),
            };
        }
        // A profile for another Windows, or for an app that isn't here, isn't tested (contract §89).
        if let Some(why) = setting
            .profile
            .applies_to
            .as_ref()
            .and_then(|a| not_here(sys, a))
        {
            let detail = format!("{}{why}", mdm_core::compliance::setting::NOT_HERE_PREFIX);
            rec.value_sha256 = hash;
            rec.last_run = Some(now);
            rec.state = Some(SettingState::Compliant);
            rec.detail = Some(detail.clone());
            rec.report = None;
            rec.uploaded = true;
            rec.force = false;
            return Applied {
                state: SettingState::Compliant,
                detail: Some(detail),
                record: serde_json::to_value(&rec).ok(),
            };
        }
        let device_id = value.get(DEVICE).and_then(Value::as_str).unwrap_or("");
        let policy_types: BTreeSet<String> = value
            .get(POLICY_TYPES)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let exceptions = setting.exceptions_for(device_id);
        let run = |sys: &dyn Sys| {
            let mut probe = AgentProbe::new(sys);
            evaluate(
                &setting.profile,
                sys.platform(),
                &mut probe,
                &exceptions,
                Utc::now(),
            )
        };
        let mut report = run(sys);
        let (notes, changed) = self.remediate(sys, id, &setting, &report, &policy_types, &mut rec);
        if changed {
            report = run(sys);
        }
        trim_report(&mut report);
        // Audit mode tests and reports; only enforce mode makes the device non-compliant (owner,
        // 31 Dec 2026: "test and report mode should not cause non-compliance"). The rules' results
        // still go to the Compliance page.
        let audit = setting.mode != Mode::Enforce;
        let state = match report.state {
            ProfileState::Compliant if changed => SettingState::Applied,
            ProfileState::Compliant => SettingState::Compliant,
            ProfileState::NonCompliant if audit => SettingState::Compliant,
            ProfileState::NonCompliant => SettingState::Failed,
            ProfileState::Unknown => SettingState::Unknown,
        };
        let mut detail = summary(&report);
        if audit && report.state == ProfileState::NonCompliant {
            detail = format!("{AUDIT_PREFIX}{detail}");
        }
        if !notes.is_empty() {
            detail = format!("{detail}; {}", notes.join("; "));
        }
        let detail: String = detail.chars().take(500).collect();
        rec.value_sha256 = hash;
        rec.last_run = Some(now);
        rec.state = Some(state);
        rec.detail = Some(detail.clone());
        rec.report = Some(report);
        rec.uploaded = false;
        rec.force = false;
        Applied {
            state,
            detail: Some(detail),
            record: serde_json::to_value(&rec).ok(),
        }
    }

    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let rec: Record = serde_json::from_value(record.clone()).unwrap_or_default();
        let plugins = others();
        let mut errors = vec![];
        for (ty, r) in &rec.remediation {
            let name = ty.split('@').next().unwrap_or_default();
            if let Some(p) = plugins.iter().find(|p| p.name() == name) {
                if let Err(e) = p.remove(sys, r) {
                    errors.push(format!("{ty}: {e}"));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    fn value(mode: &str) -> Value {
        json!({
            "mode": mode,
            "check_interval_hours": 24,
            "profile": {"id": "lab", "version": 1, "name": "Lab", "rules": [
                {"id": "ip_forward", "title": "IP forwarding off",
                 "check": {"type": "sysctl", "key": "net.ipv4.ip_forward", "expect": {"op": "equals", "value": 0}},
                 "remediation": {"setting_type": "linux.sysctl@1", "value": {"values": {"net.ipv4.ip_forward": "0"}}}},
                {"id": "telnet", "title": "telnet absent",
                 "check": {"type": "package", "name": "telnet", "installed": false}}
            ]},
            "exceptions": [
                {"rule_id": "telnet", "reason": "lab", "approved_by": "ann",
                 "expires_at": "2099-01-01T00:00:00Z", "device_ids": ["dev-1"]}
            ]
        })
    }

    fn with_marks(mut v: Value, device: &str, types: &[&str], force: bool) -> Value {
        let o = v.as_object_mut().unwrap();
        o.insert(DEVICE.into(), json!(device));
        o.insert(POLICY_TYPES.into(), json!(types));
        o.insert(FORCE.into(), json!(force));
        v
    }

    fn linux() -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/proc/sys/net/ipv4/ip_forward", "1\n");
        sys.answer(
            "dpkg-query -W -f=${Status}\t${Version} telnet",
            0,
            "install ok installed\t1",
        );
        sys
    }

    #[test]
    fn audit_reports_and_keeps_result_until_due() {
        let sys = linux();
        let p = ComplianceProfile;
        let a = p.apply(
            &sys,
            "cis",
            &with_marks(value("audit"), "dev-2", &[], false),
            None,
        );
        // Test only: reported, never non-compliant.
        assert_eq!(a.state, SettingState::Compliant);
        assert_eq!(
            a.detail.as_deref(),
            Some("test only: score 0%, 2 rules failing")
        );
        let rec = a.record.unwrap();
        let r: Record = serde_json::from_value(rec.clone()).unwrap();
        assert!(!r.uploaded && r.report.is_some() && r.remediation.is_empty());
        // Nothing written in audit mode.
        assert_eq!(
            sys.file("/proc/sys/net/ipv4/ip_forward").as_deref(),
            Some("1\n")
        );

        // Not due: same result, no new test.
        let ran = sys.ran().len();
        let b = p.apply(
            &sys,
            "cis",
            &with_marks(value("audit"), "dev-2", &[], false),
            Some(&rec),
        );
        assert_eq!(b.state, SettingState::Compliant);
        assert_eq!(sys.ran().len(), ran);
        // Forced: tests again.
        let c = p.apply(
            &sys,
            "cis",
            &with_marks(value("audit"), "dev-2", &[], true),
            Some(&rec),
        );
        assert!(sys.ran().len() > ran);
        assert_eq!(c.state, SettingState::Compliant);
    }

    #[test]
    fn exceptions_apply_to_the_listed_device_only() {
        let sys = linux();
        let a = ComplianceProfile.apply(
            &sys,
            "cis",
            &with_marks(value("audit"), "dev-1", &[], false),
            None,
        );
        let r: Record = serde_json::from_value(a.record.unwrap()).unwrap();
        let telnet = r
            .report
            .unwrap()
            .results
            .into_iter()
            .find(|x| x.rule_id == "telnet")
            .unwrap();
        assert_eq!(telnet.outcome, RuleOutcome::Exempt);
    }

    const LSA: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa";

    fn win_value(mode: &str) -> Value {
        json!({
            "mode": mode,
            "profile": {"id": "win", "version": 1, "name": "Win", "rules": [
                {"id": "lm", "title": "NTLMv2 only",
                 "check": {"type": "registry", "hive": "HKLM", "key": r"SYSTEM\CurrentControlSet\Control\Lsa",
                           "value_name": "LmCompatibilityLevel", "expect": {"op": "at_least", "value": 5}},
                 "remediation": {"setting_type": "windows.registry@1", "value": {"values": [
                     {"key": LSA, "name": "LmCompatibilityLevel", "type": "dword", "data": 5}]}}}
            ]}
        })
    }

    fn lm(sys: &FakeSys) -> Option<RegValue> {
        sys.reg_get(LSA, "LmCompatibilityLevel").unwrap()
    }

    use crate::sys::RegValue;

    #[test]
    fn enforce_fixes_keeps_and_undoes() {
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(LSA, "LmCompatibilityLevel", &RegValue::Dword(3))
            .unwrap();
        let p = ComplianceProfile;
        let a = p.apply(
            &sys,
            "cis",
            &with_marks(win_value("enforce"), "d", &[], false),
            None,
        );
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert_eq!(lm(&sys), Some(RegValue::Dword(5)));
        let rec = a.record.unwrap();
        let r: Record = serde_json::from_value(rec.clone()).unwrap();
        assert!(r.remediated_rules.contains("lm"));
        assert_eq!(
            r.report.unwrap().counts.pass,
            1,
            "tested again after the fix"
        );

        // Next run: the rule passes, and the fix stays in place.
        let b = p.apply(
            &sys,
            "cis",
            &with_marks(win_value("enforce"), "d", &[], true),
            Some(&rec),
        );
        assert_eq!(b.state, SettingState::Compliant, "{:?}", b.detail);
        let rec = b.record.unwrap();
        let r: Record = serde_json::from_value(rec.clone()).unwrap();
        assert!(r.remediation.contains_key("windows.registry@1"));
        assert_eq!(lm(&sys), Some(RegValue::Dword(5)));

        // Back to audit: the fix is undone (the old value comes back) and the rule fails again.
        let c = p.apply(
            &sys,
            "cis",
            &with_marks(win_value("audit"), "d", &[], false),
            Some(&rec),
        );
        let r: Record = serde_json::from_value(c.record.clone().unwrap()).unwrap();
        assert!(r.remediation.is_empty());
        assert_eq!(lm(&sys), Some(RegValue::Dword(3)));

        // Removing the setting in enforce mode undoes too.
        let d = p.apply(
            &sys,
            "cis",
            &with_marks(win_value("enforce"), "d", &[], false),
            c.record.as_ref(),
        );
        assert_eq!(lm(&sys), Some(RegValue::Dword(5)));
        p.remove(&sys, d.record.as_ref().unwrap()).unwrap();
        assert_eq!(lm(&sys), Some(RegValue::Dword(3)));
    }

    #[test]
    fn the_policy_wins_over_a_fix() {
        let sys = FakeSys::new(Platform::Windows);
        sys.reg_set(LSA, "LmCompatibilityLevel", &RegValue::Dword(3))
            .unwrap();
        let a = ComplianceProfile.apply(
            &sys,
            "cis",
            &with_marks(win_value("enforce"), "d", &["windows.registry"], false),
            None,
        );
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("policy sets windows.registry"));
        assert_eq!(lm(&sys), Some(RegValue::Dword(3)));
    }

    #[test]
    fn prepare_force_and_uploads() {
        use mdm_core::policy::{MergedSetting, Scope, Setting};
        let mk = |ty: &str, v: Value| MergedSetting {
            setting: Setting {
                setting_type: ty.into(),
                id: "cis".into(),
                scope: Scope::Device,
                platforms: vec![],
                value: v,
            },
            policy_id: uuid::Uuid::nil(),
            policy_version: 1,
            priority: 0,
        };
        let mut merged = MergedPolicy {
            settings: vec![
                mk("desktop.compliance_profile@1", value("audit")),
                mk("linux.sysctl@1", json!({"values": {"a.b": "1"}})),
            ],
            overridden: vec![],
        };
        let mut applied = BTreeMap::new();
        applied.insert(
            "desktop.compliance_profile#cis".to_string(),
            serde_json::to_value(Record {
                report: Some(Report {
                    profile_id: "lab".into(),
                    profile_version: 1,
                    checked_at: Utc::now(),
                    results: vec![],
                    counts: Default::default(),
                    score: None,
                    state: ProfileState::Compliant,
                }),
                ..Default::default()
            })
            .unwrap(),
        );
        assert_eq!(force(&mut applied, Some("other")), 0);
        assert_eq!(force(&mut applied, None), 1);
        prepare(&mut merged, "dev-9", &applied);
        let v = &merged.settings[0].setting.value;
        assert_eq!(v[DEVICE], json!("dev-9"));
        assert_eq!(v[POLICY_TYPES], json!(["linux.sysctl"]));
        assert_eq!(v[FORCE], json!(true));
        // The marks don't change the value's hash.
        assert_eq!(value_hash(v), value_hash(&value("audit")));

        let up = pending_uploads(&applied);
        assert_eq!(up.len(), 1);
        assert_eq!(up[0].1.setting_id, "cis");
        mark_uploaded(&mut applied, &up[0].0);
        assert!(pending_uploads(&applied).is_empty());
    }
}
