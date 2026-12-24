// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The CIS hardening templates (schema/templates/cis-*.json, built by
//! schema/templates/cis/build.mjs; PLAN.md, "CIS hardening templates") are consistent:
//!
//! - every rule names its CIS recommendation and level, and every profile its benchmark;
//! - Level 2 holds every Level 1 rule unchanged;
//! - every remediation is part of a setting the template itself sets, so enforced and tested
//!   values can't drift apart;
//! - a device that holds exactly what the template's settings write passes every rule that has a
//!   remediation (a simulated probe answers from the settings), which catches a check expectation
//!   or regular expression that doesn't match the value MyDM writes.
//!
//! The last two checks also run over the Microsoft security baseline templates
//! (schema/templates/ms-baseline-*.json, built by `cargo run -p mdm-admx --example msbaseline --
//! build`; docs/design/compliance-configuration.md, Microsoft security baselines) and the NIST, PCI
//! DSS and DISA STIG templates (nist-800-53r5-*.json, pci-dss-4-*.json, stig-*.json, built by
//! schema/templates/frameworks/build.mjs), whose rules must each name a control of their framework.
//!
//! Every template also goes through the publish validation in `policy::schema_tests`.

use chrono::Utc;
use mdm_api::policy::POLICY_TEMPLATES;
use mdm_core::compliance::{
    evaluate, FileInfo, Observed, Probe, ProbeError, Profile, RegistryHive, RuleOutcome,
    ServiceInfo, ServiceState, StartMode,
};
use mdm_core::platform::Platform;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn cis_templates() -> Vec<(&'static str, Value)> {
    let out: Vec<_> = POLICY_TEMPLATES
        .iter()
        .filter(|(id, _)| id.starts_with("cis-"))
        .map(|(id, text)| (*id, serde_json::from_str::<Value>(text).expect(id)))
        .collect();
    assert!(out.len() >= 28, "CIS templates missing: {}", out.len());
    out
}

/// NIST SP 800-53, PCI DSS and DISA STIG templates, with the framework their rules cite.
fn framework_templates() -> Vec<(&'static str, &'static str, Value)> {
    let out: Vec<_> = POLICY_TEMPLATES
        .iter()
        .filter_map(|(id, text)| {
            let framework = if id.starts_with("nist-800-53r5-") {
                "nist_800_53r5"
            } else if id.starts_with("pci-dss-4-") {
                "pci_dss_4"
            } else if id.starts_with("stig-") {
                "stig"
            } else {
                return None;
            };
            let t = serde_json::from_str::<Value>(text).expect(id);
            Some((*id, framework, t))
        })
        .collect();
    assert!(
        out.len() >= 19,
        "NIST, PCI DSS and STIG templates missing: {}",
        out.len()
    );
    out
}

/// CIS, NIST, PCI DSS, DISA STIG and Microsoft security baseline templates: everything a check against
/// enforced values applies to.
fn hardening_templates() -> Vec<(&'static str, Value)> {
    let mut out = cis_templates();
    out.extend(framework_templates().into_iter().map(|(id, _, t)| (id, t)));
    let ms: Vec<_> = POLICY_TEMPLATES
        .iter()
        .filter(|(id, _)| id.starts_with("ms-baseline-"))
        .map(|(id, text)| (*id, serde_json::from_str::<Value>(text).expect(id)))
        .collect();
    assert!(
        ms.len() >= 3,
        "Microsoft baseline templates missing: {}",
        ms.len()
    );
    out.extend(ms);
    out
}

fn profile(t: &Value) -> Option<Profile> {
    t["settings"]
        .as_array()?
        .iter()
        .find(|s| {
            s["type"]
                .as_str()
                .is_some_and(mdm_core::compliance::setting::is_profile_setting)
        })
        .map(|s| serde_json::from_value(s["value"]["profile"].clone()).unwrap())
}

#[test]
fn rules_name_their_recommendation_and_level() {
    for (id, t) in cis_templates() {
        let p = profile(&t).unwrap_or_else(|| panic!("{id}: no profile"));
        p.validate().unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(p.id, id);
        assert!(
            p.benchmark
                .as_ref()
                .is_some_and(|b| b.title.starts_with("CIS ")),
            "{id}"
        );
        let max = if id.ends_with("-l1") { 1 } else { 2 };
        for r in &p.rules {
            let lvl = r.level.unwrap_or_else(|| panic!("{id}/{}: no level", r.id));
            assert!((1..=max).contains(&lvl), "{id}/{}: level {lvl}", r.id);
            let cis = r
                .reference
                .as_deref()
                .unwrap_or_else(|| panic!("{id}/{}", r.id));
            assert!(
                cis.split('.').all(|n| n.parse::<u32>().is_ok()),
                "{id}/{}: `{cis}` is not a recommendation number",
                r.id
            );
            assert!(r
                .references
                .iter()
                .any(|x| x.framework == "cis" && x.id == cis));
        }
    }
}

#[test]
fn framework_rules_name_their_controls() {
    for (id, framework, t) in framework_templates() {
        let p = profile(&t).unwrap_or_else(|| panic!("{id}: no profile"));
        p.validate().unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(p.id, id);
        for r in &p.rules {
            assert!(
                r.references.iter().any(|x| x.framework == framework),
                "{id}/{}: names no {framework} control",
                r.id
            );
            for x in r.references.iter().filter(|x| x.framework == framework) {
                let ok = if framework == "pci_dss_4" {
                    x.id.split('.').all(|n| n.parse::<u32>().is_ok())
                } else if framework == "stig" {
                    // WN11-CC-000038, RHEL-09-255040
                    let prefix = match id {
                        "stig-windows11" => "WN11-",
                        "stig-rhel9" => "RHEL-09-",
                        "stig-rhel10" => "RHEL-10-",
                        _ => panic!("{id}: which STIG IDs does it use?"),
                    };
                    x.id.strip_prefix(prefix).is_some_and(|rest| {
                        let n = rest.rsplit('-').next().unwrap_or_default();
                        n.len() == 6 && n.chars().all(|c| c.is_ascii_digit())
                    })
                } else {
                    // AC-7, IA-5(1)
                    x.id.split_once('-').is_some_and(|(family, n)| {
                        family.len() == 2
                            && family.chars().all(|c| c.is_ascii_uppercase())
                            && n.trim_end_matches(')')
                                .split('(')
                                .all(|n| n.parse::<u32>().is_ok())
                    })
                };
                assert!(ok, "{id}/{}: `{}` is not a control number", r.id, x.id);
            }
        }
    }
}

#[test]
fn level_2_contains_level_1() {
    let all: BTreeMap<_, _> = cis_templates().into_iter().collect();
    let mut pairs = 0;
    for (id, l1) in &all {
        let Some(base) = id.strip_suffix("-l1") else {
            continue;
        };
        let l2 = &all[format!("{base}-l2").as_str()];
        pairs += 1;
        let (Some(p1), Some(p2)) = (profile(l1), profile(l2)) else {
            continue;
        };
        // What Android's Level 2 adds is choices in Google's apps that a phone can't test.
        assert!(
            p2.rules.len() > p1.rules.len() || base == "cis-android",
            "{base}: Level 2 adds rules"
        );
        for r in &p1.rules {
            let r2 = p2.rules.iter().find(|x| x.id == r.id);
            assert_eq!(
                r2,
                Some(r),
                "{base}: Level 1 rule {} differs in Level 2",
                r.id
            );
        }
    }
    assert_eq!(pairs, 14);
}

/// `small` is contained in `big`: objects key by key, arrays element by element.
fn contains(big: &Value, small: &Value) -> bool {
    match (big, small) {
        (Value::Object(b), Value::Object(s)) => s
            .iter()
            .all(|(k, v)| b.get(k).is_some_and(|bv| contains(bv, v))),
        (Value::Array(b), Value::Array(s)) => s.iter().all(|v| b.contains(v)),
        _ => big == small,
    }
}

#[test]
fn every_remediation_is_enforced_by_the_template() {
    for (id, t) in hardening_templates() {
        let Some(p) = profile(&t) else { continue };
        let settings = t["settings"].as_array().unwrap();
        for r in &p.rules {
            let Some(fix) = &r.remediation else { continue };
            assert!(
                settings
                    .iter()
                    .any(|s| s["type"] == fix.setting_type && contains(&s["value"], &fix.value)),
                "{id}/{}: remediation {} is not in the template's settings",
                r.id,
                fix.setting_type
            );
        }
    }
}

/// A device that holds exactly what the template's settings write, as the agent's plugins write
/// it (secedit export, auditpol, registry, sysctl, the password plugin's files).
#[derive(Default)]
struct Simulated {
    registry: BTreeMap<String, Observed>,
    secpol: BTreeMap<(String, String), String>,
    audit: BTreeMap<String, u8>,
    sysctl: BTreeMap<String, String>,
    files: BTreeMap<String, String>,
    disabled_services: BTreeSet<String>,
    running_services: BTreeSet<String>,
    /// Facts of an Android phone.
    android: BTreeMap<String, Observed>,
}

fn reg_value(ty: &str, data: &Value) -> Observed {
    match ty {
        "dword" | "qword" => Observed::Int(data.as_i64().unwrap()),
        "multi_string" => Observed::Multi(
            data.as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect(),
        ),
        _ => Observed::Text(data.as_str().unwrap().to_string()),
    }
}

fn reg_key(key: &str, name: &str) -> String {
    let key = key.strip_prefix("HKLM\\").unwrap_or(key);
    format!(
        "{}\\{}",
        key.to_ascii_lowercase(),
        name.to_ascii_lowercase()
    )
}

impl Simulated {
    fn from_settings(settings: &[Value]) -> Self {
        let mut s = Simulated::default();
        let yes = || Observed::Text("yes".into());
        for (fact, v) in [
            ("screen_lock.set", yes()),
            ("screen_lock.sufficient", yes()),
            ("encryption", Observed::Text("file_based".into())),
            // Android itself keeps a device owner's phone to one user until a policy says otherwise.
            ("restriction:addUserDisabled", yes()),
        ] {
            s.android.insert(fact.into(), v);
        }
        for x in settings {
            if x["type"] == "android.screen_lock@1" {
                let ms: i64 = x["value"]["maximumTimeToLock"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                s.android.insert(
                    "screen_lock.timeout_seconds".into(),
                    Observed::Int(ms / 1000),
                );
            }
            if x["type"] == "android.restrictions@1" {
                for (k, v) in x["value"].as_object().unwrap() {
                    let on = v.as_bool().unwrap();
                    let text = if on { "yes" } else { "no" };
                    s.android
                        .insert(format!("restriction:{k}"), Observed::Text(text.into()));
                    if k == "debuggingFeaturesAllowed" && !on {
                        s.android.insert(
                            "developer.usb_debugging".into(),
                            Observed::Text("off".into()),
                        );
                    }
                }
            }
        }
        let freebsd = settings
            .iter()
            .any(|x| x["type"].as_str().unwrap().starts_with("freebsd."));
        for set in settings {
            let v = &set["value"];
            match set["type"].as_str().unwrap() {
                "windows.security_policy@1" => {
                    for (k, val) in v["account"].as_object().into_iter().flatten() {
                        let text = match val {
                            Value::Bool(b) => (*b as u8).to_string(),
                            Value::String(t) => format!("\"{t}\""),
                            other => other.to_string(),
                        };
                        s.secpol
                            .insert(("system access".into(), k.to_ascii_lowercase()), text);
                    }
                    for r in v["user_rights"].as_array().into_iter().flatten() {
                        let p: Vec<&str> = r["principals"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|x| x.as_str().unwrap())
                            .collect();
                        s.secpol.insert(
                            (
                                "privilege rights".into(),
                                r["right"].as_str().unwrap().to_ascii_lowercase(),
                            ),
                            p.join(","),
                        );
                    }
                    for a in v["audit"].as_array().into_iter().flatten() {
                        let bits = match a["audit"].as_str().unwrap() {
                            "success" => 1,
                            "failure" => 2,
                            "success_and_failure" => 3,
                            _ => 0,
                        };
                        s.audit.insert(
                            a["subcategory"].as_str().unwrap().to_ascii_lowercase(),
                            bits,
                        );
                    }
                    for o in v["security_options"].as_array().into_iter().flatten() {
                        s.registry.insert(
                            reg_key(o["key"].as_str().unwrap(), o["name"].as_str().unwrap()),
                            reg_value(o["type"].as_str().unwrap(), &o["data"]),
                        );
                    }
                }
                "windows.group_policy@1"
                    if v["scope"].as_str().unwrap_or("machine") == "machine" =>
                {
                    for o in v["values"].as_array().unwrap() {
                        let k = reg_key(o["key"].as_str().unwrap(), o["name"].as_str().unwrap());
                        // `delete` removes the value, as the Group Policy editor's Disabled does.
                        if o["type"] == "delete" {
                            s.registry.remove(&k);
                            continue;
                        }
                        s.registry
                            .insert(k, reg_value(o["type"].as_str().unwrap(), &o["data"]));
                    }
                }
                "windows.registry@1" => {
                    for o in v["values"].as_array().unwrap() {
                        let (key, name) = (o["key"].as_str().unwrap(), o["name"].as_str().unwrap());
                        s.registry.insert(
                            reg_key(key, name),
                            reg_value(o["type"].as_str().unwrap(), &o["data"]),
                        );
                        if let Some(svc) =
                            key.strip_prefix("HKLM\\SYSTEM\\CurrentControlSet\\Services\\")
                        {
                            if name == "Start" && o["data"] == 4 {
                                s.disabled_services.insert(svc.to_ascii_lowercase());
                            }
                        }
                    }
                }
                "windows.service@1" => {
                    if v["startup"] == "disabled" {
                        s.disabled_services
                            .insert(v["name"].as_str().unwrap().to_ascii_lowercase());
                    }
                }
                // A check may name a unit without `.service`, as systemctl takes it.
                "linux.systemd_unit@1" => {
                    let name = v["name"].as_str().unwrap();
                    let name = name.strip_suffix(".service").unwrap_or(name).to_string();
                    match (v["startup"].as_str(), v["state"].as_str()) {
                        (Some("disabled"), Some("stopped")) => s.disabled_services.insert(name),
                        (Some("enabled"), Some("running")) => s.running_services.insert(name),
                        other => panic!("{name}: {other:?}"),
                    };
                }
                "linux.sysctl@1" | "freebsd.sysctl@1" => {
                    for (k, val) in v["values"].as_object().unwrap() {
                        let text = val
                            .as_str()
                            .map(String::from)
                            .unwrap_or_else(|| val.to_string());
                        s.sysctl.insert(k.clone(), text);
                    }
                }
                // `sysrc` writes `name="VALUE"`; a service's script also needs its own variable.
                "freebsd.rc_conf@1" => {
                    let mut rc = String::new();
                    for (k, val) in v["variables"].as_object().into_iter().flatten() {
                        let text = match val {
                            Value::Bool(true) => "YES".to_string(),
                            Value::Bool(false) => "NO".to_string(),
                            Value::String(t) => t.clone(),
                            other => other.to_string(),
                        };
                        rc += &format!("{k}=\"{text}\"\n");
                    }
                    for (name, svc) in v["services"].as_object().into_iter().flatten() {
                        let on = svc["enable"] == true;
                        rc += &format!("{name}_enable=\"{}\"\n", if on { "YES" } else { "NO" });
                        if on {
                            s.running_services.insert(name.clone());
                        } else {
                            s.disabled_services.insert(name.clone());
                        }
                    }
                    s.files.insert("/etc/rc.conf".into(), rc);
                }
                "desktop.password@1" if freebsd => {
                    let mut caps = String::new();
                    if let Some(n) = v["min_length"].as_i64() {
                        caps += &format!("minpasswordlen={n}:");
                    }
                    if let Some(n) = v["max_age_days"].as_i64() {
                        caps += &format!("passwordtime={n}d:");
                    }
                    s.files.insert(
                        "/etc/login.conf".into(),
                        format!(
                            "default:\\\n\t:{caps}\\\n\t:passwd_format=sha512:\\\n\t:umask=022:\n"
                        ),
                    );
                }
                "desktop.password@1" => {
                    let mut pwq =
                        String::from("# Managed by the MyDM agent (desktop.password@1)\n");
                    if let Some(n) = v["min_length"].as_i64() {
                        pwq += &format!("minlen = {n}\n");
                    }
                    if v["complexity"] == true {
                        pwq += "minclass = 3\n";
                    }
                    s.files
                        .insert("/etc/security/pwquality.conf.d/90-mydm.conf".into(), pwq);
                    if let Some(n) = v["history"].as_i64() {
                        s.files.insert(
                            "/etc/security/pwhistory.conf".into(),
                            format!("remember = {n}\nenforce_for_root\n"),
                        );
                    }
                    if let Some(n) = v["lockout_threshold"].as_i64() {
                        let unlock = v["lockout_minutes"].as_i64().unwrap_or(15) * 60;
                        s.files.insert(
                            "/etc/security/faillock.conf".into(),
                            format!("deny = {n}\nunlock_time = {unlock}\nfail_interval = 900\n"),
                        );
                    }
                    let mut defs = String::from("#mydm# PASS_MAX_DAYS\t99999\n");
                    if let Some(n) = v["max_age_days"].as_i64() {
                        defs += &format!("PASS_MAX_DAYS {n}\n");
                    }
                    if let Some(n) = v["min_age_days"].as_i64() {
                        defs += &format!("PASS_MIN_DAYS {n}\n");
                    }
                    s.files.insert("/etc/login.defs".into(), defs);
                }
                _ => {}
            }
        }
        s
    }
}

impl Probe for Simulated {
    fn android(&mut self, fact: &str) -> Result<Option<Observed>, ProbeError> {
        Ok(self.android.get(fact).cloned())
    }
    fn registry(
        &mut self,
        hive: RegistryHive,
        key: &str,
        value_name: Option<&str>,
    ) -> Result<Option<Observed>, ProbeError> {
        assert_eq!(hive, RegistryHive::LocalMachine);
        Ok(self
            .registry
            .get(&reg_key(key, value_name.unwrap_or("")))
            .cloned())
    }
    fn file(&mut self, path: &str, _: bool) -> Result<Option<FileInfo>, ProbeError> {
        Ok(self.files.get(path).map(|c| FileInfo {
            mode: Some(0o644),
            owner: Some("root".into()),
            group: Some("root".into()),
            content: Some(c.clone()),
        }))
    }
    fn service(&mut self, name: &str) -> Result<Option<ServiceInfo>, ProbeError> {
        if self.running_services.contains(name) {
            return Ok(Some(ServiceInfo {
                state: ServiceState::Running,
                start: StartMode::Automatic,
            }));
        }
        Ok(self
            .disabled_services
            .contains(&name.to_ascii_lowercase())
            .then_some(ServiceInfo {
                state: ServiceState::Stopped,
                start: StartMode::Disabled,
            }))
    }
    fn sysctl(&mut self, key: &str) -> Result<Option<String>, ProbeError> {
        Ok(self.sysctl.get(key).cloned())
    }
    fn package(&mut self, _: &str) -> Result<Option<String>, ProbeError> {
        Ok(None)
    }
    fn security_policy(&mut self, section: &str, key: &str) -> Result<Option<String>, ProbeError> {
        Ok(self
            .secpol
            .get(&(section.to_ascii_lowercase(), key.to_ascii_lowercase()))
            .cloned())
    }
    fn audit_policy(&mut self, subcategory: &str) -> Result<Option<u8>, ProbeError> {
        let g = subcategory
            .trim_matches(|c| c == '{' || c == '}')
            .to_ascii_lowercase();
        Ok(Some(self.audit.get(&g).copied().unwrap_or(0)))
    }
}

#[test]
fn enforced_values_pass_their_own_checks() {
    for (id, t) in hardening_templates() {
        let Some(p) = profile(&t) else { continue };
        let platform: Platform = t["platforms"][0].as_str().unwrap().parse().unwrap();
        let mut probe = Simulated::from_settings(t["settings"].as_array().unwrap());
        let report = evaluate(&p, platform, &mut probe, &[], Utc::now());
        let fixed: BTreeSet<&str> = p
            .rules
            .iter()
            .filter(|r| r.remediation.is_some())
            .map(|r| r.id.as_str())
            .collect();
        assert!(!fixed.is_empty(), "{id}: nothing is enforced");
        let bad: Vec<String> = report
            .results
            .iter()
            .filter(|r| fixed.contains(r.rule_id.as_str()) && r.outcome != RuleOutcome::Pass)
            .map(|r| {
                format!(
                    "{} {:?} actual {:?} {:?}",
                    r.rule_id, r.outcome, r.actual, r.detail
                )
            })
            .collect();
        assert!(
            bad.is_empty(),
            "{id}: enforced rules fail their checks:\n{}",
            bad.join("\n")
        );
    }
}

/// An Android phone that holds the template's settings and has a screen lock fails only what no
/// setting can put right (`stock`: an old patch, an unlocked bootloader), and passes everything when
/// the phone itself is in order.
#[test]
fn android_settings_hold_what_the_profile_tests() {
    let mut templates = 0;
    for (id, t) in hardening_templates() {
        if t["platforms"][0] != "android" {
            continue;
        }
        let p = profile(&t).unwrap_or_else(|| panic!("{id}: no profile"));
        let settings = t["settings"].as_array().unwrap();
        for good in [true, false] {
            let mut probe = Simulated::from_settings(settings);
            for (fact, ok, bad) in [
                ("os.patch_age_days", Observed::Int(20), Observed::Int(400)),
                (
                    "boot.verified_state",
                    Observed::Text("green".into()),
                    Observed::Text("orange".into()),
                ),
                (
                    "boot.bootloader_locked",
                    Observed::Text("yes".into()),
                    Observed::Text("no".into()),
                ),
            ] {
                probe
                    .android
                    .insert(fact.into(), if good { ok } else { bad });
            }
            let report = evaluate(&p, Platform::Android, &mut probe, &[], Utc::now());
            let failed: BTreeSet<&str> = report
                .results
                .iter()
                .filter(|r| r.outcome != RuleOutcome::Pass)
                .map(|r| r.rule_id.as_str())
                .collect();
            let want: BTreeSet<&str> = if good {
                BTreeSet::new()
            } else {
                ["security-patch", "verified-boot", "bootloader-locked"].into()
            };
            assert_eq!(failed, want, "{id}");
        }
        templates += 1;
    }
    assert_eq!(templates, 4);
}

/// Linux services (`linux.systemd_unit@1`, one setting per unit): each setting has the rule that
/// tests it, the device passes that rule once the setting is applied, and only the rules that turn
/// something on by itself at a risk (firewalls) or can't be set (journald) stay report-only.
#[test]
fn linux_service_rules_are_enforced() {
    let mut templates = 0;
    for (id, t) in hardening_templates() {
        if t["platforms"][0] != "linux" {
            continue;
        }
        let Some(p) = profile(&t) else { continue };
        let settings = t["settings"].as_array().unwrap();
        let mut probe = Simulated::from_settings(settings);
        let report = evaluate(&p, Platform::Linux, &mut probe, &[], Utc::now());
        let mut tested = BTreeSet::new();
        for r in &p.rules {
            let check = serde_json::to_value(&r.check).unwrap();
            if check["type"] != "service" {
                continue;
            }
            let name = check["name"].as_str().unwrap();
            let unit = if name.contains('.') {
                name.to_string()
            } else {
                format!("{name}.service")
            };
            let setting = settings
                .iter()
                .find(|s| s["type"] == "linux.systemd_unit@1" && s["id"] == unit);
            if setting.is_none() {
                let kept = ["svc-journald", "svc-ufw", "svc-firewalld"].contains(&r.id.as_str())
                    || r.id.starts_with("stig-");
                assert!(kept, "{id}/{}: no setting enforces it", r.id);
                continue;
            }
            let got = report.results.iter().find(|x| x.rule_id == r.id).unwrap();
            assert_eq!(got.outcome, RuleOutcome::Pass, "{id}/{}", r.id);
            tested.insert(unit);
        }
        let set: BTreeSet<String> = settings
            .iter()
            .filter(|s| s["type"] == "linux.systemd_unit@1")
            .map(|s| s["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(set, tested, "{id}: every service setting has its rule");
        assert!(!set.is_empty(), "{id}: no services");
        templates += 1;
    }
    assert!(templates >= 30, "Linux templates missing: {templates}");
}
