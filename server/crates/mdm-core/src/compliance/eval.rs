// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Evaluation of a profile against one device, and the remediation plan for
//! enforce mode (PLAN.md, Compliance configuration: "Two modes per assignment").

use super::{
    compile_pattern, parse_mode, AntimalwareExpect, AuditExpect, Check, Exception, Expect,
    FileExpect, ModuleExpect, MountExpect, Profile, RegistryHive, Rule, Scalar, ServiceExpect,
    ServiceState, StartMode,
};
use crate::platform::Platform;
use crate::security_tools::{Category, SecurityTool, SignatureState, DEFAULT_STALE_DAYS};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// A value read from the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observed {
    /// REG_DWORD / REG_QWORD, or any number.
    Int(i64),
    /// REG_SZ / REG_EXPAND_SZ, a sysctl value, …
    Text(String),
    /// REG_MULTI_SZ.
    Multi(Vec<String>),
    /// REG_BINARY.
    Binary(Vec<u8>),
    /// Exists, without a value to compare (a registry key).
    Present,
}

impl Observed {
    fn display(&self) -> String {
        match self {
            Observed::Int(i) => i.to_string(),
            Observed::Text(s) => s.clone(),
            Observed::Multi(v) => v.join("; "),
            Observed::Binary(b) => hex::encode(b),
            Observed::Present => "present".into(),
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Observed::Int(i) => Some(*i),
            Observed::Text(s) => s.trim().parse().ok(),
            Observed::Multi(v) if v.len() == 1 => v[0].trim().parse().ok(),
            _ => None,
        }
    }

    fn equals(&self, want: &Scalar) -> bool {
        match (self, want) {
            (Observed::Int(a), Scalar::Int(b)) => a == b,
            (Observed::Int(a), Scalar::Text(t)) => t.trim().parse::<i64>().ok() == Some(*a),
            (Observed::Text(s), Scalar::Int(b)) => s.trim().parse::<i64>().ok() == Some(*b),
            (Observed::Text(s), Scalar::Text(t)) => normalise(s) == normalise(t),
            (Observed::Multi(v), w) if v.len() == 1 => Observed::Text(v[0].clone()).equals(w),
            (Observed::Binary(b), Scalar::Text(t)) => hex::encode(b).eq_ignore_ascii_case(t.trim()),
            _ => false,
        }
    }

    fn contains(&self, text: &str) -> bool {
        match self {
            Observed::Text(s) => s.contains(text),
            Observed::Multi(v) => v.iter().any(|s| s.contains(text)),
            _ => false,
        }
    }

    /// The items of a list value: a multi-string, or text split on commas.
    fn items(&self) -> Vec<String> {
        let raw: Vec<String> = match self {
            Observed::Multi(v) => v.clone(),
            Observed::Text(s) => s.split(',').map(String::from).collect(),
            Observed::Int(i) => vec![i.to_string()],
            Observed::Binary(_) | Observed::Present => vec![],
        };
        raw.iter()
            .map(|x| set_item(x))
            .filter(|x| !x.is_empty())
            .collect()
    }

    fn matches(&self, re: &regex::Regex) -> bool {
        match self {
            Observed::Multi(v) => v.iter().any(|s| re.is_match(s)),
            other => re.is_match(&other.display()),
        }
    }
}

/// A list item compared without case, surrounding space or a leading `*` (SIDs
/// in secedit exports).
fn set_item(s: &str) -> String {
    s.trim().trim_start_matches('*').to_ascii_lowercase()
}

/// What the agent found about a mount point.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountInfo {
    /// File system type, e.g. `tmpfs`.
    pub fstype: String,
    pub options: Vec<String>,
}

/// What the agent found about a kernel module.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModuleInfo {
    pub loaded: bool,
    pub loadable: bool,
}

/// What the agent found about a file. `None` fields are not available on this
/// platform (for example the Unix mode on Windows).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileInfo {
    pub mode: Option<u32>,
    pub owner: Option<String>,
    pub group: Option<String>,
    /// Filled when the probe was asked for the content.
    pub content: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    pub state: ServiceState,
    pub start: StartMode,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProbeError {
    /// This probe can't read this on this device; the rule is `unsupported`.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// Reading failed (access denied, tool missing…); the rule is `error`.
    #[error("{0}")]
    Failed(String),
}

/// Read-only access to the device, implemented by the agent per OS. `Ok(None)`
/// means "does not exist". Probes never change anything.
pub trait Probe {
    /// A registry value, or the key itself when `value_name` is `None`
    /// (return [`Observed::Present`]).
    fn registry(
        &mut self,
        hive: RegistryHive,
        key: &str,
        value_name: Option<&str>,
    ) -> Result<Option<Observed>, ProbeError>;
    /// File metadata; the content only when `with_content` is set.
    fn file(&mut self, path: &str, with_content: bool) -> Result<Option<FileInfo>, ProbeError>;
    fn service(&mut self, name: &str) -> Result<Option<ServiceInfo>, ProbeError>;
    fn sysctl(&mut self, key: &str) -> Result<Option<String>, ProbeError>;
    /// The installed version, or `None` when the package is not installed.
    fn package(&mut self, name: &str) -> Result<Option<String>, ProbeError>;
    /// Windows local security policy value (`secedit /export`), `None` when
    /// the key isn't set. Default: not supported (older probes).
    fn security_policy(
        &mut self,
        _section: &str,
        _key: &str,
    ) -> Result<Option<String>, ProbeError> {
        Err(ProbeError::Unsupported("security policy checks".into()))
    }
    /// Windows audit policy of a subcategory: 0 none, 1 success, 2 failure,
    /// 3 both; `None` when the subcategory is unknown.
    fn audit_policy(&mut self, _subcategory: &str) -> Result<Option<u8>, ProbeError> {
        Err(ProbeError::Unsupported("audit policy checks".into()))
    }
    /// The file system mounted exactly at `path`, `None` when none is.
    fn mount(&mut self, _path: &str) -> Result<Option<MountInfo>, ProbeError> {
        Err(ProbeError::Unsupported("mount checks".into()))
    }
    fn kernel_module(&mut self, _name: &str) -> Result<ModuleInfo, ProbeError> {
        Err(ProbeError::Unsupported("kernel module checks".into()))
    }
    /// What an Android phone says about itself; `None`: the app isn't there.
    fn android(&mut self, _fact: &str) -> Result<Option<Observed>, ProbeError> {
        Err(ProbeError::Unsupported("Android checks".into()))
    }
    fn antimalware(&mut self) -> Result<AntimalwareInfo, ProbeError> {
        Err(ProbeError::Unsupported("anti-malware checks".into()))
    }
}

/// What the agent found about the device's anti-malware.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AntimalwareInfo {
    /// The products of the inventory section `security_tools`.
    pub tools: Vec<SecurityTool>,
    /// Windows Security Center answered. It knows every product that protects a Windows client, so
    /// a product it says nothing about doesn't count there, whatever its service does.
    pub security_center: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOutcome {
    Pass,
    Fail,
    /// The check could not be carried out (probe failure).
    Error,
    /// The rule doesn't apply to this platform.
    NotApplicable,
    /// This agent doesn't know the check type or operator (rule 1: never a failure).
    Unsupported,
    /// Failed, but a live exception covers it.
    Exempt,
    /// Turned off by tailoring.
    Disabled,
    #[serde(other)]
    Unknown,
}

/// One row of `compliance_results`: the outcome and the actual value found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleResult {
    pub rule_id: String,
    pub outcome: RuleOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub pass: u32,
    pub fail: u32,
    pub error: u32,
    pub exempt: u32,
    pub not_applicable: u32,
    pub unsupported: u32,
    pub disabled: u32,
}

impl Counts {
    pub fn of(results: &[RuleResult]) -> Counts {
        let mut c = Counts::default();
        for r in results {
            *match r.outcome {
                RuleOutcome::Pass => &mut c.pass,
                RuleOutcome::Fail => &mut c.fail,
                RuleOutcome::Error => &mut c.error,
                RuleOutcome::Exempt => &mut c.exempt,
                RuleOutcome::NotApplicable => &mut c.not_applicable,
                RuleOutcome::Unsupported | RuleOutcome::Unknown => &mut c.unsupported,
                RuleOutcome::Disabled => &mut c.disabled,
            } += 1;
        }
        c
    }

    /// The score and the state these results make.
    pub fn summary(&self) -> (Option<u8>, ProfileState) {
        let scored = self.pass + self.fail;
        let score = (scored > 0).then(|| (self.pass * 100 / scored) as u8);
        let state = if self.fail > 0 {
            ProfileState::NonCompliant
        } else if self.error > 0 {
            ProfileState::Unknown
        } else {
            ProfileState::Compliant
        };
        (score, state)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileState {
    Compliant,
    NonCompliant,
    /// No failure, but some checks could not run.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub profile_id: String,
    pub profile_version: u64,
    pub checked_at: DateTime<Utc>,
    pub results: Vec<RuleResult>,
    pub counts: Counts,
    /// Percent of scored rules (pass + fail) that pass, rounded down so a
    /// device with a failure never shows 100. `None` when nothing was scored.
    pub score: Option<u8>,
    pub state: ProfileState,
}

enum Verdict {
    Pass,
    Fail(String),
    Error(String),
    Unsupported(String),
}

/// Evaluates every rule of `profile` on a device of `platform`. `exceptions`
/// are those the server resolved for this device; expired ones are ignored.
pub fn evaluate(
    profile: &Profile,
    platform: Platform,
    probe: &mut dyn Probe,
    exceptions: &[Exception],
    now: DateTime<Utc>,
) -> Report {
    let disabled = profile.disabled_rules();
    let tailored: HashMap<String, Rule> = profile
        .tailored_rules()
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect();
    let mut results = Vec::with_capacity(profile.rules.len());
    for original in &profile.rules {
        let result = match tailored.get(&original.id) {
            Some(rule) if !disabled.contains(original.id.as_str()) => {
                evaluate_rule(rule, platform, probe, exceptions, now)
            }
            _ => RuleResult {
                rule_id: original.id.clone(),
                outcome: RuleOutcome::Disabled,
                actual: None,
                detail: None,
            },
        };
        results.push(result);
    }
    let counts = Counts::of(&results);
    let (score, state) = counts.summary();
    Report {
        profile_id: profile.id.clone(),
        profile_version: profile.version,
        checked_at: now,
        results,
        counts,
        score,
        state,
    }
}

fn evaluate_rule(
    rule: &Rule,
    platform: Platform,
    probe: &mut dyn Probe,
    exceptions: &[Exception],
    now: DateTime<Utc>,
) -> RuleResult {
    let mut result = RuleResult {
        rule_id: rule.id.clone(),
        outcome: RuleOutcome::Pass,
        actual: None,
        detail: None,
    };
    if matches!(rule.check, Check::Unknown) {
        result.outcome = RuleOutcome::Unsupported;
        result.detail = Some("check type not supported by this agent".into());
        return result;
    }
    if (!rule.platforms.is_empty() && !rule.platforms.contains(&platform))
        || !rule.check.supported_on(platform)
    {
        result.outcome = RuleOutcome::NotApplicable;
        return result;
    }
    let (verdict, actual) = run_check(&rule.check, probe, now);
    result.actual = actual;
    match verdict {
        Verdict::Pass => {}
        Verdict::Fail(why) => {
            result.outcome = RuleOutcome::Fail;
            result.detail = Some(why);
            if let Some(ex) = exceptions
                .iter()
                .find(|e| e.rule_id == rule.id && e.is_active(now))
            {
                result.outcome = RuleOutcome::Exempt;
                result.detail = Some(format!(
                    "{}; exception: {} (approved by {}, until {})",
                    result.detail.unwrap_or_default(),
                    ex.reason,
                    ex.approved_by,
                    ex.expires_at.to_rfc3339()
                ));
            }
        }
        Verdict::Error(why) => {
            result.outcome = RuleOutcome::Error;
            result.detail = Some(why);
        }
        Verdict::Unsupported(why) => {
            result.outcome = RuleOutcome::Unsupported;
            result.detail = Some(why);
        }
    }
    result
}

fn probe_err(e: ProbeError) -> Verdict {
    match e {
        ProbeError::Unsupported(m) => Verdict::Unsupported(m),
        ProbeError::Failed(m) => Verdict::Error(m),
    }
}

fn run_check(
    check: &Check,
    probe: &mut dyn Probe,
    now: DateTime<Utc>,
) -> (Verdict, Option<String>) {
    match check {
        Check::Registry {
            hive,
            key,
            value_name,
            expect,
        } => {
            if *hive == RegistryHive::Unknown {
                return (Verdict::Unsupported("unknown registry hive".into()), None);
            }
            match probe.registry(*hive, key, value_name.as_deref()) {
                Ok(v) => scalar_verdict(expect, v.as_ref()),
                Err(e) => (probe_err(e), None),
            }
        }
        Check::Sysctl { key, expect } => match probe.sysctl(key) {
            Ok(v) => scalar_verdict(expect, v.map(Observed::Text).as_ref()),
            Err(e) => (probe_err(e), None),
        },
        Check::Package { name, installed } => match probe.package(name) {
            Ok(v) => {
                let actual = Some(match &v {
                    Some(ver) => format!("installed {ver}"),
                    None => "not installed".into(),
                });
                let verdict = if v.is_some() == *installed {
                    Verdict::Pass
                } else if *installed {
                    Verdict::Fail("package is not installed".into())
                } else {
                    Verdict::Fail("package is installed".into())
                };
                (verdict, actual)
            }
            Err(e) => (probe_err(e), None),
        },
        Check::File { path, expect } => {
            let with_content = expect.line.is_some()
                || expect.no_line.is_some()
                || expect.pattern.is_some()
                || expect.no_pattern.is_some();
            match probe.file(path, with_content) {
                Ok(info) => file_verdict(expect, info.as_ref()),
                Err(e) => (probe_err(e), None),
            }
        }
        Check::Service { name, expect } => match probe.service(name) {
            Ok(info) => service_verdict(expect, info.as_ref()),
            Err(e) => (probe_err(e), None),
        },
        Check::SecurityPolicy {
            section,
            key,
            expect,
        } => match probe.security_policy(section, key) {
            Ok(v) => scalar_verdict(expect, v.map(Observed::Text).as_ref()),
            Err(e) => (probe_err(e), None),
        },
        Check::AuditPolicy {
            subcategory,
            expect,
        } => match probe.audit_policy(subcategory) {
            Ok(v) => audit_verdict(expect, v),
            Err(e) => (probe_err(e), None),
        },
        Check::Mount { path, expect } => match probe.mount(path) {
            Ok(m) => mount_verdict(expect, m.as_ref()),
            Err(e) => (probe_err(e), None),
        },
        Check::KernelModule { name, expect } => match probe.kernel_module(name) {
            Ok(m) => module_verdict(expect, m),
            Err(e) => (probe_err(e), None),
        },
        Check::Android { fact, expect } => match probe.android(fact) {
            Ok(v) => scalar_verdict(expect, v.as_ref()),
            Err(e) => (probe_err(e), None),
        },
        Check::Antimalware { expect } => match probe.antimalware() {
            Ok(i) => antimalware_verdict(expect, &i, now),
            Err(e) => (probe_err(e), None),
        },
        Check::Unknown => (Verdict::Unsupported("unknown check type".into()), None),
    }
}

/// Passes when one product meets every expectation; otherwise says what each one lacks.
fn antimalware_verdict(
    expect: &AntimalwareExpect,
    info: &AntimalwareInfo,
    now: DateTime<Utc>,
) -> (Verdict, Option<String>) {
    let mut found = vec![];
    let mut why = vec![];
    for t in info.tools.iter().filter(|t| t.has(Category::Antimalware)) {
        let on = match t.enabled {
            Some(on) => on,
            None => t.running == Some(true) && !info.security_center,
        };
        let state = match t.extra.get("protection").and_then(|p| p.as_str()) {
            Some("expired") => "expired",
            Some("snoozed") => "paused",
            _ if on => "on",
            _ => "off",
        };
        let sig = t.signature_state(now, DEFAULT_STALE_DAYS);
        let definitions = match sig {
            SignatureState::Current => "definitions current",
            SignatureState::Stale => "definitions out of date",
            SignatureState::Unknown => "definitions not reported",
        };
        let seen = format!("{}: {state}, {definitions}", t.name);
        let mut lacks = vec![];
        if !expect.products.is_empty() && !expect.products.contains(&t.product_key) {
            lacks.push("not an accepted product");
        }
        if expect.enabled && !on {
            lacks.push(match state {
                "expired" => "expired",
                "paused" => "paused",
                _ => "off",
            });
        }
        if expect.signatures_current && sig == SignatureState::Stale {
            lacks.push("definitions out of date");
        }
        if lacks.is_empty() {
            return (Verdict::Pass, Some(seen));
        }
        why.push(format!("{}: {}", t.name, lacks.join(", ")));
        found.push(seen);
    }
    if found.is_empty() {
        return (
            Verdict::Fail("no anti-malware product found".into()),
            Some("none".into()),
        );
    }
    (Verdict::Fail(why.join("; ")), Some(found.join("; ")))
}

fn audit_verdict(expect: &AuditExpect, v: Option<u8>) -> (Verdict, Option<String>) {
    let Some(v) = v else {
        return (
            Verdict::Error("audit subcategory not found".into()),
            Some("missing".into()),
        );
    };
    let (success, failure) = (v & 1 != 0, v & 2 != 0);
    let actual = Some(
        match (success, failure) {
            (true, true) => "success and failure",
            (true, false) => "success",
            (false, true) => "failure",
            (false, false) => "no auditing",
        }
        .to_string(),
    );
    let mut fails = vec![];
    for (want, got, what) in [
        (expect.success, success, "success"),
        (expect.failure, failure, "failure"),
    ] {
        match want {
            Some(true) if !got => fails.push(format!("{what} not audited")),
            Some(false) if got => fails.push(format!("{what} must not be audited")),
            _ => {}
        }
    }
    let verdict = if fails.is_empty() {
        Verdict::Pass
    } else {
        Verdict::Fail(fails.join("; "))
    };
    (verdict, actual)
}

fn mount_verdict(expect: &MountExpect, m: Option<&MountInfo>) -> (Verdict, Option<String>) {
    let Some(m) = m else {
        let verdict = if expect.mounted == Some(false) {
            Verdict::Pass
        } else {
            Verdict::Fail("not a separate file system".into())
        };
        return (verdict, Some("not mounted".into()));
    };
    let actual = Some(format!("{} ({})", m.fstype, m.options.join(",")));
    if expect.mounted == Some(false) {
        return (
            Verdict::Fail("must not be a separate file system".into()),
            actual,
        );
    }
    let has = |o: &str| m.options.iter().any(|x| x == o);
    let mut fails = vec![];
    let missing: Vec<&str> = expect
        .options
        .iter()
        .map(String::as_str)
        .filter(|o| !has(o))
        .collect();
    if !missing.is_empty() {
        fails.push(format!("missing {}", missing.join(", ")));
    }
    let extra: Vec<&str> = expect
        .no_options
        .iter()
        .map(String::as_str)
        .filter(|o| has(o))
        .collect();
    if !extra.is_empty() {
        fails.push(format!("must not have {}", extra.join(", ")));
    }
    let verdict = if fails.is_empty() {
        Verdict::Pass
    } else {
        Verdict::Fail(fails.join("; "))
    };
    (verdict, actual)
}

fn module_verdict(expect: &ModuleExpect, m: ModuleInfo) -> (Verdict, Option<String>) {
    let actual = Some(format!(
        "{}, {}",
        if m.loaded { "loaded" } else { "not loaded" },
        if m.loadable {
            "loadable"
        } else {
            "not loadable"
        }
    ));
    let mut fails = vec![];
    if expect.loaded.is_some_and(|w| w != m.loaded) {
        fails.push(if m.loaded {
            "module is loaded"
        } else {
            "module is not loaded"
        });
    }
    if expect.loadable.is_some_and(|w| w != m.loadable) {
        fails.push(if m.loadable {
            "module can be loaded"
        } else {
            "module can't be loaded"
        });
    }
    let verdict = if fails.is_empty() {
        Verdict::Pass
    } else {
        Verdict::Fail(fails.join("; "))
    };
    (verdict, actual)
}

/// Lowercase-insensitive is not applied: Linux values are case-sensitive.
/// Whitespace runs collapse to one space and the ends are trimmed, since sysctl
/// prints tabs between numbers and config files vary in spacing.
fn normalise(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn scalar_verdict(expect: &Expect, observed: Option<&Observed>) -> (Verdict, Option<String>) {
    let actual = Some(observed.map_or_else(|| "missing".into(), Observed::display));
    let verdict = match (expect, observed) {
        (Expect::Unknown, _) => {
            Verdict::Unsupported("comparison not supported by this agent".into())
        }
        (Expect::Exists, Some(_)) | (Expect::Absent, None) => Verdict::Pass,
        (Expect::Exists, None) => Verdict::Fail("missing".into()),
        (Expect::Absent, Some(_)) => Verdict::Fail("present but must be absent".into()),
        (Expect::SetEquals { values }, None) => pass_if(values.is_empty(), || {
            format!("expected {}", values.join(", "))
        }),
        (_, None) => Verdict::Fail("missing".into()),
        (Expect::Equals { value }, Some(o)) => {
            pass_if(o.equals(value), || format!("expected {value}"))
        }
        (Expect::NotEquals { value }, Some(o)) => {
            pass_if(!o.equals(value), || format!("must not be {value}"))
        }
        (Expect::OneOf { values }, Some(o)) => pass_if(values.iter().any(|v| o.equals(v)), || {
            let list: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            format!("expected one of {}", list.join(", "))
        }),
        (Expect::Contains { text }, Some(o)) => {
            pass_if(o.contains(text), || format!("does not contain `{text}`"))
        }
        (Expect::AtLeast { value }, Some(o)) => match o.as_int() {
            Some(n) => pass_if(n >= *value, || format!("expected at least {value}")),
            None => Verdict::Fail("not a number".into()),
        },
        (Expect::AtMost { value }, Some(o)) => match o.as_int() {
            Some(n) => pass_if(n <= *value, || format!("expected at most {value}")),
            None => Verdict::Fail("not a number".into()),
        },
        (Expect::Between { min, max }, Some(o)) => match o.as_int() {
            Some(n) => pass_if(n >= *min && n <= *max, || {
                format!("expected {min} to {max}")
            }),
            None => Verdict::Fail("not a number".into()),
        },
        (Expect::SetEquals { values }, Some(o)) => {
            let have: std::collections::BTreeSet<String> = o.items().into_iter().collect();
            let want: std::collections::BTreeSet<String> = values
                .iter()
                .map(|v| set_item(v))
                .filter(|v| !v.is_empty())
                .collect();
            pass_if(have == want, || {
                if want.is_empty() {
                    "expected nobody".to_string()
                } else {
                    format!("expected exactly {}", values.join(", "))
                }
            })
        }
        (Expect::Matches { pattern }, Some(o)) => match compile_pattern(pattern) {
            Ok(re) => pass_if(o.matches(&re), || format!("does not match `{pattern}`")),
            Err(e) => Verdict::Error(e),
        },
    };
    (verdict, actual)
}

fn pass_if(ok: bool, why: impl FnOnce() -> String) -> Verdict {
    if ok {
        Verdict::Pass
    } else {
        Verdict::Fail(why())
    }
}

fn has_line(content: &str, line: &str) -> bool {
    let want = normalise(line);
    content.lines().any(|l| normalise(l) == want)
}

fn file_verdict(expect: &FileExpect, info: Option<&FileInfo>) -> (Verdict, Option<String>) {
    let Some(info) = info else {
        // Any expectation other than `exists: false` implies the file exists.
        let verdict = if expect.exists == Some(false) {
            Verdict::Pass
        } else {
            Verdict::Fail("file is missing".into())
        };
        return (verdict, Some("missing".into()));
    };
    let mut actual = vec!["exists".to_string()];
    if let Some(m) = info.mode {
        actual.push(format!("mode {m:04o}"));
    }
    if let Some(o) = &info.owner {
        actual.push(format!("owner {o}"));
    }
    if let Some(g) = &info.group {
        actual.push(format!("group {g}"));
    }
    let actual = Some(actual.join(", "));
    if expect.exists == Some(false) {
        return (
            Verdict::Fail("file exists but must be absent".into()),
            actual,
        );
    }
    let mut fails = Vec::new();
    if let Some(max) = &expect.mode_max {
        let Some(max) = parse_mode(max) else {
            return (Verdict::Error(format!("invalid mode_max `{max}`")), actual);
        };
        match info.mode {
            Some(m) if m & !max & 0o7777 != 0 => {
                fails.push(format!("mode {m:04o} is more permissive than {max:04o}"))
            }
            Some(_) => {}
            None => {
                return (
                    Verdict::Unsupported("file mode not available on this platform".into()),
                    actual,
                )
            }
        }
    }
    for (want, got, what) in [
        (&expect.owner, &info.owner, "owner"),
        (&expect.group, &info.group, "group"),
    ] {
        if let Some(want) = want {
            match got {
                Some(got) if got == want => {}
                Some(got) => fails.push(format!("{what} is {got}, expected {want}")),
                None => {
                    return (
                        Verdict::Unsupported(format!("file {what} not available on this platform")),
                        actual,
                    )
                }
            }
        }
    }
    let patterns = expect.pattern.is_some() || expect.no_pattern.is_some();
    if expect.line.is_some() || expect.no_line.is_some() || patterns {
        let Some(content) = &info.content else {
            return (
                Verdict::Error("file content could not be read".into()),
                actual,
            );
        };
        if let Some(line) = &expect.line {
            if !has_line(content, line) {
                fails.push(format!("no line `{line}`"));
            }
        }
        if let Some(line) = &expect.no_line {
            if has_line(content, line) {
                fails.push(format!("has line `{line}`"));
            }
        }
        for (p, must) in [(&expect.pattern, true), (&expect.no_pattern, false)] {
            let Some(p) = p else { continue };
            let re = match compile_pattern(p) {
                Ok(re) => re,
                Err(e) => return (Verdict::Error(e), actual),
            };
            let hit = content.lines().any(|l| re.is_match(l));
            if must && !hit {
                fails.push(format!("no line matches `{p}`"));
            }
            if !must && hit {
                fails.push(format!("a line matches `{p}`"));
            }
        }
    }
    if fails.is_empty() {
        (Verdict::Pass, actual)
    } else {
        (Verdict::Fail(fails.join("; ")), actual)
    }
}

fn service_verdict(
    expect: &ServiceExpect,
    info: Option<&ServiceInfo>,
) -> (Verdict, Option<String>) {
    let Some(info) = info else {
        let verdict = if expect.absent_ok {
            Verdict::Pass
        } else {
            Verdict::Fail("service is not installed".into())
        };
        return (verdict, Some("not installed".into()));
    };
    let actual = Some(format!(
        "{}, {}",
        serde_json::to_value(info.state)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default(),
        serde_json::to_value(info.start)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default()
    ));
    if expect.state == Some(ServiceState::Unknown) || expect.start == Some(StartMode::Unknown) {
        return (
            Verdict::Unsupported("service expectation not supported by this agent".into()),
            actual,
        );
    }
    let mut fails = Vec::new();
    if let Some(s) = expect.state {
        if s != info.state {
            fails.push(format!(
                "state is not {}",
                if s == ServiceState::Running {
                    "running"
                } else {
                    "stopped"
                }
            ));
        }
    }
    if let Some(s) = expect.start {
        if s != info.start {
            let want = match s {
                StartMode::Automatic => "automatic",
                StartMode::Manual => "manual",
                _ => "disabled",
            };
            fails.push(format!("start mode is not {want}"));
        }
    }
    if fails.is_empty() {
        (Verdict::Pass, actual)
    } else {
        (Verdict::Fail(fails.join("; ")), actual)
    }
}

/// Settings that fix the failing rules of a report (enforce mode). The agent
/// applies `settings` through its plugins, then evaluates again.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RemediationPlan {
    /// `type@major` → merged (partial) setting value.
    pub settings: BTreeMap<String, serde_json::Value>,
    /// Rules whose remediation is in `settings`.
    pub rules: Vec<String>,
    /// Failing rules with no remediation: they stay failing until fixed by hand.
    pub manual: Vec<String>,
    /// Two rules wanted different values for the same field; the first rule
    /// (profile order) wins and the clash is reported.
    pub conflicts: Vec<RemediationConflict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationConflict {
    pub rule_id: String,
    pub setting_type: String,
    /// The top-level field that clashed; empty when the values aren't objects.
    pub field: String,
}

/// Builds the remediation plan from a report: only `fail` rules are
/// remediated (exempt, error and unsupported ones are left alone). Values of
/// the same setting type are merged field by field.
pub fn remediation_plan(profile: &Profile, report: &Report) -> RemediationPlan {
    let failing: Vec<&str> = report
        .results
        .iter()
        .filter(|r| r.outcome == RuleOutcome::Fail)
        .map(|r| r.rule_id.as_str())
        .collect();
    let mut plan = RemediationPlan::default();
    for rule in profile.tailored_rules() {
        if !failing.contains(&rule.id.as_str()) {
            continue;
        }
        let Some(rem) = &rule.remediation else {
            plan.manual.push(rule.id.clone());
            continue;
        };
        plan.rules.push(rule.id.clone());
        let mut clashes = vec![];
        match plan.settings.get_mut(&rem.setting_type) {
            None => {
                plan.settings
                    .insert(rem.setting_type.clone(), rem.value.clone());
            }
            Some(existing) => merge_value(existing, &rem.value, "", &mut clashes),
        }
        for field in clashes {
            plan.conflicts.push(RemediationConflict {
                rule_id: rule.id.clone(),
                setting_type: rem.setting_type.clone(),
                field,
            });
        }
    }
    plan
}

/// Merges `add` into `have`: objects field by field (deeply), lists by adding
/// the items not there yet (account policy, user rights and audit entries from
/// several rules land in one `windows.security_policy@1`), equal values stay;
/// anything else is a clash at its `/`-separated path and the first value wins.
fn merge_value(
    have: &mut serde_json::Value,
    add: &serde_json::Value,
    path: &str,
    clashes: &mut Vec<String>,
) {
    use serde_json::Value;
    if have == add {
        return;
    }
    match (have, add) {
        (Value::Object(h), Value::Object(a)) => {
            for (k, v) in a {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}/{k}")
                };
                match h.get_mut(k) {
                    None => {
                        h.insert(k.clone(), v.clone());
                    }
                    Some(cur) => merge_value(cur, v, &p, clashes),
                }
            }
        }
        (Value::Array(h), Value::Array(a)) => {
            for v in a {
                if !h.contains(v) {
                    h.push(v.clone());
                }
            }
        }
        _ => clashes.push(path.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::sample_profile;
    use super::super::Tailoring;
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    /// An in-memory device.
    #[derive(Default)]
    struct FakeProbe {
        registry: HashMap<String, Observed>,
        files: HashMap<String, FileInfo>,
        services: HashMap<String, ServiceInfo>,
        sysctl: HashMap<String, String>,
        packages: HashMap<String, String>,
        fail_sysctl: bool,
        antimalware: Option<AntimalwareInfo>,
    }

    impl Probe for FakeProbe {
        fn antimalware(&mut self) -> Result<AntimalwareInfo, ProbeError> {
            self.antimalware
                .clone()
                .ok_or_else(|| ProbeError::Unsupported("nothing reports it".into()))
        }
        fn registry(
            &mut self,
            hive: RegistryHive,
            key: &str,
            value_name: Option<&str>,
        ) -> Result<Option<Observed>, ProbeError> {
            let k = format!("{}\\{}\\{}", hive.as_str(), key, value_name.unwrap_or(""));
            Ok(self.registry.get(&k).cloned())
        }
        fn file(&mut self, path: &str, with_content: bool) -> Result<Option<FileInfo>, ProbeError> {
            Ok(self.files.get(path).cloned().map(|mut f| {
                if !with_content {
                    f.content = None;
                }
                f
            }))
        }
        fn service(&mut self, name: &str) -> Result<Option<ServiceInfo>, ProbeError> {
            Ok(self.services.get(name).cloned())
        }
        fn sysctl(&mut self, key: &str) -> Result<Option<String>, ProbeError> {
            if self.fail_sysctl {
                return Err(ProbeError::Failed("sysctl: permission denied".into()));
            }
            Ok(self.sysctl.get(key).cloned())
        }
        fn package(&mut self, name: &str) -> Result<Option<String>, ProbeError> {
            Ok(self.packages.get(name).cloned())
        }
    }

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 27, 12, 0, 0).unwrap()
    }

    fn good_linux() -> FakeProbe {
        let mut p = FakeProbe::default();
        p.sysctl.insert("net.ipv4.ip_forward".into(), "0".into());
        p.files.insert(
            "/etc/ssh/sshd_config".into(),
            FileInfo {
                mode: Some(0o600),
                owner: Some("root".into()),
                group: Some("root".into()),
                content: Some(
                    "# comment\nPermitRootLogin   no\nPasswordAuthentication no\n".into(),
                ),
            },
        );
        p
    }

    fn outcome(r: &Report, id: &str) -> RuleOutcome {
        r.results.iter().find(|x| x.rule_id == id).unwrap().outcome
    }

    #[test]
    fn any_antimalware_that_protects_passes() {
        let run = |check: serde_json::Value, info: Option<AntimalwareInfo>| {
            let p: Profile = serde_json::from_value(json!({"id": "p", "version": 1, "name": "P",
                "rules": [{"id": "av", "title": "Anti-malware is on", "check": check}]}))
            .unwrap();
            p.validate().unwrap();
            let mut probe = FakeProbe {
                antimalware: info,
                ..Default::default()
            };
            evaluate(&p, Platform::Windows, &mut probe, &[], now()).results[0].clone()
        };
        let any = json!({"type": "antimalware"});
        let info = |tools: serde_json::Value, security_center: bool| {
            Some(AntimalwareInfo {
                tools: serde_json::from_value(tools).unwrap(),
                security_center,
            })
        };
        let defender = json!({"product_key": "microsoft-defender", "name": "Defender",
            "categories": ["antimalware"], "running": true, "enabled": false, "mode": "Passive Mode"});
        let other = |state: &str, current: bool| {
            json!({"product_key": "norton", "name": "Norton", "categories": ["antimalware"],
                "enabled": state == "on", "protection": state, "signatures": {"up_to_date": current}})
        };

        let r = run(
            any.clone(),
            info(json!([defender, other("on", true)]), true),
        );
        assert_eq!(r.outcome, RuleOutcome::Pass);
        assert_eq!(r.actual.as_deref(), Some("Norton: on, definitions current"));
        for (state, word) in [
            ("off", "off"),
            ("snoozed", "paused"),
            ("expired", "expired"),
        ] {
            let r = run(
                any.clone(),
                info(json!([defender, other(state, true)]), true),
            );
            assert_eq!(r.outcome, RuleOutcome::Fail);
            assert_eq!(r.detail, Some(format!("Defender: off; Norton: {word}")));
        }
        let r = run(any.clone(), info(json!([other("on", false)]), true));
        assert_eq!(r.outcome, RuleOutcome::Fail);
        assert_eq!(r.detail.as_deref(), Some("Norton: definitions out of date"));
        let only = json!({"type": "antimalware", "expect": {"products": ["microsoft-defender"]}});
        let r = run(only, info(json!([other("on", true)]), true));
        assert_eq!(r.detail.as_deref(), Some("Norton: not an accepted product"));
        assert_eq!(
            run(any.clone(), info(json!([]), true)).outcome,
            RuleOutcome::Fail
        );

        // Only its service is known: enough where nothing else can tell, not where Security
        // Center answers and doesn't name it.
        let service = json!([{"product_key": "clamav", "name": "ClamAV",
            "categories": ["antimalware"], "running": true}]);
        let r = run(any.clone(), info(service.clone(), false));
        assert_eq!(r.outcome, RuleOutcome::Pass);
        assert_eq!(
            r.actual.as_deref(),
            Some("ClamAV: on, definitions not reported")
        );
        assert_eq!(
            run(any.clone(), info(service, true)).outcome,
            RuleOutcome::Fail
        );
        // Nothing can tell: never a failure.
        assert_eq!(run(any, None).outcome, RuleOutcome::Unsupported);
    }

    #[test]
    fn compliant_linux_device() {
        let p = sample_profile();
        let r = evaluate(&p, Platform::Linux, &mut good_linux(), &[], now());
        assert_eq!(outcome(&r, "ip_forward"), RuleOutcome::Pass);
        assert_eq!(outcome(&r, "pass_len"), RuleOutcome::NotApplicable);
        assert_eq!(outcome(&r, "sshd_root"), RuleOutcome::Pass);
        assert_eq!(outcome(&r, "telnet"), RuleOutcome::Pass);
        assert_eq!(outcome(&r, "avahi"), RuleOutcome::Pass, "absent_ok");
        assert_eq!(r.counts.pass, 4);
        assert_eq!(r.score, Some(100));
        assert_eq!(r.state, ProfileState::Compliant);
        let actual = r
            .results
            .iter()
            .find(|x| x.rule_id == "sshd_root")
            .unwrap()
            .actual
            .clone();
        assert_eq!(
            actual.as_deref(),
            Some("exists, mode 0600, owner root, group root")
        );
    }

    #[test]
    fn failing_linux_device_and_score() {
        let p = sample_profile();
        let mut probe = good_linux();
        probe
            .sysctl
            .insert("net.ipv4.ip_forward".into(), "1".into());
        probe.packages.insert("telnet".into(), "0.17-44".into());
        probe.services.insert(
            "avahi-daemon".into(),
            ServiceInfo {
                state: ServiceState::Running,
                start: StartMode::Automatic,
            },
        );
        let f = probe.files.get_mut("/etc/ssh/sshd_config").unwrap();
        f.mode = Some(0o644);
        f.content = Some("PermitRootLogin yes\n".into());
        let r = evaluate(&p, Platform::Linux, &mut probe, &[], now());
        assert_eq!(r.counts.fail, 4);
        assert_eq!(r.score, Some(0));
        assert_eq!(r.state, ProfileState::NonCompliant);
        let ssh = r.results.iter().find(|x| x.rule_id == "sshd_root").unwrap();
        assert_eq!(
            ssh.detail.as_deref(),
            Some("mode 0644 is more permissive than 0600; no line `PermitRootLogin no`")
        );
        let ip = r
            .results
            .iter()
            .find(|x| x.rule_id == "ip_forward")
            .unwrap();
        assert_eq!(ip.actual.as_deref(), Some("1"));
        assert_eq!(ip.detail.as_deref(), Some("expected 0"));
        let tel = r.results.iter().find(|x| x.rule_id == "telnet").unwrap();
        assert_eq!(tel.actual.as_deref(), Some("installed 0.17-44"));

        // 3 of 4 pass: rounded down, never 100 with a failure.
        let mut probe = good_linux();
        probe.packages.insert("telnet".into(), "1".into());
        let r = evaluate(&p, Platform::Linux, &mut probe, &[], now());
        assert_eq!(r.score, Some(75));
    }

    #[test]
    fn windows_registry_checks() {
        let p = sample_profile();
        let mut probe = FakeProbe::default();
        let k = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MinimumPasswordLength";
        probe.registry.insert(k.into(), Observed::Int(8));
        let r = evaluate(&p, Platform::Windows, &mut probe, &[], now());
        assert_eq!(outcome(&r, "pass_len"), RuleOutcome::Fail);
        assert_eq!(outcome(&r, "ip_forward"), RuleOutcome::NotApplicable);
        probe.registry.insert(k.into(), Observed::Int(14));
        let r = evaluate(&p, Platform::Windows, &mut probe, &[], now());
        assert_eq!(outcome(&r, "pass_len"), RuleOutcome::Pass);
        probe.registry.remove(k);
        let r = evaluate(&p, Platform::Windows, &mut probe, &[], now());
        let res = r.results.iter().find(|x| x.rule_id == "pass_len").unwrap();
        assert_eq!(
            (res.outcome, res.actual.as_deref()),
            (RuleOutcome::Fail, Some("missing"))
        );
    }

    #[test]
    fn scalar_comparisons() {
        let t = |e: Expect, o: Option<Observed>| {
            matches!(scalar_verdict(&e, o.as_ref()).0, Verdict::Pass)
        };
        let txt = |s: &str| Some(Observed::Text(s.into()));
        assert!(t(
            Expect::Equals {
                value: Scalar::Int(4096)
            },
            txt(" 4096\n")
        ));
        assert!(t(
            Expect::Equals {
                value: Scalar::Text("4096 87380 6291456".into())
            },
            txt("4096\t87380\t6291456")
        ));
        assert!(t(
            Expect::Equals {
                value: Scalar::Text("1".into())
            },
            Some(Observed::Int(1))
        ));
        assert!(!t(
            Expect::Equals {
                value: Scalar::Text("Yes".into())
            },
            txt("yes")
        ));
        assert!(t(
            Expect::NotEquals {
                value: Scalar::Int(1)
            },
            txt("0")
        ));
        assert!(t(
            Expect::OneOf {
                values: vec![Scalar::Int(1), Scalar::Int(2)]
            },
            Some(Observed::Int(2))
        ));
        assert!(t(Expect::AtMost { value: 900 }, Some(Observed::Int(600))));
        assert!(!t(Expect::AtMost { value: 900 }, txt("abc")));
        assert!(t(
            Expect::Contains {
                text: "NTLMv2".into()
            },
            Some(Observed::Multi(vec!["x".into(), "use NTLMv2".into()]))
        ));
        assert!(t(
            Expect::Equals {
                value: Scalar::Text("01FF".into())
            },
            Some(Observed::Binary(vec![1, 255]))
        ));
        assert!(t(Expect::Exists, Some(Observed::Present)));
        assert!(t(Expect::Absent, None));
        assert!(!t(Expect::Absent, Some(Observed::Int(0))));
        assert!(
            !t(
                Expect::NotEquals {
                    value: Scalar::Int(1)
                },
                None
            ),
            "missing never passes a comparison"
        );
        assert!(matches!(
            scalar_verdict(&Expect::Unknown, None).0,
            Verdict::Unsupported(_)
        ));
    }

    #[test]
    fn file_absence_and_platform_gaps() {
        let mut e = FileExpect {
            exists: Some(false),
            ..Default::default()
        };
        assert!(matches!(file_verdict(&e, None).0, Verdict::Pass));
        assert!(matches!(
            file_verdict(&e, Some(&FileInfo::default())).0,
            Verdict::Fail(_)
        ));
        e.exists = Some(true);
        assert!(matches!(file_verdict(&e, None).0, Verdict::Fail(_)));
        // Windows: no Unix mode.
        let e = FileExpect {
            mode_max: Some("0600".into()),
            ..Default::default()
        };
        assert!(matches!(
            file_verdict(&e, Some(&FileInfo::default())).0,
            Verdict::Unsupported(_)
        ));
        let e = FileExpect {
            no_line: Some("PermitEmptyPasswords yes".into()),
            ..Default::default()
        };
        let info = FileInfo {
            content: Some("PermitEmptyPasswords  yes".into()),
            ..Default::default()
        };
        assert!(matches!(file_verdict(&e, Some(&info)).0, Verdict::Fail(_)));
        assert!(matches!(
            file_verdict(&e, Some(&FileInfo::default())).0,
            Verdict::Error(_)
        ));
        // setuid bit beyond the maximum fails too.
        let e = FileExpect {
            mode_max: Some("0755".into()),
            ..Default::default()
        };
        let info = FileInfo {
            mode: Some(0o4755),
            ..Default::default()
        };
        assert!(matches!(file_verdict(&e, Some(&info)).0, Verdict::Fail(_)));
    }

    #[test]
    fn errors_unsupported_and_unknown_checks() {
        let mut p = sample_profile();
        p.rules.push(
            serde_json::from_value(
                json!({"id": "future", "title": "f", "check": {"type": "selinux_boolean", "name": "httpd_can_network_connect"}}),
            )
            .unwrap(),
        );
        let mut probe = good_linux();
        probe.fail_sysctl = true;
        let r = evaluate(&p, Platform::Linux, &mut probe, &[], now());
        assert_eq!(outcome(&r, "ip_forward"), RuleOutcome::Error);
        assert_eq!(outcome(&r, "future"), RuleOutcome::Unsupported);
        assert_eq!(r.counts.unsupported, 1);
        assert_eq!(
            r.state,
            ProfileState::Unknown,
            "no failure, but a check could not run"
        );
        assert_eq!(r.score, Some(100));
    }

    #[test]
    fn exceptions_and_tailoring() {
        let mut p = sample_profile();
        let mut probe = good_linux();
        probe.packages.insert("telnet".into(), "1".into());
        let ex = Exception {
            rule_id: "telnet".into(),
            reason: "legacy switch console".into(),
            approved_by: "alice".into(),
            expires_at: now() + chrono::Duration::days(30),
        };
        let r = evaluate(
            &p,
            Platform::Linux,
            &mut probe,
            std::slice::from_ref(&ex),
            now(),
        );
        assert_eq!(outcome(&r, "telnet"), RuleOutcome::Exempt);
        assert_eq!(r.state, ProfileState::Compliant);
        assert_eq!(r.counts.exempt, 1);
        // Expired exception: fails again.
        let later = now() + chrono::Duration::days(31);
        let r = evaluate(&p, Platform::Linux, &mut probe, &[ex], later);
        assert_eq!(outcome(&r, "telnet"), RuleOutcome::Fail);

        p.tailoring.push(Tailoring {
            rule_id: "telnet".into(),
            enabled: Some(false),
            expect: None,
            remediation_value: None,
            reason: "lab".into(),
        });
        let r = evaluate(&p, Platform::Linux, &mut probe, &[], now());
        assert_eq!(outcome(&r, "telnet"), RuleOutcome::Disabled);
        assert_eq!(r.results.len(), p.rules.len(), "every rule is reported");
        assert_eq!(r.state, ProfileState::Compliant);
    }

    #[test]
    fn remediation_plan_merges_and_reports_conflicts() {
        let mut p = sample_profile();
        p.rules.push(
            serde_json::from_value(json!({
                "id": "rp_filter", "title": "rp_filter",
                "check": {"type": "sysctl", "key": "net.ipv4.conf.all.rp_filter", "expect": {"op": "equals", "value": 1}},
                "remediation": {"setting_type": "linux.sysctl@1", "value": {"extra": true}}
            }))
            .unwrap(),
        );
        p.rules.push(
            serde_json::from_value(json!({
                "id": "ip_forward_again", "title": "dup",
                "check": {"type": "sysctl", "key": "net.ipv4.ip_forward", "expect": {"op": "equals", "value": 0}},
                "remediation": {"setting_type": "linux.sysctl@1", "value": {"values": {"net.ipv4.ip_forward": "1"}}}
            }))
            .unwrap(),
        );
        p.validate().unwrap();
        let mut probe = good_linux();
        probe
            .sysctl
            .insert("net.ipv4.ip_forward".into(), "1".into());
        probe.packages.insert("telnet".into(), "1".into());
        probe.packages.insert("telnet".into(), "1".into());
        let r = evaluate(&p, Platform::Linux, &mut probe, &[], now());
        let plan = remediation_plan(&p, &r);
        assert_eq!(
            plan.rules,
            vec!["ip_forward", "rp_filter", "ip_forward_again"]
        );
        assert_eq!(plan.manual, vec!["telnet"]);
        assert_eq!(
            plan.settings["linux.sysctl@1"],
            json!({"values": {"net.ipv4.ip_forward": "0"}, "extra": true})
        );
        assert_eq!(
            plan.conflicts,
            vec![RemediationConflict {
                rule_id: "ip_forward_again".into(),
                setting_type: "linux.sysctl@1".into(),
                field: "values/net.ipv4.ip_forward".into()
            }]
        );
    }

    #[test]
    fn report_serialises_with_snake_case_outcomes() {
        let p = sample_profile();
        let r = evaluate(&p, Platform::Linux, &mut good_linux(), &[], now());
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["state"], "compliant");
        assert_eq!(v["results"][1]["outcome"], "not_applicable");
        let back: Report = serde_json::from_value(v).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn ranges_sets_and_patterns() {
        let t = |e: Expect, o: Option<Observed>| {
            matches!(scalar_verdict(&e, o.as_ref()).0, Verdict::Pass)
        };
        let txt = |s: &str| Some(Observed::Text(s.into()));
        // Account lockout 1-5: 0 (never) fails.
        assert!(t(Expect::Between { min: 1, max: 5 }, txt("3")));
        assert!(!t(Expect::Between { min: 1, max: 5 }, txt("0")));
        // User rights as secedit writes them: SIDs with *, any order.
        let admins = Expect::SetEquals {
            values: vec!["S-1-5-32-544".into(), "S-1-5-32-555".into()],
        };
        assert!(t(admins.clone(), txt("*S-1-5-32-555,*S-1-5-32-544")));
        assert!(!t(admins, txt("*S-1-5-32-544,*S-1-1-0")));
        // "No One": empty or not set.
        assert!(t(Expect::SetEquals { values: vec![] }, None));
        assert!(t(Expect::SetEquals { values: vec![] }, txt("")));
        assert!(!t(Expect::SetEquals { values: vec![] }, txt("*S-1-1-0")));
        assert!(t(
            Expect::Matches {
                pattern: r"^\d+$".into()
            },
            txt("900")
        ));
        assert!(!t(
            Expect::Matches {
                pattern: r"^\d+$".into()
            },
            txt("9x")
        ));
        assert!(matches!(
            scalar_verdict(
                &Expect::Matches {
                    pattern: "(".into()
                },
                txt("x").as_ref()
            )
            .0,
            Verdict::Error(_)
        ));
    }

    #[test]
    fn file_patterns() {
        let info = FileInfo {
            content: Some("# minlen = 8\nminlen = 14\nPermitEmptyPasswords no\n".into()),
            ..Default::default()
        };
        let e = FileExpect {
            pattern: Some(r"^\s*minlen\s*=\s*(1[4-9]|[2-9][0-9])\s*$".into()),
            no_pattern: Some(r"^\s*PermitEmptyPasswords\s+yes".into()),
            ..Default::default()
        };
        assert!(matches!(file_verdict(&e, Some(&info)).0, Verdict::Pass));
        let weak = FileInfo {
            content: Some("minlen = 8\nPermitEmptyPasswords yes\n".into()),
            ..Default::default()
        };
        let (v, _) = file_verdict(&e, Some(&weak));
        let Verdict::Fail(why) = v else { panic!() };
        assert!(
            why.contains("no line matches") && why.contains("a line matches"),
            "{why}"
        );
    }

    #[test]
    fn audit_mount_and_modules() {
        let both = AuditExpect {
            success: Some(true),
            failure: Some(true),
        };
        assert!(matches!(audit_verdict(&both, Some(3)).0, Verdict::Pass));
        let (v, a) = audit_verdict(&both, Some(1));
        assert!(matches!(v, Verdict::Fail(_)));
        assert_eq!(a.as_deref(), Some("success"));
        assert!(matches!(audit_verdict(&both, None).0, Verdict::Error(_)));
        assert!(matches!(
            audit_verdict(
                &AuditExpect {
                    success: Some(true),
                    failure: None
                },
                Some(1)
            )
            .0,
            Verdict::Pass
        ));

        let tmp = MountExpect {
            mounted: Some(true),
            options: vec!["nodev".into(), "nosuid".into(), "noexec".into()],
            no_options: vec![],
        };
        let m = MountInfo {
            fstype: "tmpfs".into(),
            options: vec!["rw".into(), "nosuid".into(), "nodev".into()],
        };
        let (v, a) = mount_verdict(&tmp, Some(&m));
        assert_eq!(a.as_deref(), Some("tmpfs (rw,nosuid,nodev)"));
        let Verdict::Fail(why) = v else { panic!() };
        assert_eq!(why, "missing noexec");
        assert!(matches!(mount_verdict(&tmp, None).0, Verdict::Fail(_)));

        let off = ModuleExpect {
            loaded: Some(false),
            loadable: Some(false),
        };
        assert!(matches!(
            module_verdict(
                &off,
                ModuleInfo {
                    loaded: false,
                    loadable: false
                }
            )
            .0,
            Verdict::Pass
        ));
        assert!(matches!(
            module_verdict(
                &off,
                ModuleInfo {
                    loaded: false,
                    loadable: true
                }
            )
            .0,
            Verdict::Fail(_)
        ));
    }

    #[test]
    fn older_probes_report_new_checks_unsupported() {
        // FakeProbe implements only the first five methods, like an older agent's probe.
        let p: Profile = serde_json::from_value(json!({"id": "p", "version": 1, "name": "p", "rules": [
            {"id": "pwlen", "title": "t", "check": {"type": "security_policy", "section": "System Access", "key": "MinimumPasswordLength", "expect": {"op": "at_least", "value": 14}}},
            {"id": "tmp", "title": "t", "check": {"type": "mount", "path": "/tmp", "expect": {"options": ["nodev"]}}}
        ]})).unwrap();
        p.validate().unwrap();
        let r = evaluate(&p, Platform::Windows, &mut FakeProbe::default(), &[], now());
        assert_eq!(outcome(&r, "pwlen"), RuleOutcome::Unsupported);
        assert_eq!(outcome(&r, "tmp"), RuleOutcome::NotApplicable);
        assert_eq!(r.state, ProfileState::Compliant);
    }
}
