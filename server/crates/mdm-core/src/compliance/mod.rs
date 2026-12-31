// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance engine core: the rule model, tailoring, exceptions, evaluation
//! against a device and the remediation plan for enforce mode
//! (PLAN.md, Compliance configuration; README phase 6).
//!
//! This module is a pure library shared by the server and the agents. It never
//! touches the operating system: the agent supplies a [`Probe`] that reads the
//! registry, files, services, sysctl values and packages, and the engine
//! decides pass or fail. Remediation is not done here either: [`remediation_plan`]
//! returns the plugin settings that fix the failing rules, and the agent applies
//! them through its existing plugins and evaluates again.
//!
//! Wire status: profiles travel as the setting `desktop.compliance_profile@1` in
//! the signed policy (docs/contracts/v1.md §20, approved by the owner 30 Nov
//! 2026); see [`setting`].
//!
//! Versioning (rule 1): every wire enum has an `Unknown` catch-all and no struct
//! denies unknown fields, so an older agent reads a newer profile and reports
//! rules with a check type it doesn't know as `unsupported`, never as a failure.

pub mod applies;
mod eval;
#[cfg(feature = "scap")]
pub mod scap;
pub mod setting;

pub use eval::{
    evaluate, remediation_plan, AntimalwareInfo, Counts, FileInfo, ModuleInfo, MountInfo, Observed,
    Probe, ProbeError, ProfileState, RemediationConflict, RemediationPlan, Report, RuleOutcome,
    RuleResult, ServiceInfo,
};

use crate::platform::Platform;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

/// Format name of a compliance profile payload (draft, see module docs).
pub const PROFILE_FORMAT: &str = "compliance_profile@1";

/// A versioned set of rules, built from a benchmark and tailored by admins
/// (PLAN.md, Compliance configuration: "Building a compliance profile").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    /// Profile version; only moves forward, like policy versions.
    pub version: u64,
    pub name: String,
    #[serde(default)]
    pub benchmark: Option<Benchmark>,
    pub rules: Vec<Rule>,
    /// Admin deviations from the benchmark, each with a reason.
    #[serde(default)]
    pub tailoring: Vec<Tailoring>,
    /// Where the profile applies (contract §89, added 31 Dec 2026); absent: wherever its platform
    /// does. Older agents ignore it and test every device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applies_to: Option<applies::AppliesTo>,
}

/// The benchmark a profile was built from, so auditors can trace every rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Benchmark {
    /// e.g. `CIS Ubuntu Linux 24.04 LTS Benchmark`.
    pub title: String,
    #[serde(default)]
    pub version: Option<String>,
    /// Benchmark profile the rules were selected from, e.g. `Level 1 - Server`.
    #[serde(default)]
    pub profile: Option<String>,
}

/// One rule: what to test and, optionally, the setting that fixes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub title: String,
    /// Benchmark recommendation number, e.g. CIS `1.1.1.1`.
    #[serde(default)]
    pub reference: Option<String>,
    /// Platforms the rule applies to; empty means every platform its check
    /// type supports.
    #[serde(default)]
    pub platforms: Vec<Platform>,
    /// Benchmark level (CIS Level 1 or 2).
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(default)]
    pub severity: Severity,
    pub check: Check,
    #[serde(default)]
    pub remediation: Option<Remediation>,
    /// Controls this rule helps meet in each framework (CIS, PCI DSS, NIST
    /// 800-53, ISO 27001, STIG…), so one profile reports against several.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<Reference>,
}

/// A control in a framework, e.g. `{framework: "pci_dss_4", id: "8.3.6"}`.
/// Framework names are free text so new ones need no new agent; the console
/// knows `cis`, `pci_dss_4`, `nist_800_53r5`, `iso_27001_2022`, `stig`, `cce`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Reference {
    pub framework: String,
    pub id: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    #[default]
    Medium,
    High,
    #[serde(other)]
    Unknown,
}

/// The setting that fixes a failing rule, applied through the existing
/// plugins: `setting_type` is a `type@major` such as `desktop.password@1`, and
/// `value` is a (partial) value of that setting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Remediation {
    pub setting_type: String,
    pub value: serde_json::Value,
}

/// How to test a rule. The agent supports these check types (PLAN.md,
/// "Check types the agent understands"); more are added as new variants.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Check {
    /// A Windows registry value. Without `value_name` the key itself is tested
    /// (only `exists` / `absent` make sense then).
    Registry {
        hive: RegistryHive,
        key: String,
        #[serde(default)]
        value_name: Option<String>,
        expect: Expect,
    },
    /// File presence, permissions, owner and content.
    File { path: String, expect: FileExpect },
    /// A Windows service or a systemd unit.
    Service { name: String, expect: ServiceExpect },
    /// A Linux kernel parameter, e.g. `net.ipv4.ip_forward`.
    Sysctl { key: String, expect: Expect },
    /// A package installed or absent (dpkg, rpm; Windows installed programs).
    Package { name: String, installed: bool },
    /// Windows local security policy as `secedit /export` writes it: account
    /// policies (`System Access`, e.g. `MinimumPasswordLength`), user rights
    /// (`Privilege Rights`, e.g. `SeRemoteInteractiveLogonRight`, a list of
    /// SIDs) and security options (`Registry Values`).
    SecurityPolicy {
        section: String,
        key: String,
        expect: Expect,
    },
    /// Windows advanced audit policy for one subcategory, by GUID (the same in
    /// every language), e.g. Logon `{0CCE9215-69AE-11D9-BED3-505054503030}`.
    AuditPolicy {
        subcategory: String,
        expect: AuditExpect,
    },
    /// A Linux mount point: separate file system and its options (CIS: /tmp,
    /// /var/tmp, /dev/shm with nodev, nosuid, noexec).
    Mount { path: String, expect: MountExpect },
    /// A Linux kernel module: loaded now, or loadable at all (CIS: cramfs,
    /// usb-storage, dccp…).
    KernelModule { name: String, expect: ModuleExpect },
    /// Something an Android phone can tell about itself ([`is_android_fact`]), e.g.
    /// `os.patch_age_days` or `boot.bootloader_locked`.
    Android { fact: String, expect: Expect },
    /// Any anti-malware product protects the device now: Microsoft Defender or another one
    /// (docs/design/third-party-antivirus.md).
    Antimalware {
        #[serde(default)]
        expect: AntimalwareExpect,
    },
    /// Must-ignore: a check type this build does not know.
    #[serde(other)]
    Unknown,
}

impl Check {
    pub fn kind(&self) -> &'static str {
        match self {
            Check::Registry { .. } => "registry",
            Check::File { .. } => "file",
            Check::Service { .. } => "service",
            Check::Sysctl { .. } => "sysctl",
            Check::Package { .. } => "package",
            Check::SecurityPolicy { .. } => "security_policy",
            Check::AuditPolicy { .. } => "audit_policy",
            Check::Mount { .. } => "mount",
            Check::KernelModule { .. } => "kernel_module",
            Check::Android { .. } => "android",
            Check::Antimalware { .. } => "antimalware",
            Check::Unknown => "unknown",
        }
    }

    /// Platforms this check type can run on at all.
    pub fn supported_on(&self, platform: Platform) -> bool {
        match self {
            Check::Registry { .. } | Check::SecurityPolicy { .. } | Check::AuditPolicy { .. } => {
                platform == Platform::Windows
            }
            Check::Sysctl { .. } | Check::Mount { .. } | Check::KernelModule { .. } => {
                matches!(platform, Platform::Linux | Platform::Freebsd)
            }
            Check::Antimalware { .. } => matches!(platform, Platform::Windows | Platform::Linux),
            Check::File { .. } | Check::Service { .. } | Check::Package { .. } => {
                matches!(
                    platform,
                    Platform::Windows | Platform::Linux | Platform::Freebsd
                )
            }
            Check::Android { .. } => platform == Platform::Android,
            Check::Unknown => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RegistryHive {
    #[serde(rename = "HKLM")]
    LocalMachine,
    #[serde(rename = "HKU")]
    Users,
    #[serde(rename = "HKCU")]
    CurrentUser,
    #[serde(rename = "HKCR")]
    ClassesRoot,
    #[serde(other)]
    Unknown,
}

impl RegistryHive {
    pub fn as_str(self) -> &'static str {
        match self {
            RegistryHive::LocalMachine => "HKLM",
            RegistryHive::Users => "HKU",
            RegistryHive::CurrentUser => "HKCU",
            RegistryHive::ClassesRoot => "HKCR",
            RegistryHive::Unknown => "unknown",
        }
    }
}

/// A scalar in an expectation: registry DWORDs and sysctl numbers compare as
/// integers, everything else as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Scalar {
    Int(i64),
    Text(String),
}

impl fmt::Display for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Scalar::Int(i) => write!(f, "{i}"),
            Scalar::Text(s) => f.write_str(s),
        }
    }
}

/// What a scalar value must be.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Expect {
    /// The value (or key) exists, whatever it holds.
    Exists,
    /// The value (or key) does not exist.
    Absent,
    Equals {
        value: Scalar,
    },
    NotEquals {
        value: Scalar,
    },
    /// Numeric `>=`.
    AtLeast {
        value: i64,
    },
    /// Numeric `<=`.
    AtMost {
        value: i64,
    },
    OneOf {
        values: Vec<Scalar>,
    },
    /// The text contains this substring.
    Contains {
        text: String,
    },
    /// Numeric `min <= value <= max` (e.g. account lockout after 1 to 5 bad
    /// passwords, where 0 would mean never).
    Between {
        min: i64,
        max: i64,
    },
    /// A comma-separated list (or a multi-string value) holds exactly these
    /// items, in any order and case; a leading `*` on SIDs is ignored. An empty
    /// list means the value must be empty or absent (user rights: "No One").
    SetEquals {
        values: Vec<String>,
    },
    /// The text matches this regular expression (Rust `regex` syntax, no
    /// look-around or back-references).
    Matches {
        pattern: String,
    },
    /// Must-ignore: an operator this build does not know.
    #[serde(other)]
    Unknown,
}

/// What a file must look like. Every field that is set must hold.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FileExpect {
    #[serde(default)]
    pub exists: Option<bool>,
    /// Most permissive Unix mode allowed, as an octal string such as `"0644"`:
    /// the file may have no permission bit outside it.
    #[serde(default)]
    pub mode_max: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    /// The content must contain a line equal to this one (surrounding and
    /// repeated whitespace ignored), e.g. `PermitRootLogin no`.
    #[serde(default)]
    pub line: Option<String>,
    /// The content must not contain a line equal to this one.
    #[serde(default)]
    pub no_line: Option<String>,
    /// Some line must match this regular expression, e.g.
    /// `^\s*minlen\s*=\s*(1[4-9]|[2-9][0-9])\s*$`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// No line may match this regular expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_pattern: Option<String>,
}

/// What an audit subcategory must log. `true`: must include it; `false`: must
/// not; unset: either.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExpect {
    #[serde(default)]
    pub success: Option<bool>,
    #[serde(default)]
    pub failure: Option<bool>,
}

/// What a mount point must look like. Every field that is set must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountExpect {
    /// A separate file system is mounted there (`false`: nothing is).
    #[serde(default)]
    pub mounted: Option<bool>,
    /// Options it must have, e.g. `["nodev", "nosuid", "noexec"]`.
    #[serde(default)]
    pub options: Vec<String>,
    /// Options it must not have.
    #[serde(default)]
    pub no_options: Vec<String>,
}

/// What a kernel module must look like. Every field that is set must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleExpect {
    #[serde(default)]
    pub loaded: Option<bool>,
    /// `false`: `modprobe` would refuse it (`install /bin/false`, blacklisted
    /// with `install`, or not present).
    #[serde(default)]
    pub loadable: Option<bool>,
}

/// What a service must look like. Every field that is set must hold.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServiceExpect {
    #[serde(default)]
    pub state: Option<ServiceState>,
    #[serde(default)]
    pub start: Option<StartMode>,
    /// A service that is not installed passes (CIS: "not installed or disabled").
    #[serde(default)]
    pub absent_ok: bool,
}

/// What an [`Check::Antimalware`] rule asks of at least one product.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntimalwareExpect {
    /// Protection is on: not off, paused or expired.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Definitions are not known to be out of date.
    #[serde(default = "yes")]
    pub signatures_current: bool,
    /// Catalog keys (`schema/inventory/security-tools.json`) that count. Empty: any product.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub products: Vec<String>,
}

fn yes() -> bool {
    true
}

impl Default for AntimalwareExpect {
    fn default() -> Self {
        AntimalwareExpect {
            enabled: true,
            signatures_current: true,
            products: vec![],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceState {
    Running,
    Stopped,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StartMode {
    Automatic,
    Manual,
    Disabled,
    #[serde(other)]
    Unknown,
}

/// An admin deviation from the benchmark (PLAN.md, "Tailoring").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tailoring {
    pub rule_id: String,
    /// `false` turns the rule off.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Replaces the expectation of a `registry`, `sysctl`, `security_policy` or `android`
    /// check, e.g. password length 14 instead of 12.
    #[serde(default)]
    pub expect: Option<Expect>,
    /// Replaces the remediation value (keeps its setting type).
    #[serde(default)]
    pub remediation_value: Option<serde_json::Value>,
    pub reason: String,
}

/// A per device or group exception, already resolved to this device by the
/// server (PLAN.md, "Exceptions"). A failing rule with a live exception is
/// reported `exempt` and not remediated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exception {
    pub rule_id: String,
    pub reason: String,
    pub approved_by: String,
    pub expires_at: DateTime<Utc>,
}

impl Exception {
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        now < self.expires_at
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("duplicate rule id `{0}`")]
    DuplicateRule(String),
    #[error("rule `{0}`: {1}")]
    InvalidRule(String, String),
    #[error("tailoring refers to unknown rule `{0}`")]
    UnknownTailoredRule(String),
    #[error("tailoring of rule `{0}`: {1}")]
    InvalidTailoring(String, String),
}

/// Parses an octal mode such as `"0644"` or `"600"`.
pub fn parse_mode(s: &str) -> Option<u32> {
    let s = s.trim();
    let s = s.strip_prefix("0o").unwrap_or(s);
    if s.is_empty() || s.len() > 5 {
        return None;
    }
    u32::from_str_radix(s, 8).ok().filter(|m| *m <= 0o7777)
}

impl Profile {
    /// Checks a profile before it is published: unique, non-empty rule ids,
    /// well-formed checks, and tailoring that refers to existing rules and fits
    /// their check type. Unknown check types and operators are allowed (a newer
    /// server may send them); agents report them `unsupported`.
    pub fn validate(&self) -> Result<(), ProfileError> {
        let mut ids = HashSet::new();
        for rule in &self.rules {
            let bad = |m: &str| ProfileError::InvalidRule(rule.id.clone(), m.to_string());
            if rule.id.trim().is_empty() {
                return Err(bad("empty id"));
            }
            if !ids.insert(rule.id.as_str()) {
                return Err(ProfileError::DuplicateRule(rule.id.clone()));
            }
            match &rule.check {
                Check::Registry { key, expect, .. } => {
                    if key.trim().is_empty() {
                        return Err(bad("empty registry key"));
                    }
                    validate_expect(expect).map_err(|m| bad(&m))?;
                }
                Check::Sysctl { key, expect } => {
                    if key.trim().is_empty() {
                        return Err(bad("empty sysctl key"));
                    }
                    validate_expect(expect).map_err(|m| bad(&m))?;
                }
                Check::File { path, expect } => {
                    if path.trim().is_empty() {
                        return Err(bad("empty file path"));
                    }
                    if let Some(m) = &expect.mode_max {
                        if parse_mode(m).is_none() {
                            return Err(bad(&format!("mode_max `{m}` is not an octal mode")));
                        }
                    }
                    for p in [&expect.pattern, &expect.no_pattern].into_iter().flatten() {
                        compile_pattern(p).map_err(|m| bad(&m))?;
                    }
                }
                Check::SecurityPolicy {
                    section,
                    key,
                    expect,
                } => {
                    if section.trim().is_empty() || key.trim().is_empty() {
                        return Err(bad("security policy needs a section and a key"));
                    }
                    validate_expect(expect).map_err(|m| bad(&m))?;
                }
                Check::AuditPolicy { subcategory, .. } => {
                    if !is_guid(subcategory) {
                        return Err(bad("audit subcategory must be a GUID"));
                    }
                }
                Check::Mount { path, .. } => {
                    if !path.starts_with('/') {
                        return Err(bad("mount path must be absolute"));
                    }
                }
                Check::KernelModule { name, .. } => {
                    let ok = !name.is_empty()
                        && name.len() <= 64
                        && name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
                    if !ok {
                        return Err(bad("kernel module name: letters, digits, _ and -"));
                    }
                }
                Check::Android { fact, expect } => {
                    if !is_android_fact(fact) {
                        return Err(bad(&format!("unknown Android fact `{fact}`")));
                    }
                    // Java's regular expressions can take exponential time, so phones have none.
                    if matches!(expect, Expect::Matches { .. }) {
                        return Err(bad("`matches` is not available on Android"));
                    }
                    validate_expect(expect).map_err(|m| bad(&m))?;
                }
                Check::Service { name, .. } | Check::Package { name, .. } => {
                    if name.trim().is_empty() {
                        return Err(bad("empty name"));
                    }
                }
                // Not checked against the catalog: an agent with an older one would refuse the
                // whole profile for a product it doesn't know yet.
                Check::Antimalware { expect } => {
                    if expect.products.iter().any(|p| p.trim().is_empty()) {
                        return Err(bad("empty product name"));
                    }
                }
                Check::Unknown => {}
            }
            if let Some(r) = &rule.remediation {
                if !r.setting_type.contains('@') {
                    return Err(bad("remediation setting_type must be `type@major`"));
                }
            }
        }
        for t in &self.tailoring {
            let rule = self
                .rules
                .iter()
                .find(|r| r.id == t.rule_id)
                .ok_or_else(|| ProfileError::UnknownTailoredRule(t.rule_id.clone()))?;
            let bad = |m: &str| ProfileError::InvalidTailoring(t.rule_id.clone(), m.to_string());
            if t.reason.trim().is_empty() {
                return Err(bad("a reason is required"));
            }
            if let Some(e) = &t.expect {
                if !matches!(
                    rule.check,
                    Check::Registry { .. }
                        | Check::Sysctl { .. }
                        | Check::SecurityPolicy { .. }
                        | Check::Android { .. }
                ) {
                    return Err(bad(
                        "only registry, sysctl, security policy and Android expectations can be changed",
                    ));
                }
                validate_expect(e).map_err(|m| bad(&m))?;
            }
            if t.remediation_value.is_some() && rule.remediation.is_none() {
                return Err(bad("the rule has no remediation to change"));
            }
        }
        Ok(())
    }

    /// The rules as they apply after tailoring: disabled rules are dropped,
    /// changed expectations and remediation values are put in place. Later
    /// tailoring entries for the same rule win.
    pub fn tailored_rules(&self) -> Vec<Rule> {
        let mut out = Vec::with_capacity(self.rules.len());
        'rules: for rule in &self.rules {
            let mut rule = rule.clone();
            for t in self.tailoring.iter().filter(|t| t.rule_id == rule.id) {
                if t.enabled == Some(false) {
                    continue 'rules;
                }
                if let Some(e) = &t.expect {
                    match &mut rule.check {
                        Check::Registry { expect, .. }
                        | Check::Sysctl { expect, .. }
                        | Check::SecurityPolicy { expect, .. }
                        | Check::Android { expect, .. } => *expect = e.clone(),
                        _ => {}
                    }
                }
                if let (Some(v), Some(r)) = (&t.remediation_value, rule.remediation.as_mut()) {
                    r.value = v.clone();
                }
            }
            out.push(rule);
        }
        out
    }

    /// Rule ids turned off by tailoring.
    pub fn disabled_rules(&self) -> HashSet<&str> {
        let mut off = HashSet::new();
        for t in &self.tailoring {
            match t.enabled {
                Some(false) => {
                    off.insert(t.rule_id.as_str());
                }
                Some(true) => {
                    off.remove(t.rule_id.as_str());
                }
                None => {}
            }
        }
        off
    }
}

fn validate_expect(e: &Expect) -> Result<(), String> {
    match e {
        Expect::OneOf { values } if values.is_empty() => Err("one_of needs values".into()),
        Expect::Contains { text } if text.is_empty() => Err("contains needs text".into()),
        Expect::Between { min, max } if min > max => Err("between needs min <= max".into()),
        Expect::Matches { pattern } => compile_pattern(pattern).map(|_| ()),
        _ => Ok(()),
    }
}

/// What a phone can tell about itself (docs/contracts/v1.md §55.2). Besides these:
/// `restriction:<field of android.restrictions@1>` and `app:<package name>`.
pub const ANDROID_FACTS: [&str; 10] = [
    "os.sdk",
    "os.patch_age_days",
    "screen_lock.set",
    "screen_lock.sufficient",
    "screen_lock.timeout_seconds",
    "encryption",
    "boot.verified_state",
    "boot.bootloader_locked",
    "developer.options",
    "developer.usb_debugging",
];

/// Whether this version knows the fact.
pub fn is_android_fact(fact: &str) -> bool {
    let name = |s: &str| {
        (1..=200).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    };
    match fact.split_once(':') {
        Some(("restriction", f)) => name(f) && !f.contains('.'),
        Some(("app", p)) => name(p) && p.contains('.'),
        Some(_) => false,
        None => ANDROID_FACTS.contains(&fact),
    }
}

/// Longest regular expression a rule may hold.
pub const MAX_PATTERN: usize = 1000;

/// Compiles a rule's regular expression with bounded size, so a profile can't
/// make an agent build a huge automaton. Linear-time matching (no
/// back-references), so no catastrophic backtracking either.
pub fn compile_pattern(p: &str) -> Result<regex::Regex, String> {
    if p.is_empty() || p.chars().count() > MAX_PATTERN {
        return Err(format!("pattern must be 1-{MAX_PATTERN} characters"));
    }
    regex::RegexBuilder::new(p)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|e| format!("invalid pattern `{p}`: {e}"))
}

/// `{0CCE9215-69AE-11D9-BED3-505054503030}`, braces optional.
pub fn is_guid(s: &str) -> bool {
    let t = s.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = t.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(n, p)| p.len() == *n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn sample_profile() -> Profile {
        serde_json::from_value(json!({
            "id": "cis-ubuntu-l1",
            "version": 3,
            "name": "CIS Ubuntu L1",
            "benchmark": {"title": "CIS Ubuntu Linux 24.04 LTS Benchmark", "version": "1.0.0"},
            "rules": [
                {"id": "ip_forward", "title": "Ensure IP forwarding is disabled", "reference": "3.3.1",
                 "platforms": ["linux"], "level": 1, "severity": "medium",
                 "check": {"type": "sysctl", "key": "net.ipv4.ip_forward", "expect": {"op": "equals", "value": 0}},
                 "remediation": {"setting_type": "linux.sysctl@1", "value": {"values": {"net.ipv4.ip_forward": "0"}}}},
                {"id": "pass_len", "title": "Minimum password length", "reference": "1.1.4",
                 "platforms": ["windows"], "severity": "high",
                 "check": {"type": "registry", "hive": "HKLM", "key": "SYSTEM\\CurrentControlSet\\Control\\Lsa",
                           "value_name": "MinimumPasswordLength", "expect": {"op": "at_least", "value": 12}},
                 "remediation": {"setting_type": "desktop.password@1", "value": {"min_length": 12}}},
                {"id": "sshd_root", "title": "Ensure SSH root login is disabled",
                 "check": {"type": "file", "path": "/etc/ssh/sshd_config",
                           "expect": {"exists": true, "mode_max": "0600", "owner": "root", "line": "PermitRootLogin no"}}},
                {"id": "telnet", "title": "Ensure telnet is not installed",
                 "check": {"type": "package", "name": "telnet", "installed": false}},
                {"id": "avahi", "title": "Ensure avahi is not in use",
                 "check": {"type": "service", "name": "avahi-daemon",
                           "expect": {"state": "stopped", "start": "disabled", "absent_ok": true}}}
            ],
            "tailoring": []
        }))
        .unwrap()
    }

    #[test]
    fn profile_round_trips_and_validates() {
        let p = sample_profile();
        p.validate().unwrap();
        let back: Profile = serde_json::from_value(serde_json::to_value(&p).unwrap()).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn unknown_check_types_and_fields_are_read() {
        let r: Rule = serde_json::from_value(json!({
            "id": "x", "title": "future", "new_field": 1, "severity": "catastrophic",
            "check": {"type": "selinux_boolean", "name": "httpd_can_network_connect"}
        }))
        .unwrap();
        assert_eq!(r.check, Check::Unknown);
        assert_eq!(r.severity, Severity::Unknown);
        let e: Expect = serde_json::from_value(json!({"op": "regex", "pattern": "^x"})).unwrap();
        assert_eq!(e, Expect::Unknown);
        let h: RegistryHive = serde_json::from_value(json!("HKCC")).unwrap();
        assert_eq!(h, RegistryHive::Unknown);
    }

    #[test]
    fn validation_catches_mistakes() {
        let mut p = sample_profile();
        p.rules.push(p.rules[0].clone());
        assert_eq!(
            p.validate(),
            Err(ProfileError::DuplicateRule("ip_forward".into()))
        );

        let mut p = sample_profile();
        if let Check::File { expect, .. } = &mut p.rules[2].check {
            expect.mode_max = Some("0999".into());
        }
        assert!(matches!(p.validate(), Err(ProfileError::InvalidRule(id, _)) if id == "sshd_root"));

        let mut p = sample_profile();
        p.tailoring.push(Tailoring {
            rule_id: "nope".into(),
            enabled: Some(false),
            expect: None,
            remediation_value: None,
            reason: "x".into(),
        });
        assert_eq!(
            p.validate(),
            Err(ProfileError::UnknownTailoredRule("nope".into()))
        );

        let mut p = sample_profile();
        p.tailoring.push(Tailoring {
            rule_id: "telnet".into(),
            enabled: None,
            expect: Some(Expect::Exists),
            remediation_value: None,
            reason: "because".into(),
        });
        assert!(matches!(
            p.validate(),
            Err(ProfileError::InvalidTailoring(..))
        ));

        let mut p = sample_profile();
        p.tailoring.push(Tailoring {
            rule_id: "telnet".into(),
            enabled: Some(false),
            expect: None,
            remediation_value: None,
            reason: " ".into(),
        });
        assert!(matches!(
            p.validate(),
            Err(ProfileError::InvalidTailoring(..))
        ));
    }

    #[test]
    fn tailoring_disables_and_changes_values() {
        let mut p = sample_profile();
        p.tailoring = vec![
            Tailoring {
                rule_id: "telnet".into(),
                enabled: Some(false),
                expect: None,
                remediation_value: None,
                reason: "lab image needs telnet".into(),
            },
            Tailoring {
                rule_id: "pass_len".into(),
                enabled: None,
                expect: Some(Expect::AtLeast { value: 14 }),
                remediation_value: Some(json!({"min_length": 14})),
                reason: "company standard is 14".into(),
            },
        ];
        p.validate().unwrap();
        let rules = p.tailored_rules();
        assert_eq!(rules.len(), 4);
        assert!(rules.iter().all(|r| r.id != "telnet"));
        let pl = rules.iter().find(|r| r.id == "pass_len").unwrap();
        assert!(matches!(
            &pl.check,
            Check::Registry {
                expect: Expect::AtLeast { value: 14 },
                ..
            }
        ));
        assert_eq!(
            pl.remediation.as_ref().unwrap().value,
            json!({"min_length": 14})
        );
        assert_eq!(p.disabled_rules(), HashSet::from(["telnet"]));
    }

    #[test]
    fn modes_parse() {
        assert_eq!(parse_mode("0644"), Some(0o644));
        assert_eq!(parse_mode("600"), Some(0o600));
        assert_eq!(parse_mode("0o4755"), Some(0o4755));
        assert_eq!(parse_mode("0888"), None);
        assert_eq!(parse_mode(""), None);
        assert_eq!(parse_mode("177777"), None);
    }

    #[test]
    fn new_checks_validate() {
        let ok: Profile = serde_json::from_value(json!({"id": "p", "version": 1, "name": "p", "rules": [
            {"id": "a", "title": "t", "references": [{"framework": "pci_dss_4", "id": "8.3.6"}, {"framework": "nist_800_53r5", "id": "IA-5(1)"}],
             "check": {"type": "audit_policy", "subcategory": "{0CCE9215-69AE-11D9-BED3-505054503030}", "expect": {"success": true, "failure": true}}},
            {"id": "b", "title": "t", "check": {"type": "kernel_module", "name": "cramfs", "expect": {"loadable": false}}},
            {"id": "c", "title": "t", "check": {"type": "file", "path": "/etc/security/pwquality.conf", "expect": {"pattern": r"^\s*minlen\s*=\s*1[4-9]"}}}
        ]})).unwrap();
        ok.validate().unwrap();
        assert_eq!(ok.rules[0].references.len(), 2);
        let back = serde_json::to_value(&ok).unwrap();
        assert!(
            back["rules"][1].get("references").is_none(),
            "empty lists are left out"
        );

        let bad = |check: serde_json::Value| {
            let p: Profile = serde_json::from_value(json!({"id": "p", "version": 1, "name": "p",
                "rules": [{"id": "x", "title": "t", "check": check}]}))
            .unwrap();
            p.validate().is_err()
        };
        assert!(bad(
            json!({"type": "audit_policy", "subcategory": "Logon", "expect": {}})
        ));
        assert!(bad(
            json!({"type": "kernel_module", "name": "../x", "expect": {}})
        ));
        assert!(bad(json!({"type": "mount", "path": "tmp", "expect": {}})));
        assert!(bad(
            json!({"type": "file", "path": "/x", "expect": {"pattern": "(unclosed"}})
        ));
        assert!(bad(
            json!({"type": "security_policy", "section": "System Access", "key": "LockoutBadCount", "expect": {"op": "between", "min": 5, "max": 1}})
        ));
        assert!(bad(
            json!({"type": "file", "path": "/x", "expect": {"pattern": "a".repeat(1001)}})
        ));
    }

    #[test]
    fn android_checks() {
        let p = |check: serde_json::Value| -> Profile {
            serde_json::from_value(json!({"id": "a", "version": 1, "name": "A",
                "rules": [{"id": "r", "title": "t", "check": check}]}))
            .unwrap()
        };
        let fact =
            |f: &str, e: serde_json::Value| p(json!({"type": "android", "fact": f, "expect": e}));
        for f in [
            "os.patch_age_days",
            "restriction:safeBootDisabled",
            "app:org.example.app",
        ] {
            let mut ok = fact(f, json!({"op": "at_most", "value": 90}));
            ok.validate().unwrap();
            assert!(ok.rules[0].check.supported_on(Platform::Android));
            assert!(!ok.rules[0].check.supported_on(Platform::Linux));
            ok.tailoring = serde_json::from_value(json!([{"rule_id": "r", "reason": "slow vendor",
                "expect": {"op": "at_most", "value": 180}}]))
            .unwrap();
            ok.validate().unwrap();
            assert!(matches!(
                &ok.tailored_rules()[0].check,
                Check::Android {
                    expect: Expect::AtMost { value: 180 },
                    ..
                }
            ));
        }
        for f in [
            "os.patchage",
            "app:nodots",
            "app:a b.c",
            "restriction:",
            "file:/etc/x",
        ] {
            assert!(fact(f, json!({"op": "exists"})).validate().is_err(), "{f}");
        }
        assert!(fact("os.sdk", json!({"op": "matches", "pattern": "3."}))
            .validate()
            .is_err());
    }
}
