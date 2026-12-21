// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows service hardening (PLAN.md, Windows service hardening; docs/contracts/v1.md §26):
//! the setting `windows.service@1` (one setting per service, id = the service's short name in
//! lower case), the agent's own protection setting `mdm.agent_protection@1`, the inventory
//! sections `services` and `agent_protection`, and the shared catalogue
//! `schema/inventory/windows-services.json`.
//!
//! Server and agent run the same checks: `mdm-api` refuses a setting that would stop a critical
//! service at publish ([`check_setting`]); the agent refuses it again ([`agent_refusal`]), so a
//! policy signed before a catalogue change can't do it either.
//!
//! Wire values are strings: a newer value an older reader doesn't know maps to `unknown` and is
//! left alone (must-ignore, rule 1).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Setting type name (without major) of one hardened service.
pub const SETTING_NAME: &str = "windows.service";
pub const SETTING_TYPE: &str = "windows.service@1";
/// The agent's own protection.
pub const PROTECTION_NAME: &str = "mdm.agent_protection";
pub const PROTECTION_TYPE: &str = "mdm.agent_protection@1";
/// Inventory sections.
pub const SECTION: &str = "services";
pub const PROTECTION_SECTION: &str = "agent_protection";
/// MyDM's own Windows service (its name never changed, AGENTS.md "Names on devices").
pub const AGENT_SERVICES: &[&str] = &["MyDMAgent"];
/// At most this many services and drivers per device in the inventory.
pub const MAX_ITEMS: usize = 2000;

/// The service DACL `permissions.preset: locked` sets (and the agent's own `service_lock`):
/// SYSTEM full control; Administrators query, start and read; interactive users and services
/// query only. Nobody but SYSTEM may stop, pause, reconfigure or delete the service.
pub const LOCKED_DACL: &str =
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLORC;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)";
/// Windows' default DACL of a service (what `permissions.preset: default` sets).
pub const DEFAULT_DACL: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

// ---------------------------------------------------------------------------------------------
// windows.service@1

/// The value of a `windows.service@1` setting. Every field but `name` is optional: absent means
/// "leave as it is".
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServiceSetting {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default)]
    pub stop_dependents: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<Recovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Permissions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<OsFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_apply: Option<bool>,
}

/// Failure actions. Actions are `none`, `restart`, `reboot`; there is deliberately no "run a
/// program" (it would run code as SYSTEM through a policy).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recovery {
    #[serde(default = "none_action")]
    pub first: String,
    #[serde(default = "none_action")]
    pub second: String,
    #[serde(default = "none_action")]
    pub subsequent: String,
    #[serde(default)]
    pub reset_days: u32,
    #[serde(default = "sixty")]
    pub restart_delay_secs: u32,
    #[serde(default)]
    pub on_non_crash_exit: bool,
}

fn none_action() -> String {
    "none".into()
}
fn sixty() -> u32 {
    60
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    pub preset: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sddl: Option<String>,
}

impl Permissions {
    /// The DACL to set, `None` for an unknown preset (left alone by agents).
    pub fn dacl(&self) -> Option<String> {
        match self.preset.as_str() {
            "default" => Some(DEFAULT_DACL.into()),
            "locked" => Some(LOCKED_DACL.into()),
            "custom" => self.sddl.clone(),
            _ => None,
        }
    }
}

/// Where the setting applies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_build: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_build: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub editions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
}

/// What the agent knows about its own Windows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsFacts {
    pub build: u32,
    /// Lower case: `home`, `pro`, `enterprise`, `education`, `server`, …
    pub edition: String,
    /// `workstation`, `server` or `domain_controller`.
    pub role: String,
}

impl OsFilter {
    pub fn applies(&self, os: &OsFacts) -> bool {
        self.min_build.is_none_or(|b| os.build >= b)
            && self.max_build.is_none_or(|b| os.build <= b)
            && (self.editions.is_empty()
                || self
                    .editions
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(&os.edition)))
            && (self.roles.is_empty()
                || self.roles.iter().any(|r| r.eq_ignore_ascii_case(&os.role)))
    }
}

const STARTUPS: &[&str] = &["disabled", "manual", "automatic", "automatic_delayed"];
const STATES: &[&str] = &["stopped", "running"];
const ACTIONS: &[&str] = &["none", "restart", "reboot"];
const SID_TYPES: &[&str] = &["none", "unrestricted", "restricted"];
const PRESETS: &[&str] = &["default", "locked", "custom"];

impl ServiceSetting {
    pub fn parse(v: &Value) -> Result<Self, String> {
        serde_json::from_value(v.clone()).map_err(|e| e.to_string())
    }
    /// Turns the service off (stops it or keeps it from starting).
    pub fn turns_off(&self) -> bool {
        matches!(self.startup.as_deref(), Some("disabled" | "manual"))
            || self.state.as_deref() == Some("stopped")
    }
    pub fn absent_ok(&self) -> bool {
        self.absent.as_deref() != Some("report")
    }
    pub fn safe_apply(&self) -> bool {
        self.safe_apply.unwrap_or(true)
    }
}

/// Server-side checks of one `windows.service@1` setting beyond its JSON Schema (contract §26.1).
/// `Ok` carries warnings an admin must confirm; `Err` a refusal.
pub fn check_setting(id: &str, value: &Value) -> Result<Vec<String>, String> {
    let s = ServiceSetting::parse(value)?;
    if s.name.is_empty() || s.name.len() > 256 {
        return Err("name must be 1-256 characters".into());
    }
    if !s
        .name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "_.$ -".contains(c))
    {
        return Err(format!("`{}` is not a service name", s.name));
    }
    if !id.eq_ignore_ascii_case(&s.name) || id != id.to_ascii_lowercase() {
        return Err(format!(
            "the setting id must be the service name in lower case (`{}`)",
            s.name.to_ascii_lowercase()
        ));
    }
    let one_of = |field: &str, v: &Option<String>, allowed: &[&str]| match v {
        Some(x) if !allowed.contains(&x.as_str()) => {
            Err(format!("{field} `{x}` is not one of {allowed:?}"))
        }
        _ => Ok(()),
    };
    one_of("startup", &s.startup, STARTUPS)?;
    one_of("state", &s.state, STATES)?;
    one_of("absent", &s.absent, &["ok", "report"])?;
    one_of("sid_type", &s.sid_type, SID_TYPES)?;
    if let Some(r) = &s.recovery {
        for a in [&r.first, &r.second, &r.subsequent] {
            if !ACTIONS.contains(&a.as_str()) {
                return Err(format!("recovery action `{a}` is not one of {ACTIONS:?}"));
            }
        }
        if r.reset_days > 365 || r.restart_delay_secs > 86_400 {
            return Err(
                "recovery: reset_days at most 365, restart_delay_secs at most 86400".into(),
            );
        }
    }
    if s.state.as_deref() == Some("running") && s.startup.as_deref() == Some("disabled") {
        return Err("a disabled service can't be kept running".into());
    }
    let entry = catalog().get(&s.name);
    let flag = |f: &str| entry.is_some_and(|e| e.has(f));
    if (s.turns_off() || s.sid_type.is_some() || s.permissions.is_some())
        && AGENT_SERVICES
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&s.name))
    {
        return Err("MyDM's own service is configured by mdm.agent_protection@1, not here".into());
    }
    if s.turns_off() && flag("critical") {
        return Err(format!(
            "{} can't be stopped or disabled: {}",
            s.name,
            entry.map(|e| e.what_breaks.as_str()).unwrap_or_default()
        ));
    }
    if entry.is_some_and(|e| e.is_driver()) {
        let only_disable = s.startup.as_deref() == Some("disabled")
            && s.state.is_none()
            && s.recovery.is_none()
            && s.sid_type.is_none()
            && s.permissions.is_none();
        if !(flag("driver_disable_ok") && only_disable) {
            return Err(format!(
                "{} is a driver: a policy may only disable the drivers MyDM lists as safe to disable",
                s.name
            ));
        }
    }
    if s.sid_type.as_deref() == Some("restricted") && !flag("restricted_sid_ok") {
        return Err(format!(
            "{} is not known to work with a restricted service SID",
            s.name
        ));
    }
    if let Some(p) = &s.permissions {
        if !PRESETS.contains(&p.preset.as_str()) {
            return Err(format!(
                "permissions preset `{}` is not one of {PRESETS:?}",
                p.preset
            ));
        }
        match (p.preset.as_str(), &p.sddl) {
            ("custom", Some(sddl)) => sddl::check_custom(sddl)?,
            ("custom", None) => return Err("permissions: custom needs sddl".into()),
            (_, Some(_)) => return Err("permissions: sddl only with preset custom".into()),
            _ => {}
        }
    }
    let mut warnings = vec![];
    if s.turns_off() && flag("warn") {
        warnings.push(format!(
            "turning off {} ({}): {}",
            s.name,
            entry.map(|e| e.display_name.as_str()).unwrap_or_default(),
            entry.map(|e| e.what_breaks.as_str()).unwrap_or_default()
        ));
    }
    Ok(warnings)
}

/// Why the agent refuses a setting on this PC, if it does. `kind` is what the Service Control
/// Manager says the service is (`own_process`, `driver`, …).
pub fn agent_refusal(s: &ServiceSetting, kind: &str) -> Option<String> {
    let entry = catalog().get(&s.name);
    if AGENT_SERVICES
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&s.name))
        && (s.turns_off() || s.sid_type.is_some() || s.permissions.is_some())
    {
        return Some("MyDM's own service is configured by mdm.agent_protection@1".into());
    }
    if s.turns_off() && entry.is_some_and(|e| e.has("critical")) {
        return Some(format!("{} is critical and is never turned off", s.name));
    }
    if matches!(kind, "driver" | "file_system")
        && !(entry.is_some_and(|e| e.has("driver_disable_ok"))
            && s.startup.as_deref() == Some("disabled")
            && s.state.is_none()
            && s.recovery.is_none()
            && s.sid_type.is_none()
            && s.permissions.is_none())
    {
        return Some(format!(
            "{} is a driver MyDM doesn't list as safe to disable",
            s.name
        ));
    }
    if s.sid_type.as_deref() == Some("restricted")
        && !entry.is_some_and(|e| e.has("restricted_sid_ok"))
    {
        return Some(format!(
            "{} is not known to work with a restricted service SID",
            s.name
        ));
    }
    if let Some(p) = s.permissions.as_ref().filter(|p| p.preset == "custom") {
        if let Err(e) = sddl::check_custom(p.sddl.as_deref().unwrap_or_default()) {
            return Some(e);
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// mdm.agent_protection@1

/// The value of `mdm.agent_protection@1`; every field defaults to `false`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentProtection {
    #[serde(default)]
    pub service_lock: bool,
    #[serde(default)]
    pub watchdog: bool,
    #[serde(default)]
    pub report_only: bool,
    /// Reserved (contract §26.2): agents report it as not supported yet, never as failed.
    #[serde(default)]
    pub uninstall_code: bool,
}

// ---------------------------------------------------------------------------------------------
// Inventory

/// One service or driver in the inventory section `services`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceItem {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    /// `own_process`, `share_process`, `driver`, `file_system`, `unknown`.
    #[serde(default)]
    pub kind: String,
    /// `boot`, `system`, `automatic`, `automatic_delayed`, `manual`, `disabled`, `unknown`.
    #[serde(default)]
    pub startup: String,
    /// `running`, `stopped`, `start_pending`, `stop_pending`, `paused`, `unknown`.
    #[serde(default)]
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid_type: Option<String>,
    /// `unquoted_path`, `writable_binary`, `writable_folder`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<String>,
}

/// Inventory section `services`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicesSection {
    #[serde(default)]
    pub items: Vec<ServiceItem>,
}

/// Inventory section `agent_protection`: each protection `on`, `off`, `drifted` or
/// `unsupported`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionReport {
    #[serde(default)]
    pub recovery: String,
    #[serde(default)]
    pub service_sid: String,
    #[serde(default)]
    pub folder_acls: String,
    #[serde(default)]
    pub service_lock: String,
    #[serde(default)]
    pub watchdog: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tamper: Option<Tamper>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tamper {
    /// Unix seconds.
    pub at: u64,
    pub what: String,
}

/// Read and bound a `services` section (unknown fields dropped, at most [`MAX_ITEMS`], sorted
/// by name so the hash only changes when a service does).
pub fn parse(value: &Value) -> Result<ServicesSection, String> {
    let mut s: ServicesSection =
        serde_json::from_value(value.clone()).map_err(|e| format!("services: {e}"))?;
    s.items
        .retain(|i| !i.name.is_empty() && i.name.len() <= 256);
    s.items.truncate(MAX_ITEMS);
    s.items.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    Ok(s)
}

/// Is `path` an unquoted image path with a space before the executable's name? (Windows then
/// tries `C:\Program.exe`, `C:\Program Files\My.exe`… first: a classic privilege escalation.)
pub fn unquoted_path(path: &str) -> bool {
    let p = path.trim();
    if p.is_empty() || p.starts_with('"') {
        return false;
    }
    let lower = p.to_ascii_lowercase();
    // The executable ends at ".exe" (arguments may follow, and may contain spaces harmlessly).
    let exe_end = match lower.find(".exe") {
        Some(i) => i + 4,
        None => return false,
    };
    let exe = &p[..exe_end];
    // Kernel paths (\SystemRoot\…, System32\drivers\…) are loaded by the kernel, not searched.
    if lower.starts_with("\\systemroot\\")
        || lower.starts_with("system32\\")
        || lower.starts_with("\\??\\")
    {
        return false;
    }
    exe.contains(' ')
}

// ---------------------------------------------------------------------------------------------
// Catalogue

pub const CATALOG_JSON: &str = include_str!("../../../../schema/inventory/windows-services.json");

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    /// `service` (default) or `driver`.
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub min_build: Option<u32>,
    #[serde(default)]
    pub max_build: Option<u32>,
    #[serde(default)]
    pub cis: Option<String>,
    #[serde(default)]
    pub what_breaks: String,
    /// Other names of the same thing (Linux: `sshd.service` beside `ssh.service`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<String>,
}

impl CatalogEntry {
    pub fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }
    pub fn is_driver(&self) -> bool {
        self.kind.as_deref() == Some("driver")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Catalog {
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub services: Vec<CatalogEntry>,
    #[serde(skip)]
    by_name: BTreeMap<String, usize>,
}

impl Catalog {
    pub fn parse(json: &str) -> Result<Self, serde_json::Error> {
        let mut c: Catalog = serde_json::from_str(json)?;
        c.by_name = c
            .services
            .iter()
            .enumerate()
            .flat_map(|(i, e)| {
                std::iter::once(&e.name)
                    .chain(&e.also)
                    .map(move |n| (n.to_ascii_lowercase(), i))
            })
            .collect();
        Ok(c)
    }
    pub fn get(&self, name: &str) -> Option<&CatalogEntry> {
        self.by_name
            .get(&name.to_ascii_lowercase())
            .map(|&i| &self.services[i])
    }
}

/// The embedded catalogue.
pub fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| Catalog::parse(CATALOG_JSON).expect("schema/inventory/windows-services.json"))
}

// ---------------------------------------------------------------------------------------------
// SDDL (only the DACL part, only what service permissions need)

pub mod sddl {
    //! A small reader of DACL SDDL strings (`D:(A;;CCLCRP;;;SY)…`): enough to check that a
    //! custom service DACL keeps SYSTEM in control and gives ordinary users nothing dangerous.

    /// Service access rights by their SDDL codes (generic and standard rights included).
    const CODES: &[(&str, u32)] = &[
        ("CC", 0x1),     // query config
        ("DC", 0x2),     // change config
        ("LC", 0x4),     // query status
        ("SW", 0x8),     // enumerate dependents
        ("RP", 0x10),    // start
        ("WP", 0x20),    // stop
        ("DT", 0x40),    // pause and continue
        ("LO", 0x80),    // interrogate
        ("CR", 0x100),   // user-defined control
        ("SD", 0x10000), // delete
        ("RC", 0x20000), // read control
        ("WD", 0x40000), // write DAC
        ("WO", 0x80000), // write owner
        ("GA", 0x1000_0000),
        ("GX", 0x2000_0000),
        ("GW", 0x4000_0000),
        ("GR", 0x8000_0000),
    ];
    /// SERVICE_ALL_ACCESS.
    pub const FULL: u32 = 0xF01FF;
    /// Rights ordinary principals must never get: change config, stop, pause, delete, write
    /// DAC, write owner, and the generic rights that include them.
    pub const DANGEROUS: u32 =
        0x2 | 0x20 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x1000_0000 | 0x2000_0000 | 0x4000_0000;
    /// Everyone, Users, Authenticated Users, Interactive, plus their SID forms.
    const ORDINARY: &[&str] = &[
        "WD",
        "BU",
        "AU",
        "IU",
        "S-1-1-0",
        "S-1-5-32-545",
        "S-1-5-11",
        "S-1-5-4",
        "BG",
        "S-1-5-32-546",
        "AN",
        "S-1-5-7",
    ];

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Ace {
        pub allow: bool,
        pub mask: u32,
        pub sid: String,
    }

    /// Parse `D:[flags](ace)(ace)…`. Only allow (`A`) and deny (`D`) ACEs are accepted.
    pub fn parse_dacl(s: &str) -> Result<Vec<Ace>, String> {
        let s = s.trim();
        if s.len() > 4096 {
            return Err("sddl: at most 4096 characters".into());
        }
        let rest = s
            .strip_prefix("D:")
            .ok_or("sddl: only a DACL (`D:…`) is accepted")?;
        let start = rest.find('(').unwrap_or(rest.len());
        if !rest[..start]
            .chars()
            .all(|c| matches!(c, 'P' | 'A' | 'I' | 'R'))
        {
            return Err("sddl: unknown DACL flags".into());
        }
        let mut aces = vec![];
        let mut body = &rest[start..];
        while !body.is_empty() {
            let close = body.find(')').ok_or("sddl: unbalanced parentheses")?;
            if !body.starts_with('(') {
                return Err("sddl: text outside an ACE".into());
            }
            let ace = &body[1..close];
            body = &body[close + 1..];
            let f: Vec<&str> = ace.split(';').collect();
            if f.len() != 6 {
                return Err(format!("sddl: ACE `({ace})` needs six fields"));
            }
            let allow = match f[0] {
                "A" => true,
                "D" => false,
                t => {
                    return Err(format!(
                        "sddl: ACE type `{t}` is not accepted (only A and D)"
                    ))
                }
            };
            if !f[3].is_empty() || !f[4].is_empty() {
                return Err("sddl: object ACEs are not accepted".into());
            }
            let mask = rights(f[2])?;
            let sid = f[5].trim().to_ascii_uppercase();
            if sid.is_empty() {
                return Err("sddl: ACE without a trustee".into());
            }
            aces.push(Ace { allow, mask, sid });
        }
        Ok(aces)
    }

    fn rights(r: &str) -> Result<u32, String> {
        if let Some(hex) = r.strip_prefix("0x").or_else(|| r.strip_prefix("0X")) {
            return u32::from_str_radix(hex, 16).map_err(|_| format!("sddl: bad rights `{r}`"));
        }
        if !r.len().is_multiple_of(2) {
            return Err(format!("sddl: bad rights `{r}`"));
        }
        let mut m = 0;
        for i in (0..r.len()).step_by(2) {
            let code = &r[i..i + 2];
            m |= CODES
                .iter()
                .find(|(c, _)| *c == code)
                .map(|(_, v)| *v)
                .ok_or_else(|| format!("sddl: unknown right `{code}`"))?;
        }
        Ok(m)
    }

    fn is(sid: &str, names: &[&str]) -> bool {
        names.iter().any(|n| n.eq_ignore_ascii_case(sid))
    }

    /// A custom service DACL must keep SYSTEM in full control and give ordinary principals none
    /// of [`DANGEROUS`] (contract §26.1).
    pub fn check_custom(s: &str) -> Result<(), String> {
        let aces = parse_dacl(s)?;
        let system = ["SY", "S-1-5-18"];
        let sys_allowed = aces
            .iter()
            .filter(|a| a.allow && is(&a.sid, &system))
            .fold(0, |m, a| m | a.mask);
        let sys_denied = aces
            .iter()
            .filter(|a| !a.allow && (is(&a.sid, &system) || is(&a.sid, &["WD", "S-1-1-0"])))
            .fold(0, |m, a| m | a.mask);
        if !(sys_allowed & 0x1000_0000 != 0 || sys_allowed & FULL == FULL) || sys_denied != 0 {
            return Err("sddl: SYSTEM (SY) must keep full control".into());
        }
        for a in aces.iter().filter(|a| a.allow && is(&a.sid, ORDINARY)) {
            if a.mask & DANGEROUS != 0 {
                return Err(format!(
                    "sddl: {} may not get rights to change, stop, pause or delete the service",
                    a.sid
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn catalogue_loads_and_finds_names_case_insensitively() {
        let c = catalog();
        assert!(c.services.len() > 50);
        assert!(c.get("dnscache").unwrap().has("critical"));
        assert!(c.get("MRXSMB10").unwrap().is_driver());
        // Every name once.
        let mut names: Vec<String> = c
            .services
            .iter()
            .map(|e| e.name.to_ascii_lowercase())
            .collect();
        names.sort();
        let n = names.len();
        names.dedup();
        assert_eq!(n, names.len(), "duplicate service in the catalogue");
        for a in AGENT_SERVICES {
            assert!(c.get(a).unwrap().has("critical"));
        }
    }

    #[test]
    fn publish_checks() {
        let ok = |id: &str, v: Value| check_setting(id, &v);
        assert_eq!(
            ok(
                "spooler",
                json!({"name": "Spooler", "startup": "disabled", "state": "stopped"})
            )
            .unwrap(),
            Vec::<String>::new()
        );
        // id must be the name in lower case.
        assert!(ok("Spooler", json!({"name": "Spooler"})).is_err());
        assert!(ok("print", json!({"name": "Spooler"})).is_err());
        // Critical services and MyDM's own.
        assert!(ok(
            "dnscache",
            json!({"name": "Dnscache", "startup": "disabled"})
        )
        .is_err());
        assert!(ok(
            "dnscache",
            json!({"name": "Dnscache", "recovery": {"first": "restart"}})
        )
        .is_ok());
        assert!(ok(
            "mydmagent",
            json!({"name": "MyDMAgent", "state": "stopped"})
        )
        .is_err());
        // Warned services need a confirmation.
        let w = ok(
            "windefend",
            json!({"name": "WinDefend", "startup": "disabled"}),
        )
        .unwrap();
        assert_eq!(w.len(), 1);
        // Drivers: only listed ones, only disabled.
        assert!(ok(
            "mrxsmb10",
            json!({"name": "mrxsmb10", "startup": "disabled"})
        )
        .is_ok());
        assert!(ok("mrxsmb10", json!({"name": "mrxsmb10", "startup": "manual"})).is_err());
        assert!(ok("srv2", json!({"name": "srv2", "startup": "disabled"})).is_err());
        // Restricted SID only where known to work.
        assert!(ok(
            "spooler",
            json!({"name": "Spooler", "sid_type": "restricted"})
        )
        .is_err());
        assert!(ok(
            "wsearch",
            json!({"name": "WSearch", "sid_type": "restricted"})
        )
        .is_ok());
        // No "run a program".
        assert!(ok(
            "spooler",
            json!({"name": "Spooler", "recovery": {"first": "run"}})
        )
        .is_err());
        // Contradiction.
        assert!(ok(
            "spooler",
            json!({"name": "Spooler", "startup": "disabled", "state": "running"})
        )
        .is_err());
        // Permissions.
        assert!(ok(
            "spooler",
            json!({"name": "Spooler", "permissions": {"preset": "locked"}})
        )
        .is_ok());
        assert!(ok(
            "spooler",
            json!({"name": "Spooler", "permissions": {"preset": "custom"}})
        )
        .is_err());
        assert!(ok(
            "spooler",
            json!({"name": "Spooler", "permissions": {"preset": "custom",
            "sddl": "D:(A;;GA;;;SY)(A;;CCLCRPWP;;;IU)"}})
        )
        .is_err());
        assert!(ok(
            "spooler",
            json!({"name": "Spooler", "permissions": {"preset": "custom",
            "sddl": "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWLORC;;;IU)"}})
        )
        .is_ok());
    }

    #[test]
    fn sddl_rules() {
        use sddl::check_custom;
        assert!(check_custom(LOCKED_DACL).is_ok());
        assert!(
            check_custom(DEFAULT_DACL).is_err(),
            "Windows' default lacks DC for SYSTEM"
        );
        assert!(check_custom("D:(A;;CCLC;;;SY)").is_err());
        assert!(check_custom("D:(A;;GA;;;SY)(D;;WP;;;SY)").is_err());
        assert!(check_custom("D:(A;;GA;;;SY)(A;;GX;;;WD)").is_err());
        assert!(check_custom("D:(A;;0xF01FF;;;S-1-5-18)").is_ok());
        assert!(check_custom("D:(AU;;GA;;;SY)").is_err());
        assert!(check_custom("O:SYD:(A;;GA;;;SY)").is_err());
        assert!(check_custom("D:(A;;GA;;;SY").is_err());
        assert!(check_custom("D:P(A;;GA;;;SY)(A;;CCLC;;;S-1-1-0)").is_ok());
    }

    #[test]
    fn os_filter() {
        let w7 = OsFacts {
            build: 7601,
            edition: "professional".into(),
            role: "workstation".into(),
        };
        let w11 = OsFacts {
            build: 26100,
            edition: "enterprise".into(),
            role: "workstation".into(),
        };
        let f = OsFilter {
            max_build: Some(9600),
            ..Default::default()
        };
        assert!(f.applies(&w7) && !f.applies(&w11));
        let f = OsFilter {
            roles: vec!["server".into()],
            ..Default::default()
        };
        assert!(!f.applies(&w11));
        let f = OsFilter {
            editions: vec!["Enterprise".into()],
            ..Default::default()
        };
        assert!(f.applies(&w11));
    }

    #[test]
    fn agent_refuses_what_the_server_would() {
        let s = |v: Value| ServiceSetting::parse(&v).unwrap();
        assert!(agent_refusal(
            &s(json!({"name": "RpcSs", "startup": "disabled"})),
            "share_process"
        )
        .is_some());
        assert!(agent_refusal(
            &s(json!({"name": "Spooler", "startup": "disabled"})),
            "own_process"
        )
        .is_none());
        assert!(agent_refusal(
            &s(json!({"name": "somedrv", "startup": "disabled"})),
            "driver"
        )
        .is_some());
        assert!(agent_refusal(
            &s(json!({"name": "mrxsmb10", "startup": "disabled"})),
            "driver"
        )
        .is_none());
        assert!(agent_refusal(
            &s(json!({"name": "MyDMAgent", "startup": "disabled"})),
            "own_process"
        )
        .is_some());
    }

    #[test]
    fn unquoted_paths() {
        assert!(unquoted_path(r"C:\Program Files\Vendor App\svc.exe -k"));
        assert!(!unquoted_path(
            r#""C:\Program Files\Vendor App\svc.exe" -k"#
        ));
        assert!(!unquoted_path(
            r"C:\Windows\system32\svchost.exe -k netsvcs -p"
        ));
        assert!(!unquoted_path(r"\SystemRoot\System32\drivers\x.sys"));
        assert!(!unquoted_path(r"C:\Tools\svc.exe --name my service"));
    }
}
