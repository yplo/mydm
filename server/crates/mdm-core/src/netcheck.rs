// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The network troubleshooter's rules (docs/design/network-troubleshooter.md), shared by the
//! desktop agent and (as `core/NetCheck`) the Android agent: the setting
//! `mdm.network_recovery@1`, the recovery ladder and which of MyDM's own settings each step
//! relaxes, when a relaxation ends, and the report sent to `POST /device/v1/network-reports`.
//!
//! Only settings the agent applied from the signed policy are ever relaxed, through their own
//! undo. `mdm.server_access@1`, `mdm.network_recovery@1` and the agent's own settings never are.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const SETTING_TYPE: &str = "mdm.network_recovery@1";

/// The ladder, narrow to broad.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Reapply,
    Clock,
    Proxy,
    NameResolution,
    RoutesVpn,
    Firewall,
    NetworkHardening,
    #[serde(other)]
    Unknown,
}

pub const LADDER: [Step; 7] = [
    Step::Reapply,
    Step::Clock,
    Step::Proxy,
    Step::NameResolution,
    Step::RoutesVpn,
    Step::Firewall,
    Step::NetworkHardening,
];

impl Step {
    /// Steps the person is asked about first (where someone is signed in).
    pub fn asks_person(self) -> bool {
        matches!(self, Step::Firewall | Step::NetworkHardening)
    }
}

/// Who started a run: steps allowed differ (`offline_code_steps` for a code).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// Out of touch for `after_minutes`.
    Automatic,
    /// The person (tray, status screen, `mydm-agent netcheck --recover`).
    Person,
    /// A signed `network_check` command.
    Command,
    /// An offline code with the action `network_recovery`.
    OfflineCode,
    #[serde(other)]
    Unknown,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Steps {
    #[serde(default = "yes")]
    pub reapply: bool,
    #[serde(default = "yes")]
    pub clock: bool,
    #[serde(default = "yes")]
    pub proxy: bool,
    #[serde(default = "yes")]
    pub name_resolution: bool,
    #[serde(default = "yes")]
    pub routes_vpn: bool,
    #[serde(default = "yes")]
    pub firewall: bool,
    #[serde(default = "yes")]
    pub network_hardening: bool,
}

impl Default for Steps {
    fn default() -> Self {
        Steps {
            reapply: true,
            clock: true,
            proxy: true,
            name_resolution: true,
            routes_vpn: true,
            firewall: true,
            network_hardening: true,
        }
    }
}

impl Steps {
    pub fn allows(&self, s: Step) -> bool {
        match s {
            Step::Reapply => self.reapply,
            Step::Clock => self.clock,
            Step::Proxy => self.proxy,
            Step::NameResolution => self.name_resolution,
            Step::RoutesVpn => self.routes_vpn,
            Step::Firewall => self.firewall,
            Step::NetworkHardening => self.network_hardening,
            Step::Unknown => false,
        }
    }
}

/// `mdm.network_recovery@1`. Without the setting the agent uses [`Config::default`] (every step
/// on, owner 21 Dec 2026), since it is in every default policy anyway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "after")]
    pub after_minutes: u32,
    #[serde(default = "interval")]
    pub min_interval_minutes: u32,
    #[serde(default)]
    pub steps: Steps,
    #[serde(default = "yes")]
    pub ask_person: bool,
    #[serde(default = "ask_wait")]
    pub ask_timeout_minutes: u32,
    #[serde(default = "relax")]
    pub max_relax_minutes: u32,
    #[serde(default = "yes")]
    pub report: bool,
    /// `None`: every step.
    #[serde(default)]
    pub offline_code_steps: Option<BTreeSet<Step>>,
}

fn after() -> u32 {
    60
}
fn interval() -> u32 {
    30
}
fn ask_wait() -> u32 {
    15
}
fn relax() -> u32 {
    120
}

impl Default for Config {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("defaults")
    }
}

impl Config {
    /// Whether `step` may run for a run started by `trigger`. An offline code may run the steps
    /// the setting lists for it even where the ladder turns them off (the helpdesk decides).
    pub fn may_run(&self, step: Step, trigger: Trigger) -> bool {
        if step == Step::Unknown {
            return false;
        }
        match trigger {
            Trigger::OfflineCode => self
                .offline_code_steps
                .as_ref()
                .is_none_or(|s| s.contains(&step)),
            Trigger::Automatic => self.enabled && self.steps.allows(step),
            Trigger::Person | Trigger::Command => self.steps.allows(step),
            Trigger::Unknown => false,
        }
    }

    /// Whether an automatic run is due: out of touch long enough, and not run too recently.
    pub fn automatic_due(
        &self,
        now: i64,
        last_contact: Option<i64>,
        last_run: Option<i64>,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        let out = last_contact.is_none_or(|c| now - c >= i64::from(self.after_minutes) * 60);
        let rested = last_run.is_none_or(|r| now - r >= i64::from(self.min_interval_minutes) * 60);
        out && rested
    }
}

/// The step that relaxes `setting_type` (with id `id`), if any. Whole settings are relaxed,
/// through their undo, never single values.
pub fn step_for(setting_type: &str, id: &str) -> Option<Step> {
    let name = setting_type.split('@').next().unwrap_or(setting_type);
    let id = id.to_ascii_lowercase();
    match name {
        "mdm.server_access" | "mdm.network_recovery" | "mdm.agent_config" | "mdm.signed_time" => {
            None
        }
        "desktop.firewall" | "freebsd.pf" => Some(Step::Firewall),
        "windows.group_policy" | "windows.admin_templates" if id.contains("firewall") => {
            Some(Step::Firewall)
        }
        "desktop.network" | "android.wifi" => Some(Step::RoutesVpn),
        "windows.group_policy" | "windows.admin_templates" | "windows.registry"
            if id.contains("dns") || id.contains("name-resolution") =>
        {
            Some(Step::NameResolution)
        }
        "windows.group_policy"
        | "windows.admin_templates"
        | "windows.registry"
        | "windows.security_policy"
            if id.contains("network")
                || id.contains("tls")
                || id.contains("smb")
                || id.contains("lanman") =>
        {
            Some(Step::NetworkHardening)
        }
        "linux.sysctl" | "freebsd.sysctl" if id.contains("net") => Some(Step::NetworkHardening),
        _ if id.contains("proxy") => Some(Step::Proxy),
        _ => None,
    }
}

/// What is relaxed now and until when (kept by the agent across restarts).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relaxed {
    /// Steps relaxed, each with the setting keys (`type#id`) it took away.
    #[serde(default)]
    pub steps: Vec<RelaxedStep>,
    /// Unix seconds when the relaxation ends without contact.
    #[serde(default)]
    pub until: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaxedStep {
    pub step: Step,
    #[serde(default)]
    pub settings: Vec<String>,
    pub at: i64,
}

impl Relaxed {
    pub fn is_active(&self, now: i64) -> bool {
        !self.steps.is_empty() && now < self.until
    }
    /// Setting keys the agent leaves undone this round.
    pub fn held_back(&self, now: i64) -> BTreeSet<String> {
        if !self.is_active(now) {
            return BTreeSet::new();
        }
        self.steps
            .iter()
            .flat_map(|s| s.settings.iter().cloned())
            .collect()
    }
    /// Ends the relaxation: after a sync took the server's answer, or when its time is up.
    pub fn end(&mut self) {
        self.steps.clear();
        self.until = 0;
    }
}

/// One check of the diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    Link,
    Gateway,
    NameResolution,
    Route,
    Connection,
    Proxy,
    Tls,
    CaptivePortal,
    Firewall,
    OtherWays,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Failed,
    Warning,
    Skipped,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub check: Check,
    pub outcome: Outcome,
    /// Plain words for the person and the helpdesk.
    pub detail: String,
    #[serde(default)]
    pub millis: u64,
}

/// `POST /device/v1/network-reports` body item (contract: additive device route).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub started_at: i64,
    pub trigger: Trigger,
    pub checks: Vec<CheckResult>,
    /// Steps tried, in order, and whether MyDM answered after each.
    #[serde(default)]
    pub steps: Vec<StepResult>,
    /// The step after which MyDM answered, if any.
    #[serde(default)]
    pub recovered_by: Option<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepResult {
    pub step: Step,
    pub ran: bool,
    pub reached: bool,
    #[serde(default)]
    pub settings: Vec<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reports {
    pub reports: Vec<Report>,
}

/// Most reports one call carries; the agent keeps the newest.
pub const MAX_REPORTS: usize = 10;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_run_every_step() {
        let c = Config::default();
        assert!(LADDER.iter().all(|s| c.may_run(*s, Trigger::Automatic)));
        assert_eq!(c.max_relax_minutes, 120);
        let off: Config = serde_json::from_value(
            serde_json::json!({"steps": {"firewall": false}, "offline_code_steps": ["firewall"]}),
        )
        .unwrap();
        assert!(!off.may_run(Step::Firewall, Trigger::Automatic));
        assert!(off.may_run(Step::Firewall, Trigger::OfflineCode));
        assert!(!off.may_run(Step::Proxy, Trigger::OfflineCode));
        let disabled: Config =
            serde_json::from_value(serde_json::json!({"enabled": false})).unwrap();
        assert!(!disabled.may_run(Step::Reapply, Trigger::Automatic));
        assert!(disabled.may_run(Step::Reapply, Trigger::Person));
    }

    #[test]
    fn due_after_the_wait_and_not_too_often() {
        let c = Config::default();
        assert!(c.automatic_due(10_000, Some(10_000 - 3600), None));
        assert!(!c.automatic_due(10_000, Some(10_000 - 60), None));
        assert!(!c.automatic_due(10_000, Some(0), Some(10_000 - 60)));
    }

    #[test]
    fn steps_for_settings() {
        assert_eq!(step_for("desktop.firewall@1", "x"), Some(Step::Firewall));
        assert_eq!(
            step_for("windows.group_policy@1", "untrusted-firewall"),
            Some(Step::Firewall)
        );
        assert_eq!(
            step_for("windows.group_policy@1", "untrusted-network"),
            Some(Step::NetworkHardening)
        );
        assert_eq!(
            step_for("linux.sysctl@1", "untrusted-kernel-network"),
            Some(Step::NetworkHardening)
        );
        assert_eq!(
            step_for("mdm.server_access@1", "mydm-connection-linux"),
            None
        );
        assert_eq!(step_for("desktop.password@1", "untrusted-passwords"), None);
    }

    #[test]
    fn relaxation_ends() {
        let r = Relaxed {
            steps: vec![RelaxedStep {
                step: Step::Firewall,
                settings: vec!["desktop.firewall#x".into()],
                at: 0,
            }],
            until: 100,
        };
        assert!(r.held_back(50).contains("desktop.firewall#x"));
        assert!(r.held_back(100).is_empty());
    }
}
