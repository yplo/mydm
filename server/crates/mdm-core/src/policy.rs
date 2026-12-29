// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Policy versions, group manifests, the deterministic merge and commands
//! (docs/contracts/v1.md §5–6; PLAN.md, "Policy model").
//!
//! The merge is shared by the server (which caches the expected merged hash
//! per set of groups) and the agents (which apply and report it), so both
//! must produce byte-identical results.

use crate::canonical::{to_canonical, CanonicalError};
use crate::Platform;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

pub const POLICY_FORMAT: &str = "policy@1";
pub const GROUP_MANIFEST_FORMAT: &str = "group_manifest@1";
pub const COMMAND_FORMAT: &str = "command@1";

fn default_id() -> String {
    "default".into()
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Device,
    WorkProfile,
    Personal,
    #[serde(other)]
    Unknown,
}

/// One typed setting inside a policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Setting {
    /// `<name>@<major>`, e.g. `android.password@1`.
    #[serde(rename = "type")]
    pub setting_type: String,
    #[serde(default = "default_id")]
    pub id: String,
    /// Empty = every platform.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub platforms: Vec<Platform>,
    #[serde(default)]
    pub scope: Scope,
    pub value: serde_json::Value,
}

impl Setting {
    /// Type name without the major: `android.password`.
    pub fn type_name(&self) -> &str {
        split_type(&self.setting_type).0
    }
    pub fn major(&self) -> Option<u32> {
        split_type(&self.setting_type).1
    }
    pub fn applies_to(&self, platform: Platform) -> bool {
        self.platforms.is_empty() || self.platforms.contains(&platform)
    }
}

/// `android.password@1` → (`android.password`, Some(1)).
pub fn split_type(t: &str) -> (&str, Option<u32>) {
    match t.rsplit_once('@') {
        Some((name, major)) => (name, major.parse().ok()),
        None => (t, None),
    }
}

/// Payload of a `policy_version` envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyVersion {
    pub format: String,
    pub tenant_id: Uuid,
    pub policy_id: Uuid,
    pub version: i64,
    pub name: String,
    pub published_at: DateTime<Utc>,
    pub settings: Vec<Setting>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRef {
    pub policy_id: Uuid,
    pub version: i64,
    pub priority: i32,
    /// SHA-256 hex of the policy envelope's payload bytes.
    pub sha256: String,
}

/// Payload of a `group_manifest` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupManifest {
    pub format: String,
    pub tenant_id: Uuid,
    pub group_id: Uuid,
    pub revision: i64,
    pub issued_at: DateTime<Utc>,
    pub policies: Vec<PolicyRef>,
}

/// `format` of a [`GroupMembership`].
pub const GROUP_MEMBERSHIP_FORMAT: &str = "group_membership@1";

/// Payload of a `group_membership` envelope (contract §7): every group one device is in now,
/// signed per full sync answer with the command key. `counter` only moves forward per tenant, so
/// an agent takes a list only when its counter is above the last one it took.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMembership {
    pub format: String,
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub issued_at: DateTime<Utc>,
    pub counter: i64,
    pub group_ids: Vec<Uuid>,
}

/// A kept setting and where it came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MergedSetting {
    #[serde(flatten)]
    pub setting: Setting,
    pub policy_id: Uuid,
    pub policy_version: i64,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MergedPolicy {
    pub settings: Vec<MergedSetting>,
    /// Lower-priority settings that lost to another policy, for the console's conflict view.
    pub overridden: Vec<MergedSetting>,
}

impl MergedPolicy {
    /// SHA-256 hex over the canonical JSON of the kept settings (without source fields).
    pub fn sha256(&self) -> Result<String, CanonicalError> {
        let list: Vec<&Setting> = self.settings.iter().map(|m| &m.setting).collect();
        Ok(crate::secrets::sha256_hex(&to_canonical(&list)?))
    }
}

/// Deterministic merge (contract §5.3). `policies` are the verified policy
/// payloads; `refs` come from every group manifest the device is in.
pub fn merge(refs: &[PolicyRef], policies: &[PolicyVersion], platform: Platform) -> MergedPolicy {
    // A policy referenced by several groups counts once, at its highest priority.
    let mut prio: BTreeMap<(Uuid, i64), i32> = BTreeMap::new();
    for r in refs {
        let e = prio.entry((r.policy_id, r.version)).or_insert(r.priority);
        *e = (*e).max(r.priority);
    }
    let mut candidates: Vec<MergedSetting> = Vec::new();
    for p in policies {
        let Some(&priority) = prio.get(&(p.policy_id, p.version)) else {
            continue;
        };
        for s in &p.settings {
            if s.applies_to(platform) {
                candidates.push(MergedSetting {
                    setting: s.clone(),
                    policy_id: p.policy_id,
                    policy_version: p.version,
                    priority,
                });
            }
        }
    }
    // Winner first: highest priority, then lowest policy_id.
    candidates.sort_by(|a, b| {
        identity(a)
            .cmp(&identity(b))
            .then(b.priority.cmp(&a.priority))
            .then(a.policy_id.cmp(&b.policy_id))
    });
    let mut settings = Vec::new();
    let mut overridden = Vec::new();
    let mut last: Option<(String, String, Scope)> = None;
    for c in candidates {
        let id = identity(&c);
        let owned = (id.0.to_owned(), id.1.to_owned(), id.2);
        if last.as_ref() == Some(&owned) {
            overridden.push(c);
        } else {
            last = Some(owned);
            settings.push(c);
        }
    }
    settings.sort_by(|a, b| {
        (
            a.setting.setting_type.as_str(),
            a.setting.id.as_str(),
            a.setting.scope,
        )
            .cmp(&(
                b.setting.setting_type.as_str(),
                b.setting.id.as_str(),
                b.setting.scope,
            ))
    });
    MergedPolicy {
        settings,
        overridden,
    }
}

fn identity(m: &MergedSetting) -> (&str, &str, Scope) {
    (
        m.setting.type_name(),
        m.setting.id.as_str(),
        m.setting.scope,
    )
}

/// Why a setting lost the merge to the one kept for the same type, id and scope. Used to explain a
/// merge (the console's Effective policy tab); [`merge`] itself does not use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideReason {
    /// The kept setting's policy has a higher priority.
    LowerPriority,
    /// Same priority: the policy with the lowest id wins (docs/contracts/v1.md, the merge).
    TieBrokenByPolicyId,
    /// The same policy version sets it twice (for example two majors); the first one listed wins.
    SamePolicy,
    /// Must-ignore: a reason this build does not know.
    #[serde(other)]
    Unknown,
}

impl OverrideReason {
    pub fn as_str(self) -> &'static str {
        match self {
            OverrideReason::LowerPriority => "lower_priority",
            OverrideReason::TieBrokenByPolicyId => "tie_broken_by_policy_id",
            OverrideReason::SamePolicy => "same_policy",
            OverrideReason::Unknown => "unknown",
        }
    }
}

/// Why `loser` lost to `winner` (both from one [`merge`], same type name, id and scope).
pub fn override_reason(winner: &MergedSetting, loser: &MergedSetting) -> OverrideReason {
    if winner.policy_id == loser.policy_id && winner.policy_version == loser.policy_version {
        OverrideReason::SamePolicy
    } else if winner.priority > loser.priority {
        OverrideReason::LowerPriority
    } else {
        OverrideReason::TieBrokenByPolicyId
    }
}

/// A kept setting and the settings it overrode, best first.
#[derive(Debug, Clone, PartialEq)]
pub struct TracedSetting<'a> {
    pub winner: &'a MergedSetting,
    pub overridden: Vec<(&'a MergedSetting, OverrideReason)>,
}

impl MergedPolicy {
    /// Every kept setting with the lower-ranked settings it overrode and why, in the order of
    /// [`MergedPolicy::settings`]. Explains the merge; changes nothing in it.
    pub fn trace(&self) -> Vec<TracedSetting<'_>> {
        self.settings
            .iter()
            .map(|w| TracedSetting {
                winner: w,
                overridden: self
                    .overridden
                    .iter()
                    .filter(|o| identity(o) == identity(w))
                    .map(|o| (o, override_reason(w, o)))
                    .collect(),
            })
            .collect()
    }
}

/// Payload of a `command` envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Command {
    pub format: String,
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub command_id: Uuid,
    #[serde(rename = "type")]
    pub command_type: CommandType,
    #[serde(default)]
    pub params: serde_json::Value,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandType {
    Sync,
    Lock,
    Reboot,
    Wipe,
    ResetPassword,
    Message,
    Unenroll,
    RemoveWorkProfile,
    StartLostMode,
    StopLostMode,
    /// Desktop: clear a failed-login lockout of the local account in `params.account`.
    UnlockAccount,
    /// Desktop: an admin approved temporary admin rights (`params`: `request_id`, `account`
    /// `{id, name}` or `{name}`, `minutes`; docs/contracts/v1.md §18).
    GrantAdmin,
    /// Desktop: end a temporary admin grant early (`params.request_id`).
    RevokeAdmin,
    /// Desktop: test compliance profiles now (`params.setting_id` optional: only that one;
    /// docs/contracts/v1.md §20).
    ComplianceCheck,
    /// Desktop: look for an agent update now instead of within the hour (no params; sent with
    /// Update now, only to agents listing `update_agent_command`; docs/contracts/v1.md §14).
    UpdateAgent,
    /// Kiosks (Windows, Linux, Android): pause the kiosk for `params.minutes` (1-1440), or end a
    /// pause now with 0 (docs/contracts/v1.md §23). The remote twin of the offline exit code.
    PauseKiosk,
    /// App control (Windows, Linux, Android): train on this device for `params.duration_minutes`
    /// (0 stops), on top of the policy (PLAN.md, "Application allow and block lists").
    AppControlTrain,
    /// App control: allow one program on this device until `params.until` (an approved request).
    AppControlAllow,
    /// App control: enforcement becomes audit for `params.minutes` (0 ends it).
    AppControlSuspend,
    /// Desktop: drop the sign-in factors in `params.factor_ids` (or every factor of
    /// `params.holder_id`) at once and fetch the list again (docs/contracts/v1.md §35).
    ResetSigninFactors,
    /// Windows, Linux, FreeBSD, Android: run one approved script version
    /// (`params`: `mdm_core::scripts::RunParams`; docs/design/remote-commands-and-scripts.md).
    RunScript,
    /// Android (later Windows and Linux): one location report now, where reporting is allowed
    /// (docs/contracts/v1.md §42.2). Older agents acknowledge it `unsupported`.
    Locate,
    /// Android: pause (`params.paused` true) or resume (false) the work apps, sent by compliance
    /// plans; optional `params.body` replaces the notification text
    /// (docs/design/compliance-configuration.md, "How actions are built").
    PauseWorkApps,
    /// Windows, Linux: release a blocked program, cut the device off or reconnect it
    /// (`params`: `mdm_core::ransomware::CommandParams`; docs/contracts/v1.md §47).
    RansomwareAction,
    /// Linux: set up the missing dependencies in `params.recipes` once, where the device's policy
    /// asks for an approval (`mdm_core::device_setup`; docs/contracts/v1.md §48).
    DeviceSetup,
    /// Windows, Linux: allow one USB device on this device until `params.until` (an approved
    /// request; `mdm_core::usb_control::AllowParams`, docs/contracts/v1.md §59.6).
    UsbControlAllow,
    /// Windows, Linux: USB control's enforcement becomes audit for `params.minutes` (0 ends it).
    UsbControlSuspend,
    /// Windows, Linux, FreeBSD: change the computer's own host name (`params`:
    /// `mdm_core::device_name::SetHostname`; docs/contracts/v1.md §65).
    SetHostname,
    /// Windows: remove the driver packages in `params.packages` that may go
    /// (`mdm_core::driver_store::CommandParams`; docs/contracts/v1.md §76).
    DriverCleanup,
    /// Windows, Linux: start from the network once for an approved reinstall, or not after all
    /// (`params`: `mdm_core::network_boot::Params`; docs/contracts/v1.md, `network_boot_once`).
    NetworkBootOnce,
    #[serde(other)]
    Unknown,
}

impl CommandType {
    pub fn as_str(self) -> &'static str {
        match self {
            CommandType::Sync => "sync",
            CommandType::Lock => "lock",
            CommandType::Reboot => "reboot",
            CommandType::Wipe => "wipe",
            CommandType::ResetPassword => "reset_password",
            CommandType::Message => "message",
            CommandType::Unenroll => "unenroll",
            CommandType::RemoveWorkProfile => "remove_work_profile",
            CommandType::StartLostMode => "start_lost_mode",
            CommandType::StopLostMode => "stop_lost_mode",
            CommandType::UnlockAccount => "unlock_account",
            CommandType::GrantAdmin => "grant_admin",
            CommandType::RevokeAdmin => "revoke_admin",
            CommandType::ComplianceCheck => "compliance_check",
            CommandType::UpdateAgent => "update_agent",
            CommandType::PauseKiosk => "pause_kiosk",
            CommandType::AppControlTrain => "app_control_train",
            CommandType::AppControlAllow => "app_control_allow",
            CommandType::AppControlSuspend => "app_control_suspend",
            CommandType::ResetSigninFactors => "reset_signin_factors",
            CommandType::RunScript => "run_script",
            CommandType::Locate => "locate",
            CommandType::RansomwareAction => "ransomware_action",
            CommandType::PauseWorkApps => "pause_work_apps",
            CommandType::DeviceSetup => "device_setup",
            CommandType::UsbControlAllow => "usb_control_allow",
            CommandType::UsbControlSuspend => "usb_control_suspend",
            CommandType::SetHostname => "set_hostname",
            CommandType::DriverCleanup => "driver_cleanup",
            CommandType::NetworkBootOnce => "network_boot_once",
            CommandType::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> CommandType {
        serde_json::from_value(serde_json::Value::String(s.into())).unwrap_or(CommandType::Unknown)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatus {
    Done,
    Failed,
    Rejected,
    Unsupported,
    Pending,
    #[serde(other)]
    Unknown,
}

impl CommandStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CommandStatus::Done => "done",
            CommandStatus::Failed => "failed",
            CommandStatus::Rejected => "rejected",
            CommandStatus::Unsupported => "unsupported",
            CommandStatus::Pending => "pending",
            CommandStatus::Unknown => "unknown",
        }
    }
    /// Whether the command leaves the device outbox.
    pub fn is_final(self) -> bool {
        !matches!(self, CommandStatus::Pending | CommandStatus::Unknown)
    }
}

/// Per-setting state in a compliance report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingState {
    Compliant,
    Applied,
    Pending,
    Failed,
    Unsupported,
    NotAllowed,
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pid(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn policy(n: u128, version: i64, settings: Vec<Setting>) -> PolicyVersion {
        PolicyVersion {
            format: POLICY_FORMAT.into(),
            tenant_id: crate::DEFAULT_TENANT_ID,
            policy_id: pid(n),
            version,
            name: format!("p{n}"),
            published_at: "2026-11-25T00:00:00Z".parse().unwrap(),
            settings,
        }
    }

    fn s(t: &str, id: &str, v: serde_json::Value) -> Setting {
        Setting {
            setting_type: t.into(),
            id: id.into(),
            platforms: vec![],
            scope: Scope::Device,
            value: v,
        }
    }

    fn r(n: u128, version: i64, priority: i32) -> PolicyRef {
        PolicyRef {
            policy_id: pid(n),
            version,
            priority,
            sha256: String::new(),
        }
    }

    #[test]
    fn higher_priority_wins_and_ties_are_stable() {
        let a = policy(
            1,
            1,
            vec![s(
                "android.password@1",
                "default",
                json!({"passwordMinimumLength": 4}),
            )],
        );
        let b = policy(
            2,
            3,
            vec![
                s(
                    "android.password@1",
                    "default",
                    json!({"passwordMinimumLength": 8}),
                ),
                s("android.wifi@1", "Office", json!({})),
            ],
        );
        let m = merge(
            &[r(1, 1, 10), r(2, 3, 20)],
            &[a.clone(), b.clone()],
            Platform::Android,
        );
        assert_eq!(m.settings.len(), 2);
        assert_eq!(m.settings[0].setting.value["passwordMinimumLength"], 8);
        assert_eq!(m.overridden.len(), 1);
        // Same priority: lowest policy_id wins, whatever the input order.
        let m1 = merge(
            &[r(1, 1, 10), r(2, 3, 10)],
            &[a.clone(), b.clone()],
            Platform::Android,
        );
        let m2 = merge(&[r(2, 3, 10), r(1, 1, 10)], &[b, a], Platform::Android);
        assert_eq!(m1.settings[0].setting.value["passwordMinimumLength"], 4);
        assert_eq!(m1.sha256().unwrap(), m2.sha256().unwrap());
    }

    #[test]
    fn a_new_major_overrides_an_old_one_of_the_same_type() {
        let a = policy(1, 1, vec![s("android.password@1", "default", json!(1))]);
        let b = policy(2, 1, vec![s("android.password@2", "default", json!(2))]);
        let m = merge(&[r(1, 1, 1), r(2, 1, 5)], &[a, b], Platform::Android);
        assert_eq!(m.settings.len(), 1);
        assert_eq!(m.settings[0].setting.setting_type, "android.password@2");
    }

    #[test]
    fn platform_filter_and_unreferenced_versions() {
        let mut w = s("windows.firewall@1", "default", json!({}));
        w.platforms = vec![Platform::Windows];
        let p = policy(1, 2, vec![w, s("mdm.agent_config@1", "default", json!({}))]);
        let m = merge(&[r(1, 2, 1)], std::slice::from_ref(&p), Platform::Android);
        assert_eq!(m.settings.len(), 1);
        // A policy version not referenced by any manifest contributes nothing.
        assert!(merge(&[r(1, 1, 1)], &[p], Platform::Android)
            .settings
            .is_empty());
    }

    #[test]
    fn duplicate_group_reference_counts_once_at_highest_priority() {
        let a = policy(1, 1, vec![s("x@1", "default", json!("a"))]);
        let b = policy(2, 1, vec![s("x@1", "default", json!("b"))]);
        let m = merge(
            &[r(1, 1, 1), r(2, 1, 5), r(1, 1, 9)],
            &[a, b],
            Platform::Linux,
        );
        assert_eq!(m.settings[0].setting.value, json!("a"));
        assert_eq!(m.settings[0].priority, 9);
    }

    #[test]
    fn trace_names_the_winner_and_why_each_other_policy_lost() {
        let a = policy(1, 4, vec![s("x@1", "default", json!("a"))]);
        let b = policy(2, 2, vec![s("x@1", "default", json!("b"))]);
        let c = policy(
            3,
            7,
            vec![s("x@2", "default", json!("c")), s("y@1", "k", json!(1))],
        );
        // b and c share the top priority: b has the lower policy id, so it wins over c too.
        let m = merge(
            &[r(1, 4, 1), r(2, 2, 5), r(3, 7, 5)],
            &[a, b, c],
            Platform::Linux,
        );
        let t = m.trace();
        assert_eq!(t.len(), 2);
        let x = &t[0];
        assert_eq!((x.winner.policy_id, x.winner.policy_version), (pid(2), 2));
        let lost: Vec<(Uuid, i64, OverrideReason)> = x
            .overridden
            .iter()
            .map(|(o, why)| (o.policy_id, o.policy_version, *why))
            .collect();
        assert_eq!(
            lost,
            vec![
                (pid(3), 7, OverrideReason::TieBrokenByPolicyId),
                (pid(1), 4, OverrideReason::LowerPriority),
            ]
        );
        assert!(t[1].overridden.is_empty());
        // Explaining never changes the merge.
        assert_eq!(m.settings.len(), 2);
        assert_eq!(m.overridden.len(), 2);
        let w = MergedSetting {
            setting: s("x@1", "default", json!(1)),
            policy_id: pid(1),
            policy_version: 1,
            priority: 1,
        };
        assert_eq!(override_reason(&w, &w.clone()), OverrideReason::SamePolicy);
        let why: OverrideReason = serde_json::from_str("\"newer_reason\"").unwrap();
        assert_eq!(why, OverrideReason::Unknown);
        assert_eq!(OverrideReason::LowerPriority.as_str(), "lower_priority");
    }

    #[test]
    fn unknown_command_type_and_status() {
        assert_eq!(CommandType::parse("teleport"), CommandType::Unknown);
        assert_eq!(
            CommandType::parse("remove_work_profile"),
            CommandType::RemoveWorkProfile
        );
        let st: CommandStatus = serde_json::from_str("\"exploded\"").unwrap();
        assert_eq!(st, CommandStatus::Unknown);
        assert!(!st.is_final());
    }
}
