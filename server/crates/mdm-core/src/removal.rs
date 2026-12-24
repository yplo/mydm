// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal requests (docs/design/removal-requests.md): a person asks on the device to take it
//! out of management. Shared by the server and the Windows, Linux and FreeBSD agent: the setting
//! `mdm.removal_request@1` and the wire types of `/device/v1/removal-request`.

use crate::policy::Setting;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The device API route (`GET`, `POST`, `DELETE`).
pub const PATH: &str = "/device/v1/removal-request";
pub const SETTING: &str = "mdm.removal_request@1";
/// Longest reason, in characters.
pub const MAX_REASON: usize = 1000;
pub const MAX_NOTICE_MINUTES: u32 = 60;
pub const DEFAULT_NOTICE_MINUTES: u32 = 5;
/// After a declined request a device asks again at the earliest this much later.
pub const ASK_AGAIN_HOURS: i64 = 24;

/// Who decides a request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    #[default]
    Admin,
    /// Personal phones (BYOD work profile) at once; every other device waits for an admin.
    AutomaticPersonal,
    /// A later value: an admin decides.
    #[serde(other)]
    Unknown,
}

/// The value of `mdm.removal_request@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalSetting {
    #[serde(default = "yes")]
    pub allow: bool,
    #[serde(default)]
    pub decision: Decision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default = "default_notice")]
    pub notice_minutes: u32,
}

fn yes() -> bool {
    true
}

fn default_notice() -> u32 {
    DEFAULT_NOTICE_MINUTES
}

impl RemovalSetting {
    /// The merged policy's setting, when it lets people ask. Absent, unreadable or `allow: false`
    /// means nobody may.
    pub fn allowed<'a>(settings: impl IntoIterator<Item = &'a Setting>) -> Option<RemovalSetting> {
        settings
            .into_iter()
            .find(|s| s.setting_type == SETTING)
            .and_then(|s| serde_json::from_value::<RemovalSetting>(s.value.clone()).ok())
            .filter(|s| s.allow)
    }

    pub fn notice_secs(&self) -> u32 {
        self.notice_minutes.min(MAX_NOTICE_MINUTES) * 60
    }

    /// Whether the server approves a request of a device in this management mode by itself.
    pub fn automatic(&self, management_mode: Option<&str>) -> bool {
        self.decision == Decision::AutomaticPersonal
            && management_mode == Some(crate::android_privacy::BYOD)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestState {
    Pending,
    /// The person took it back.
    Withdrawn,
    Declined,
    /// The unenroll command waits for the device.
    Approved,
    /// An admin took the approval back before the device ran it.
    Cancelled,
    Completed,
    /// The command failed or expired.
    Failed,
    /// The device left management in another way.
    Closed,
    #[serde(other)]
    Unknown,
}

impl RequestState {
    pub fn parse(s: &str) -> RequestState {
        serde_json::from_value(s.into()).unwrap_or(RequestState::Unknown)
    }
}

/// `POST /device/v1/removal-request`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewRemovalRequest {
    #[serde(default)]
    pub reason: String,
    /// The account that asks, as the agent took it from the local connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// A request as the device sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalRequest {
    pub id: Uuid,
    pub state: RequestState,
    pub requested_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<DateTime<Utc>>,
    /// The admin's note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Answer of all three methods: the newest request, and whether the device may send one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalAnswer {
    #[serde(default)]
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RemovalRequest>,
    /// After a declined request: no new one before this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_again_at: Option<DateTime<Utc>>,
}

/// What the local agent tells the user's apps (`agent_local@1` `Status.removal`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalStatus {
    /// A request can be sent now.
    #[serde(default)]
    pub can_request: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RemovalRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_again_at: Option<DateTime<Utc>>,
    /// The approved unenroll is carried out after this many seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaving_secs: Option<u64>,
}

/// A person's text: no control characters except line breaks, trimmed, at most `max` characters.
pub fn clean(s: &str, max: usize) -> Option<String> {
    let t: String = s
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .take(max)
        .collect();
    let t = t.trim();
    (!t.is_empty()).then(|| t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn setting(value: serde_json::Value) -> Vec<Setting> {
        vec![serde_json::from_value(json!({"id": "r", "type": SETTING, "value": value})).unwrap()]
    }

    #[test]
    fn nobody_asks_without_the_setting() {
        assert!(RemovalSetting::allowed(&[]).is_none());
        assert!(RemovalSetting::allowed(&setting(json!({"allow": false}))).is_none());
        let s = RemovalSetting::allowed(&setting(json!({}))).unwrap();
        assert_eq!(s.decision, Decision::Admin);
        assert_eq!(s.notice_secs(), 300);
    }

    #[test]
    fn only_personal_phones_are_approved_automatically() {
        let s =
            RemovalSetting::allowed(&setting(json!({"decision": "automatic_personal"}))).unwrap();
        assert!(s.automatic(Some("byod_work_profile")));
        for other in [Some("fully_managed"), Some("cope_work_profile"), None] {
            assert!(!s.automatic(other));
        }
        let later = RemovalSetting::allowed(&setting(json!({"decision": "everyone"}))).unwrap();
        assert!(!later.automatic(Some("byod_work_profile")));
    }

    #[test]
    fn unknown_states_and_text() {
        assert_eq!(RequestState::parse("parked"), RequestState::Unknown);
        assert_eq!(RequestState::parse("declined"), RequestState::Declined);
        assert_eq!(clean(" a\u{7}b\nc ", 10).as_deref(), Some("ab\nc"));
        assert_eq!(clean(" \u{1b} ", 10), None);
    }
}
