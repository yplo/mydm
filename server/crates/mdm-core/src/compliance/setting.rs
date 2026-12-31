// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The setting `desktop.compliance_profile@1` and the results upload
//! (docs/contracts/v1.md §20; PLAN.md, Compliance configuration).

use super::{Exception, Profile, ProfileError, Report};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Setting type name without the major.
pub const SETTING_NAME: &str = "desktop.compliance_profile";
/// Setting type with its major.
pub const SETTING_TYPE: &str = "desktop.compliance_profile@1";
/// The same for phones (docs/contracts/v1.md §55): a type of its own, so that agents from before
/// it report it `unsupported`.
pub const ANDROID_SETTING_NAME: &str = "android.compliance_profile";
pub const ANDROID_SETTING_TYPE: &str = "android.compliance_profile@1";

/// Whether a setting type (with or without its major) carries a compliance profile.
pub fn is_profile_setting(setting_type: &str) -> bool {
    let name = setting_type.split('@').next().unwrap_or_default();
    name == SETTING_NAME || name == ANDROID_SETTING_NAME
}

/// Most rules a profile may hold.
pub const MAX_RULES: usize = 5000;
/// Longest `actual` / `detail` text in an uploaded result.
pub const MAX_TEXT: usize = 500;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Test and report only.
    #[default]
    Audit,
    /// Test, apply the remediation of failing rules through the plugins, test again.
    Enforce,
    #[serde(other)]
    Unknown,
}

/// An exception as the policy carries it: for every device the policy reaches, or only for
/// `device_ids`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingException {
    pub rule_id: String,
    pub reason: String,
    pub approved_by: String,
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_ids: Option<Vec<String>>,
}

impl SettingException {
    pub fn applies_to(&self, device_id: &str) -> bool {
        self.device_ids
            .as_ref()
            .is_none_or(|ids| ids.iter().any(|d| d.eq_ignore_ascii_case(device_id)))
    }
}

fn default_interval() -> u32 {
    24
}

/// The value of `desktop.compliance_profile@1` and `android.compliance_profile@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComplianceSetting {
    #[serde(default)]
    pub mode: Mode,
    pub profile: Profile,
    /// Hours between tests (1-168).
    #[serde(default = "default_interval")]
    pub check_interval_hours: u32,
    #[serde(default)]
    pub exceptions: Vec<SettingException>,
}

impl ComplianceSetting {
    /// What the server checks at publish (beyond the JSON Schema).
    pub fn validate(&self) -> Result<(), ProfileError> {
        let bad = |m: &str| ProfileError::InvalidRule(String::new(), m.to_string());
        if self.profile.rules.len() > MAX_RULES {
            return Err(bad(&format!("at most {MAX_RULES} rules")));
        }
        if !(1..=168).contains(&self.check_interval_hours) {
            return Err(bad("check_interval_hours must be 1-168"));
        }
        if self.mode == Mode::Unknown {
            return Err(bad("unknown mode"));
        }
        self.profile.validate()?;
        for e in &self.exceptions {
            if !self.profile.rules.iter().any(|r| r.id == e.rule_id) {
                return Err(ProfileError::UnknownTailoredRule(e.rule_id.clone()));
            }
        }
        Ok(())
    }

    /// The exceptions that apply to this device, in the engine's form.
    pub fn exceptions_for(&self, device_id: &str) -> Vec<Exception> {
        self.exceptions
            .iter()
            .filter(|e| e.applies_to(device_id))
            .map(|e| Exception {
                rule_id: e.rule_id.clone(),
                reason: e.reason.clone(),
                approved_by: e.approved_by.clone(),
                expires_at: e.expires_at,
            })
            .collect()
    }
}

/// The start of a compliance profile's report detail when it runs in audit mode and rules fail:
/// the device stays compliant, the results are only reported (owner, 31 Dec 2026).
pub const AUDIT_PREFIX: &str = "test only: ";

/// The start of the detail of a profile that doesn't apply to the device (contract §89).
pub const NOT_HERE_PREFIX: &str = "not applicable on this device: ";

/// The stored state of a profile in audit mode whose rules fail: listed as such, never counted as
/// non-compliant and never acted on.
pub const TEST_ONLY: &str = "test_only";

/// `POST /device/v1/compliance/results`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResultsRequest {
    pub setting_id: String,
    pub report: Report,
    /// Set by the server from the device's policy (whatever an agent sends is replaced): the profile
    /// runs in audit mode.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test_only: bool,
}

/// Answer to [`ResultsRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultsResponse {
    pub accepted: bool,
}

/// Cuts `actual` and `detail` to [`MAX_TEXT`] characters (the agent before sending, the server
/// before storing).
pub fn trim_report(report: &mut Report) {
    for r in &mut report.results {
        for t in [&mut r.actual, &mut r.detail].into_iter().flatten() {
            if t.chars().count() > MAX_TEXT {
                *t = t.chars().take(MAX_TEXT).collect();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn value() -> serde_json::Value {
        json!({
            "mode": "enforce",
            "check_interval_hours": 12,
            "profile": {"id": "p", "version": 1, "name": "P", "rules": [
                {"id": "r1", "title": "t", "check": {"type": "sysctl", "key": "a.b", "expect": {"op": "equals", "value": 0}}}
            ]},
            "exceptions": [
                {"rule_id": "r1", "reason": "x", "approved_by": "ann", "expires_at": "2027-01-01T00:00:00Z",
                 "device_ids": ["0190AAAA-0000-7000-8000-000000000001"]},
                {"rule_id": "r1", "reason": "all", "approved_by": "bob", "expires_at": "2027-01-01T00:00:00Z"}
            ]
        })
    }

    #[test]
    fn parses_validates_and_filters_exceptions() {
        let s: ComplianceSetting = serde_json::from_value(value()).unwrap();
        s.validate().unwrap();
        assert_eq!(s.mode, Mode::Enforce);
        assert_eq!(
            s.exceptions_for("0190aaaa-0000-7000-8000-000000000001")
                .len(),
            2
        );
        assert_eq!(s.exceptions_for("other").len(), 1);

        let mut v = value();
        v.as_object_mut().unwrap().remove("mode");
        v.as_object_mut().unwrap().remove("check_interval_hours");
        let s: ComplianceSetting = serde_json::from_value(v).unwrap();
        assert_eq!((s.mode, s.check_interval_hours), (Mode::Audit, 24));
    }

    #[test]
    fn refuses_bad_values() {
        let mut v = value();
        v["check_interval_hours"] = json!(0);
        let s: ComplianceSetting = serde_json::from_value(v).unwrap();
        assert!(s.validate().is_err());
        let mut v = value();
        v["exceptions"][0]["rule_id"] = json!("nope");
        let s: ComplianceSetting = serde_json::from_value(v).unwrap();
        assert!(s.validate().is_err());
        let mut v = value();
        v["mode"] = json!("punish");
        let s: ComplianceSetting = serde_json::from_value(v).unwrap();
        assert!(s.validate().is_err());
    }
}
