// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a policy does with an older and a newer version of an app that is there
//! (docs/design/app-version-choices.md, contract §81). A setting that makes no choice behaves as
//! before there were any, so nothing here runs for it.

use super::{by_hand, critical, msi_updating_from, same_version, version_older, App};
use crate::plugins::Applied;
use crate::sys::Sys;
use mdm_core::app_choices::{WHEN_NEWER, WHEN_OLDER};
use serde_json::Value;

fn chosen(value: &Value, field: &str, want: &str) -> bool {
    value[field].as_str() == Some(want)
}

/// An app the policy installs or upgrades whose updates people start themselves in the App Store.
/// **Force now** and critical apps still update by themselves.
pub(crate) fn by_people(value: &Value) -> bool {
    chosen(value, WHEN_OLDER, "offer") && !critical(value) && value["action"] != "remove"
}

/// Someone asked for it in the App Store: it doesn't wait for the allowed hours.
pub(super) fn asked(value: &Value) -> bool {
    value.pointer("/mdm/requested") == Some(&Value::Bool(true))
}

/// An app of the App Store that is updated by itself once it is there.
pub(crate) fn updates_itself(value: &Value) -> bool {
    chosen(value, WHEN_OLDER, "update")
}

/// The policy's version is put back in place of a newer one, also where the mode wouldn't.
pub(super) fn goes_back(value: &Value) -> bool {
    chosen(value, WHEN_NEWER, "restore")
}

/// An app of the App Store that is `there` in another version than the policy `want`s, and gets
/// it without anyone asking.
pub(crate) fn moves_by_itself(value: &Value, there: &str, want: &str) -> bool {
    !same_version(there, want)
        && if version_older(want, there) {
            goes_back(value)
        } else {
            updates_itself(value)
        }
}

/// Whether the store shows the policy's version as an update of the one in the setting's record.
pub(crate) fn update_waiting(value: &Value, record: &Value, want: &str) -> bool {
    let there = record["installed_version"].as_str().unwrap_or_default();
    super::upgrade_waiting(record, want)
        && !(chosen(value, WHEN_NEWER, "keep") && version_older(want, there))
}

/// The version that is there, whichever product code it has. An MSI is otherwise only known by
/// the code of the policy's own version. Empty when the system doesn't say.
pub(super) fn there(
    sys: &dyn Sys,
    a: &App,
    value: &Value,
    prev: Option<&Value>,
    found: Option<&str>,
) -> Option<String> {
    if let Some(v) = found {
        return Some(v.to_string());
    }
    if value[WHEN_OLDER].is_null() && value[WHEN_NEWER].is_null() {
        return None;
    }
    msi_updating_from(sys, a, prev)
        .map(|(v, _)| v)
        .or_else(|| by_hand::installed(sys, a, None).map(|c| c.version))
}

/// Why the version that is there stays as it is, in the words of the report.
pub(crate) fn stays(value: &Value, installed: &str, target: &str) -> Option<String> {
    if same_version(installed, target) {
        return None;
    }
    if version_older(target, installed) {
        return chosen(value, WHEN_NEWER, "keep")
            .then(|| format!("newer version {installed} stays (the policy has {target})"));
    }
    (by_people(value) && !asked(value)).then(|| {
        let from = match installed {
            "" => "the older version".to_string(),
            v => v.to_string(),
        };
        format!("{from} stays until someone updates it to {target} in the app store")
    })
}

/// The report for it: in order.
pub(crate) fn left(detail: String, rec: Value) -> Applied {
    let mut r = Applied::ok(false, Some(rec));
    r.detail = Some(detail);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_setting_without_a_choice_behaves_as_before() {
        let v = json!({"action": "install"});
        assert!(!by_people(&v) && !updates_itself(&v) && !goes_back(&v));
        assert_eq!(stays(&v, "1.0", "2.0"), None);
        assert_eq!(stays(&v, "3.0", "2.0"), None);
        assert!(!moves_by_itself(&v, "1.0", "2.0"));
    }

    #[test]
    fn an_older_version_waits_for_people_until_they_ask_or_it_is_urgent() {
        let mut v = json!({"action": "install", "when_older": "offer"});
        assert!(stays(&v, "1.0", "2.0")
            .unwrap()
            .contains("until someone updates it to 2.0"));
        assert_eq!(stays(&v, "2.0", "2.0"), None);
        v["mdm"] = json!({"requested": true});
        assert_eq!(stays(&v, "1.0", "2.0"), None);
        v["mdm"] = json!({"critical": true});
        assert!(!by_people(&v));
        assert_eq!(stays(&v, "1.0", "2.0"), None);
    }

    #[test]
    fn a_newer_version_stays_or_goes_back_as_chosen() {
        let keep = json!({"when_newer": "keep"});
        assert!(stays(&keep, "3.0", "2.0")
            .unwrap()
            .contains("newer version 3.0 stays"));
        assert!(!update_waiting(
            &keep,
            &json!({"installed_version": "3.0"}),
            "2.0"
        ));
        let back = json!({"when_newer": "restore"});
        assert_eq!(stays(&back, "3.0", "2.0"), None);
        assert!(moves_by_itself(&back, "3.0", "2.0"));
        assert!(!moves_by_itself(&back, "1.0", "2.0"));
        assert!(moves_by_itself(
            &json!({"when_older": "update"}),
            "1.0",
            "2.0"
        ));
    }
}
