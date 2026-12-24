// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Android management modes and the privacy of personal phones (docs/design/android-management-modes.md,
//! "Build spec: work profiles"; contract §31). The agent on a personal phone leaves these fields
//! out itself (`ManagementMode.stripInventory` in `android/core`); the server strips them again
//! for every device recorded as BYOD, so an older or modified agent can't add them.

use crate::api::InventoryReport;
use crate::compliance::{Check, Counts, Profile, Report, RuleOutcome};
use serde_json::Value;

pub const FULLY_MANAGED: &str = "fully_managed";
pub const BYOD: &str = "byod_work_profile";
pub const COPE: &str = "cope_work_profile";

/// Every management mode a device or a token may carry.
pub const MODES: [&str; 3] = [FULLY_MANAGED, BYOD, COPE];

/// Whether `mode` is a known management mode.
pub fn is_mode(mode: &str) -> bool {
    MODES.contains(&mode)
}

/// Whether a token made for `token_mode` may enroll a device reporting `device_mode` (contract
/// §31). A token without a mode takes any; a company-owned work profile token also takes a fully
/// managed device (Android 8-10 have no organization-owned work profile, so the agent falls back);
/// otherwise the modes must match. A request without a mode means fully managed.
pub fn token_allows(token_mode: Option<&str>, device_mode: Option<&str>) -> bool {
    let device = device_mode.unwrap_or(FULLY_MANAGED);
    match token_mode {
        None => true,
        Some(COPE) => device == COPE || device == FULLY_MANAGED,
        Some(t) => t == device,
    }
}

/// Whether a device in `mode` is a personal phone whose owner's privacy limits what is kept.
pub fn is_personal(mode: Option<&str>) -> bool {
    mode == Some(BYOD)
}

/// Hardware fields never kept for a personal phone.
const HARDWARE_FIELDS: [&str; 3] = ["serial", "imeis", "mac_addresses"];
/// Whole sections never kept for a personal phone: its networks, and what is plugged into it
/// (`usb`, docs/design/usb-device-control.md "Build spec: USB on Android"), and its games.
const SECTIONS: [&str; 3] = ["network", "usb", crate::games::SECTION];

/// Whether a compliance rule may read `fact` on a device in `mode`. On a personal phone only what
/// belongs to the work profile and what an employer needs to protect it: never the owner's own
/// choices (developer options, an unlocked bootloader). Java twin: `core/ComplianceFacts`.
pub fn fact_allowed(mode: Option<&str>, fact: &str) -> bool {
    !is_personal(mode) || !(fact.starts_with("boot.") || fact.starts_with("developer."))
}

/// What a phone says instead of a fact it may not read.
pub const FACT_NOT_READ: &str = "not read on a personal phone";

/// Take results a personal phone must not send out of a compliance report, whatever the agent did:
/// rules about facts it may not read, and rules `profile` (what its policy holds) doesn't have.
/// Returns whether it changed anything.
pub fn strip_compliance(
    mode: Option<&str>,
    profile: Option<&Profile>,
    report: &mut Report,
) -> bool {
    if !is_personal(mode) {
        return false;
    }
    let mut touched = false;
    for r in &mut report.results {
        let allowed = profile
            .and_then(|p| p.rules.iter().find(|x| x.id == r.rule_id))
            .is_some_and(|x| match &x.check {
                Check::Android { fact, .. } => fact_allowed(mode, fact),
                _ => true,
            });
        let clean = r.outcome == RuleOutcome::Unsupported && r.actual.is_none();
        if !allowed && !clean {
            r.outcome = RuleOutcome::Unsupported;
            r.actual = None;
            r.detail = Some(FACT_NOT_READ.into());
            touched = true;
        }
    }
    if touched {
        report.counts = Counts::of(&report.results);
        (report.score, report.state) = report.counts.summary();
    }
    touched
}

/// Remove what identifies a personal phone's hardware or networks from an inventory report.
/// Returns the names of the sections it removed or changed (empty for other modes).
pub fn strip_inventory(mode: Option<&str>, report: &mut InventoryReport) -> Vec<String> {
    let mut touched = Vec::new();
    if !is_personal(mode) {
        return touched;
    }
    for s in SECTIONS {
        if report.sections.remove(s).is_some() {
            touched.push(s.to_string());
        }
    }
    // Roaming says the person is abroad (contract §45.4): only what waits is kept.
    if let Some(Value::Object(d)) = report.sections.get_mut(crate::downloads::SECTION) {
        if d.remove("network").is_some() {
            touched.push(crate::downloads::SECTION.to_string());
        }
    }
    if let Some(Value::Object(hw)) = report.sections.get_mut("hardware") {
        let before = hw.len();
        for f in HARDWARE_FIELDS {
            hw.remove(f);
        }
        if hw.len() != before {
            touched.push("hardware".into());
        }
    }
    touched
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report() -> InventoryReport {
        serde_json::from_value(json!({"sections": {
            "hardware": {"model": "Pixel 9", "serial": "XYZ", "imeis": ["358240051111110"]},
            "network": {"interfaces": [{"name": "wlan0", "addresses": ["192.168.1.20"]}]},
            "apps": [{"app_key": "com.example.work"}],
            "usb": {"connected_to_computer": true, "devices": [{"vendor_id": "0781", "product_id": "5583"}]},
            "downloads": {"network": {"roaming": true, "metered": true}, "held": [{"kind": "app", "id": "com.example.work"}]}
        }}))
        .unwrap()
    }

    #[test]
    fn personal_phones_keep_no_hardware_ids_or_networks() {
        let mut r = report();
        let t = strip_inventory(Some(BYOD), &mut r);
        assert_eq!(t, vec!["network", "usb", "downloads", "hardware"]);
        assert!(!r.sections.contains_key("usb"));
        assert!(!r.sections.contains_key("network"));
        assert_eq!(
            r.sections["downloads"],
            json!({"held": [{"kind": "app", "id": "com.example.work"}]})
        );
        assert_eq!(r.sections["hardware"], json!({"model": "Pixel 9"}));
        assert!(r.sections.contains_key("apps"));
        // Already clean: nothing to do.
        assert!(strip_inventory(Some(BYOD), &mut r).is_empty());
    }

    #[test]
    fn company_phones_and_other_modes_are_unchanged() {
        for m in [None, Some(FULLY_MANAGED), Some(COPE), Some("future_mode")] {
            let mut r = report();
            assert!(strip_inventory(m, &mut r).is_empty());
            assert_eq!(r.sections.len(), 5);
        }
        assert!(is_mode(COPE) && !is_mode("work"));
    }

    #[test]
    fn tokens_enroll_only_their_mode() {
        assert!(token_allows(None, Some(BYOD)));
        assert!(token_allows(None, None));
        assert!(token_allows(Some(BYOD), Some(BYOD)));
        assert!(!token_allows(Some(BYOD), Some(FULLY_MANAGED)));
        assert!(!token_allows(Some(BYOD), None));
        assert!(!token_allows(Some(FULLY_MANAGED), Some(BYOD)));
        assert!(token_allows(Some(FULLY_MANAGED), None));
        assert!(token_allows(Some(COPE), Some(COPE)));
        assert!(token_allows(Some(COPE), Some(FULLY_MANAGED)));
        assert!(!token_allows(Some(COPE), Some(BYOD)));
    }
}
