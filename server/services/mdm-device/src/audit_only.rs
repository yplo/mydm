// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance profiles in audit mode never make a device non-compliant (owner, 31 Dec 2026: "test
//! and report mode should not cause non-compliance.. only enforce mode should lead to
//! non-compliance"). Agents from the next release report such a profile `compliant` with the detail
//! `test only: …`; for older agents, which still report `failed`, the server does the same before the
//! report is stored ([`soften`], before `ingest::admit`). The rules' results stay on the Compliance
//! page, marked test only; results of profiles the device no longer has go away ([`settle`]).

use crate::AppState;
use chrono::{DateTime, Utc};
use mdm_core::api::ComplianceReport;
use mdm_core::compliance::setting::{AUDIT_PREFIX, NOT_HERE_PREFIX};
use mdm_core::policy::{Setting, SettingState};
use mdm_db::devices::DeviceIdentity;
use mdm_http::ApiResult;
use sqlx::PgConnection;
use std::collections::BTreeSet;
use uuid::Uuid;

const TYPES: &[&str] = &["desktop.compliance_profile", "android.compliance_profile"];

/// The ids of the compliance profiles that run in audit mode (the default) in these settings.
pub fn audit_ids(settings: &[Setting]) -> BTreeSet<String> {
    settings
        .iter()
        .filter(|s| TYPES.contains(&s.type_name()))
        .filter(|s| s.value["mode"].as_str().unwrap_or("audit") != "enforce")
        .map(|s| s.id.clone())
        .collect()
}

/// [`audit_ids`] of the policy a device should hold.
pub(crate) async fn of_device(st: &AppState, dev: &DeviceIdentity) -> ApiResult<BTreeSet<String>> {
    let Some(device) = mdm_db::devices::get(&st.pool, dev.tenant_id, dev.id).await? else {
        return Ok(BTreeSet::new());
    };
    let merged = crate::install_plans::merged_for_device(st, dev.tenant_id, &device).await?;
    Ok(audit_ids(&merged.settings))
}

/// Brings the device's stored results in line with its report (`mdm_db::compliance::settle`). A
/// report without settings (an offline unenroll) says nothing about them.
pub(crate) async fn settle(
    conn: &mut PgConnection,
    device_id: Uuid,
    r: &ComplianceReport,
    received_at: DateTime<Utc>,
) -> ApiResult<()> {
    if r.settings.is_empty() {
        return Ok(());
    }
    let (mut listed, mut test_only) = (vec![], vec![]);
    for s in &r.settings {
        let detail = s.detail.as_deref().unwrap_or_default();
        if !is_profile(&s.setting_type) || detail.starts_with(NOT_HERE_PREFIX) {
            continue;
        }
        listed.push(s.id.as_str());
        if detail.starts_with(AUDIT_PREFIX) {
            test_only.push(s.id.as_str());
        }
    }
    mdm_db::compliance::settle(conn, device_id, &listed, &test_only, received_at).await?;
    Ok(())
}

/// Whether a report is about a compliance profile, whatever its major.
pub(crate) fn is_profile(setting_type: &str) -> bool {
    TYPES.contains(&setting_type.split('@').next().unwrap_or_default())
}

/// Reports of those profiles that say `failed` become `compliant`, their detail marked test only.
pub fn soften(report: &mut ComplianceReport, audit: &BTreeSet<String>) -> usize {
    let mut n = 0;
    for s in report.settings.iter_mut() {
        if s.state == SettingState::Failed && is_profile(&s.setting_type) && audit.contains(&s.id) {
            s.state = SettingState::Compliant;
            let d = s.detail.take().unwrap_or_default();
            s.detail = Some(if d.starts_with(AUDIT_PREFIX) {
                d
            } else {
                format!("{AUDIT_PREFIX}{d}")
            });
            n += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn set(mode: Option<&str>, id: &str) -> Setting {
        let mut v = json!({"profile": {"id": "p", "version": 1, "name": "P", "rules": []}});
        if let Some(m) = mode {
            v["mode"] = json!(m);
        }
        serde_json::from_value(
            json!({"type": "desktop.compliance_profile@1", "id": id, "value": v}),
        )
        .unwrap()
    }

    #[test]
    fn only_enforce_mode_fails_a_device() {
        let ids = audit_ids(&[
            set(None, "a"),
            set(Some("audit"), "b"),
            set(Some("enforce"), "c"),
        ]);
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), ["a", "b"]);
        let mut r: ComplianceReport = serde_json::from_value(json!({"settings": [
            {"type": "desktop.compliance_profile@1", "id": "a", "state": "failed", "detail": "score 12%, 368 rules failing"},
            {"type": "desktop.compliance_profile@1", "id": "c", "state": "failed", "detail": "score 50%"},
            {"type": "desktop.password@1", "id": "a", "state": "failed"}
        ]}))
        .unwrap();
        let audit = audit_ids(&[set(None, "a"), set(Some("enforce"), "c")]);
        assert_eq!(soften(&mut r, &audit), 1);
        assert_eq!(r.settings[0].state, SettingState::Compliant);
        assert_eq!(
            r.settings[0].detail.as_deref(),
            Some("test only: score 12%, 368 rules failing")
        );
        assert_eq!(r.settings[1].state, SettingState::Failed);
        assert_eq!(r.settings[2].state, SettingState::Failed);
        // A newer agent's report is left as it came.
        let mut again = r.clone();
        assert_eq!(soften(&mut again, &audit), 0);
    }
}
