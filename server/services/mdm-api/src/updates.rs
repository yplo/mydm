// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows update deferral at publish (docs/contracts/v1.md §17): every approved update in a
//! `windows.updates@1` install list gets `approved_at`, kept from the policy's previous version
//! when the same update was approved there, so republishing never restarts a deferral.

use crate::AppState;
use chrono::{SecondsFormat, Utc};
use mdm_core::envelope::{parse_payload, Envelope};
use mdm_core::policy::{PolicyVersion, Setting};
use mdm_db::policies;
use mdm_http::{ApiError, ApiResult};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

pub const SETTING_TYPE: &str = "windows.updates@1";

pub async fn stamp_approvals(
    st: &AppState,
    policy_id: Uuid,
    settings: &mut [Setting],
) -> ApiResult<()> {
    if !settings.iter().any(|s| s.setting_type == SETTING_TYPE) {
        return Ok(());
    }
    // (setting id, update id) → approved_at from the latest published version.
    let mut before: BTreeMap<(String, String), Value> = BTreeMap::new();
    if let Some(row) = policies::versions(&st.pool, st.tenant_id, policy_id)
        .await?
        .into_iter()
        .next()
    {
        let env: Envelope =
            serde_json::from_value(row.envelope).map_err(|e| ApiError::Internal(e.into()))?;
        let payload: PolicyVersion = parse_payload(
            &env.payload_bytes()
                .map_err(|e| ApiError::Internal(e.into()))?,
        )
        .map_err(|e| ApiError::Internal(e.into()))?;
        for s in payload
            .settings
            .iter()
            .filter(|s| s.setting_type == SETTING_TYPE)
        {
            for i in s.value["install"].as_array().into_iter().flatten() {
                if let (Some(u), Some(at)) = (i["update_id"].as_str(), i.get("approved_at")) {
                    before.insert((s.id.clone(), u.to_ascii_lowercase()), at.clone());
                }
            }
        }
    }
    let now = json!(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
    stamp(settings, &before, &now);
    Ok(())
}

pub fn stamp(settings: &mut [Setting], before: &BTreeMap<(String, String), Value>, now: &Value) {
    for s in settings
        .iter_mut()
        .filter(|s| s.setting_type == SETTING_TYPE)
    {
        let sid = s.id.clone();
        for i in s
            .value
            .get_mut("install")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            let Some(u) = i["update_id"].as_str().map(str::to_ascii_lowercase) else {
                continue;
            };
            let at = before
                .get(&(sid.clone(), u))
                .cloned()
                .unwrap_or_else(|| now.clone());
            if let Some(o) = i.as_object_mut() {
                o.insert("approved_at".into(), at);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_earlier_approvals_and_stamps_new_ones() {
        let mut settings: Vec<Setting> = serde_json::from_value(json!([{
            "type": SETTING_TYPE, "id": "default", "scope": "device",
            "value": {"mdm": {"sha256": "c"}, "install": [
                {"update_id": "AAAA", "approved_at": "1999-01-01T00:00:00Z", "files": []},
                {"update_id": "bbbb", "files": []}]}}]))
        .unwrap();
        let before = BTreeMap::from([(
            ("default".to_string(), "aaaa".to_string()),
            json!("2026-11-01T00:00:00Z"),
        )]);
        stamp(&mut settings, &before, &json!("2026-11-28T10:00:00Z"));
        let i = &settings[0].value["install"];
        assert_eq!(
            i[0]["approved_at"], "2026-11-01T00:00:00Z",
            "kept, not the sent one"
        );
        assert_eq!(i[1]["approved_at"], "2026-11-28T10:00:00Z");
    }
}
