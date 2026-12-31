// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device side of compliance profiles: `POST /device/v1/compliance/results` (PLAN.md,
//! Compliance configuration; docs/contracts/v1.md §20).
//!
//! The agent evaluates its profiles itself and sends the full result per compliance setting.
//! The server keeps the latest per device and setting, and the per-rule history only when the
//! results changed. Result rows are device data, not audit entries.

use crate::{ingest, AppState, AuthedDevice};
use axum::{extract::State, Json};
use mdm_core::android_privacy;
use mdm_core::compliance::setting::{
    is_profile_setting, trim_report, ComplianceSetting, ResultsRequest, ResultsResponse, MAX_RULES,
};
use mdm_core::compliance::ProfileState;
use mdm_db::devices;
use mdm_http::{ApiError, ApiResult};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

fn bad(m: &str) -> ApiError {
    ApiError::BadRequest(m.into())
}

/// Largest body for this endpoint (5000 rules with long values).
pub const MAX_BODY: usize = 8 << 20;

pub async fn results(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(mut r): Json<ResultsRequest>,
) -> ApiResult<Json<ResultsResponse>> {
    let ok_text = |s: &str, max: usize| {
        !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
    };
    if !ok_text(&r.setting_id, 128) {
        return Err(bad("`setting_id` must be 1-128 characters"));
    }
    if !ok_text(&r.report.profile_id, 200) {
        return Err(bad("`report.profile_id` must be 1-200 characters"));
    }
    if r.report.results.len() > MAX_RULES {
        return Err(bad("at most 5000 rule results"));
    }
    if r.report.results.iter().any(|x| !ok_text(&x.rule_id, 300)) {
        return Err(bad("every `rule_id` must be 1-300 characters"));
    }
    if i64::try_from(r.report.profile_version).is_err() {
        return Err(bad("`report.profile_version` is out of range"));
    }
    trim_report(&mut r.report);
    strip_personal(&st, &dev, &mut r).await?;
    r.test_only = r.report.state == ProfileState::NonCompliant
        && crate::audit_only::of_device(&st, &dev)
            .await?
            .contains(&r.setting_id);
    let kind = mdm_db::ingest::Kind::ComplianceResults;
    if let ingest::Admit::Now(mut tx) =
        ingest::admit(&st, &dev, kind, Some(&r.setting_id), &r, false).await?
    {
        apply_results(&mut tx, dev.tenant_id, dev.id, &r).await?;
        tx.commit().await?;
    }
    Ok(Json(ResultsResponse { accepted: true }))
}

/// A personal phone's results keep only what its policy may ask there (contract §55.4).
async fn strip_personal(
    st: &AppState,
    dev: &devices::DeviceIdentity,
    r: &mut ResultsRequest,
) -> ApiResult<()> {
    let mode = {
        let mut conn = st.pool.acquire().await?;
        devices::management_mode(&mut conn, dev.id).await?
    };
    if !android_privacy::is_personal(mode.as_deref()) {
        return Ok(());
    }
    let device = devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let profile = crate::user_signin::merged_settings(st, dev.tenant_id, &device)
        .await?
        .into_iter()
        .find(|s| is_profile_setting(&s.setting_type) && s.id == r.setting_id)
        .and_then(|s| serde_json::from_value::<ComplianceSetting>(s.value).ok())
        .map(|s| s.profile);
    if android_privacy::strip_compliance(mode.as_deref(), profile.as_ref(), &mut r.report) {
        tracing::warn!(device = %dev.id, "personal phone sent compliance results it must not");
    }
    Ok(())
}

/// Store checked and trimmed results.
pub async fn apply_results(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    r: &ResultsRequest,
) -> ApiResult<()> {
    // The per-rule results without the time, so an unchanged daily run writes no history.
    let mut h = Sha256::new();
    h.update(
        serde_json::to_vec(&(
            &r.report.profile_id,
            r.report.profile_version,
            &r.report.results,
        ))
        .map_err(|e| ApiError::Internal(e.into()))?,
    );
    let digest = hex::encode(h.finalize());
    mdm_db::compliance::store_report(
        conn,
        tenant_id,
        device_id,
        &r.setting_id,
        &r.report,
        &digest,
        r.test_only,
    )
    .await?;
    Ok(())
}
