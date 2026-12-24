// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `POST /device/v1/network-reports` (docs/design/network-troubleshooter.md): what the network
//! troubleshooter found and relaxed while the device couldn't reach MyDM. Stored once per start
//! time; every relaxation is audited as `device.network_relaxed` with its step and settings.
//! Deferrable (`busy::deferrable`): nobody waits on it. Older agents never call it.

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use mdm_core::netcheck::{Reports, MAX_REPORTS};
use mdm_db::{audit, network_reports};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::json;

#[derive(Serialize)]
pub struct Accepted {
    accepted: usize,
}

/// Longest detail text kept per check or step.
const MAX_DETAIL: usize = 1000;

pub async fn report(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(req): Json<Reports>,
) -> ApiResult<Json<Accepted>> {
    if req.reports.len() > MAX_REPORTS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_REPORTS} reports at once"
        )));
    }
    for r in &req.reports {
        if r.checks.len() > 32 || r.steps.len() > 16 {
            return Err(ApiError::BadRequest("too many checks or steps".into()));
        }
        let long = r.checks.iter().any(|c| c.detail.len() > MAX_DETAIL)
            || r.steps.iter().any(|s| {
                s.detail.as_ref().is_some_and(|d| d.len() > MAX_DETAIL) || s.settings.len() > 500
            });
        if long {
            return Err(ApiError::BadRequest(
                "a detail or setting list is too long".into(),
            ));
        }
    }
    let mut tx = st.pool.begin().await?;
    let mut accepted = 0;
    for r in &req.reports {
        if !network_reports::insert(&mut tx, dev.tenant_id, dev.id, r).await? {
            continue;
        }
        accepted += 1;
        for s in r.steps.iter().filter(|s| s.ran && !s.settings.is_empty()) {
            audit::append(
                &mut tx,
                dev.tenant_id,
                &format!("device:{}", dev.id),
                "device.network_relaxed",
                &format!("device:{}", dev.id),
                json!({"step": s.step, "settings": s.settings, "reached": s.reached, "trigger": r.trigger, "started_at": r.started_at}),
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(Json(Accepted { accepted }))
}
