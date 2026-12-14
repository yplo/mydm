// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `POST /device/v1/ransomware/incidents` (docs/contracts/v1.md §47.2): programs a device stopped
//! or reported, stored once per ID. Never turned away while the server is busy: an admin is
//! waiting for these.

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use mdm_core::ransomware::{check_request, IncidentsRequest, IncidentsResponse};
use mdm_db::{audit, ransomware};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;

pub async fn report(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(req): Json<IncidentsRequest>,
) -> ApiResult<Json<IncidentsResponse>> {
    check_request(&req, chrono::Utc::now()).map_err(ApiError::BadRequest)?;
    let mut tx = st.pool.begin().await?;
    let mut accepted = 0;
    for i in &req.incidents {
        if !ransomware::insert(&mut tx, dev.tenant_id, dev.id, i).await? {
            continue;
        }
        accepted += 1;
        // Without file names: they can be personal and have their own permission.
        audit::append(
            &mut tx,
            dev.tenant_id,
            &format!("device:{}", dev.id),
            "ransomware.detected",
            &format!("device:{}", dev.id),
            json!({
                "incident_id": i.id,
                "verdict": i.verdict,
                "action": i.action,
                "blocked": i.blocked,
                "isolated": i.isolated,
                "files": i.files,
                "program_sha256": i.program.sha256,
            }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(IncidentsResponse { accepted }))
}
