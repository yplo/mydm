// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Letting a device back into its record after its certificate ended longer ago than the recovery
//! path renews by itself (docs/design/expired-certificates-and-reconnecting.md "Build spec:
//! letting a device back into its record"; security path): `/api/v1/devices/{id}/reconnect`.
//! Reading needs `device.view`, letting in and taking back `device.reconnect`. The device still
//! proves that it holds its old certificate's key; this only says that it may come back.

use crate::{rbac, AppState};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use mdm_db::reconnect::{self as db, Reconnect};
use mdm_db::{audit, devices};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

/// How long a device has to come back once it may.
pub const ALLOWED_DAYS: i32 = 7;

/// Whether a device asks to come back, and whether it may.
#[derive(Serialize)]
pub struct ReconnectAnswer {
    /// `none`: the device hasn't asked; `waiting`: it asked and was refused; `allowed`: its next
    /// try gets a new certificate.
    pub state: &'static str,
    #[serde(flatten)]
    pub request: Option<Reconnect>,
}

/// The device may come back until then, once.
#[derive(Serialize)]
pub struct ReconnectAllowed {
    pub allowed_until: DateTime<Utc>,
}

async fn device(st: &AppState, id: Uuid) -> ApiResult<devices::Device> {
    devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

/// Whether a device whose certificate ended asks to come back.
pub async fn get(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ReconnectAnswer>> {
    device(&st, id).await?;
    let request = db::get(&st.pool, st.tenant_id, id).await?;
    let state = match &request {
        None => "none",
        Some(r) if r.allowed_until.is_some_and(|t| t > Utc::now()) => "allowed",
        Some(_) => "waiting",
    };
    Ok(Json(ReconnectAnswer { state, request }))
}

/// Let a device back into its record: its next try within 7 days gets a new certificate, once.
pub async fn allow(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ReconnectAllowed>> {
    if device(&st, id).await?.status == "retired" {
        return Err(ApiError::Conflict(
            "device is retired: enroll it as a new device".into(),
        ));
    }
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    let until = db::allow(&mut tx, st.tenant_id, id, &actor, ALLOWED_DAYS)
        .await?
        .ok_or_else(|| ApiError::Conflict("this device hasn't asked to come back".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "device.reconnect_allowed",
        &format!("device:{id}"),
        json!({"until": until}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(ReconnectAllowed {
        allowed_until: until,
    }))
}

/// Take the permission back before the device used it.
pub async fn withdraw(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    device(&st, id).await?;
    let mut tx = st.pool.begin().await?;
    if !db::withdraw(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::Conflict(
            "this device has no unused permission to come back".into(),
        ));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "device.reconnect_withdrawn",
        &format!("device:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
