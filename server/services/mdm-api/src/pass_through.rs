// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Pass-through downloads in the admin API (PLAN.md, "Pass-through downloads (proxy instead of
//! storing)"): whether pass-through is in effect and why, how much lives upstream, the items whose
//! upstream changed or failed, and Store (keep a copy again). Staging carries Store out.

use crate::{rbac, AppState};
use axum::{
    extract::{Path, State},
    Json,
};
use mdm_db::pass_through as db;
use mdm_http::{ApiError, ApiResult};
use serde_json::{json, Value};

/// `GET /api/v1/content/pass-through`
pub async fn status(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let setting = v.str("content.pass_through");
    let state = db::state(&st.pool, st.tenant_id).await?;
    let summary = db::summary(&st.pool, st.tenant_id).await?;
    Ok(Json(json!({
        "setting": setting,
        "auto_below_gb": v.int("content.pass_through_auto_below_gb"),
        "cache_gb": v.int("content.pass_through_cache_gb"),
        "auto_on": state.auto_on,
        "free_gb": state.free_gb,
        "changed_at": state.changed_at,
        "active": db::active(&setting, state.auto_on),
        "upstream": summary.upstream,
        "upstream_bytes": summary.upstream_bytes,
        "problems": summary.problems,
    })))
}

/// `POST /api/v1/content/{sha256}/store`: keep a copy of an upstream item again.
pub async fn store(
    State(st): State<AppState>,
    Path(sha256): Path<String>,
) -> ApiResult<Json<Value>> {
    if !mdm_content::is_sha256(&sha256) {
        return Err(ApiError::NotFound);
    }
    let mut tx = st.pool.begin().await?;
    if !db::request_store(&mut tx, st.tenant_id, &sha256).await? {
        return Err(ApiError::NotFound);
    }
    mdm_db::audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "content.store_requested",
        &format!("content:{sha256}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    // Staging stores it in its next round.
    Ok(Json(json!({"requested": true})))
}
