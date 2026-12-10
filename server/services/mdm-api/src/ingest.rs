// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ingest queue in the console
//! (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: ingest
//! queue"): how many device reports wait to be applied, the ones that could not be applied, and
//! Retry. The queue itself is worked off by `mdm-device`.

use crate::{rbac, AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use mdm_db::{audit, ingest};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::json;

/// Failed entries listed at most.
const LIST: i64 = 100;

/// Answer of `GET /api/v1/ingest`.
#[derive(Serialize)]
pub struct IngestView {
    /// `ingest.max_waiting`; 0 = reports are never queued.
    max_waiting: i64,
    #[serde(flatten)]
    totals: ingest::Totals,
    /// The newest 100 entries given up after the fifth error.
    failed_items: Vec<ingest::Failed>,
}

/// `GET /api/v1/ingest`: device reports waiting to be applied, and those that failed. A scoped
/// admin sees their device groups.
pub async fn get(State(st): State<AppState>) -> ApiResult<Json<IngestView>> {
    let groups = rbac::scope();
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    Ok(Json(IngestView {
        max_waiting: values.int("ingest.max_waiting"),
        totals: ingest::totals(&st.pool, st.tenant_id, groups.as_deref()).await?,
        failed_items: ingest::list_failed(&st.pool, st.tenant_id, groups.as_deref(), LIST).await?,
    }))
}

/// `POST /api/v1/ingest/{id}/retry`: put a failed entry back in the queue.
pub async fn retry(State(st): State<AppState>, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    let groups = rbac::scope();
    let mut tx = st.pool.begin().await?;
    let (device, kind) = ingest::retry(&mut tx, st.tenant_id, id, groups.as_deref())
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "ingest.retry",
        &format!("device:{device}"),
        json!({"entry": id, "kind": kind}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
