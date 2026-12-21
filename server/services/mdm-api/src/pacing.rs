// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Download pacing per device group: `GET` and `PUT /api/v1/device-groups/{id}/pacing`
//! (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec:
//! download pacing per group"). `mdm-device` reads the number at each download.

use crate::{rbac, AppState};
use axum::extract::{Path, State};
use axum::Json;
use mdm_db::{audit, pacing as db};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

#[derive(Serialize)]
pub struct GroupPacing {
    /// This group's own number (0: no limit); `null`: it follows the server setting.
    downloads_at_once: Option<i32>,
    /// The server setting for every group (`content.group_downloads_at_once`; 0: no limit).
    default_downloads_at_once: i64,
}

#[derive(Deserialize)]
pub struct PacingBody {
    /// 0 to 10000 (0: no limit); `null` removes the group's own number.
    downloads_at_once: Option<i32>,
}

async fn view(st: &AppState, group: Uuid) -> ApiResult<Json<GroupPacing>> {
    Ok(Json(GroupPacing {
        downloads_at_once: db::group(&st.pool, st.tenant_id, group).await?,
        default_downloads_at_once: st
            .settings
            .get(&st.pool, st.tenant_id)
            .await?
            .int("content.group_downloads_at_once"),
    }))
}

/// How many package downloads of this group run at once.
pub async fn get_group(
    State(st): State<AppState>,
    Path(group): Path<Uuid>,
) -> ApiResult<Json<GroupPacing>> {
    let mut conn = st.pool.acquire().await?;
    if !mdm_db::groups::exists(&mut conn, st.tenant_id, group).await? {
        return Err(ApiError::NotFound);
    }
    drop(conn);
    view(&st, group).await
}

/// Set or remove the group's own number. Running downloads finish either way.
pub async fn put_group(
    State(st): State<AppState>,
    Path(group): Path<Uuid>,
    Json(b): Json<PacingBody>,
) -> ApiResult<Json<GroupPacing>> {
    if b.downloads_at_once
        .is_some_and(|n| !(0..=10_000).contains(&n))
    {
        return Err(ApiError::BadRequest(
            "`downloads_at_once` must be 0-10000".into(),
        ));
    }
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !mdm_db::groups::exists(&mut tx, st.tenant_id, group).await? {
        return Err(ApiError::NotFound);
    }
    db::set(&mut tx, st.tenant_id, group, b.downloads_at_once, &actor).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "group.pacing",
        &format!("device_group:{group}"),
        json!({"downloads_at_once": b.downloads_at_once}),
    )
    .await?;
    tx.commit().await?;
    view(&st, group).await
}
