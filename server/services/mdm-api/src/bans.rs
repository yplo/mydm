// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Banned client addresses (PLAN.md, "Quiet answers to unrecognised traffic"): the list on the
//! Settings page and unbanning. Bans are made by `mdm_http::guard::shield`.

use crate::answers::Items;
use crate::{rbac, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use mdm_db::{audit, bans};
use mdm_http::{page_limit, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::IpAddr;

#[derive(Deserialize)]
pub struct ListQuery {
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct BanView {
    #[serde(flatten)]
    ban: bans::Ban,
    /// The ban is in force now.
    banned: bool,
}

/// `GET /api/v1/blocked-addresses`: banned addresses first, then those with strikes on record.
/// `banned` says whether the ban is in force now.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Items<BanView>>> {
    let now = chrono::Utc::now();
    let rows = bans::list(&st.pool, page_limit(q.limit)).await?;
    let items = rows
        .into_iter()
        .map(|b| BanView {
            banned: b.banned_until.is_some_and(|u| u > now),
            ban: b,
        })
        .collect();
    Ok(Json(Items { items }))
}

/// `DELETE /api/v1/blocked-addresses/{address}`: lift the ban and forget the strikes. IPv6
/// addresses are banned per /64; any address inside it lifts that ban.
pub async fn lift(
    State(st): State<AppState>,
    Path(address): Path<String>,
) -> ApiResult<StatusCode> {
    let ip: IpAddr = address
        .trim()
        .parse()
        .map_err(|_| ApiError::BadRequest("`address` must be an IP address".into()))?;
    let key = bans::address_key(ip).to_string();
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !bans::lift(&mut tx, &key, &actor).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "address.unbanned",
        &format!("address:{key}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    st.shield.lifted(ip);
    Ok(StatusCode::NO_CONTENT)
}
