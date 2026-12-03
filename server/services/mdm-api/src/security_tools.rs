// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Security tools across the fleet (PLAN.md, Device inventory and change history: security
//! tools): which anti-malware, EDR, SIEM, vulnerability and NAC agents run where, and whose
//! signatures are stale. Read-only views over the `security_tools` inventory section.
//!
//! Devices whose agent doesn't report the section are shown as "not reporting", never as
//! unprotected (owner rule, AGENTS.md rule 5).

use crate::AppState;
use axum::{
    extract::{Query, State},
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::security_tools::{catalog, Category, DEFAULT_STALE_DAYS};
use mdm_core::Platform;
use mdm_db::security_tools as db;
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct ToolsQuery {
    #[serde(default)]
    platform: Option<Platform>,
    /// Signatures older than this many days count as stale (default 7).
    #[serde(default)]
    stale_days: Option<i64>,
    #[serde(default)]
    product_key: Option<String>,
    #[serde(default)]
    category: Option<String>,
}

impl ToolsQuery {
    fn stale_days(&self) -> i64 {
        self.stale_days.unwrap_or(DEFAULT_STALE_DAYS).clamp(1, 365)
    }
}

fn caller_groups() -> Option<Vec<Uuid>> {
    crate::rbac::PRINCIPAL
        .try_with(|p| p.device_groups.clone())
        .ok()
        .flatten()
}

#[derive(Serialize)]
pub struct CatalogEntry {
    key: String,
    name: String,
    vendor: Option<String>,
    categories: Vec<String>,
}

#[derive(Serialize)]
pub struct Overview {
    stale_days: i64,
    coverage: Vec<db::Coverage>,
    products: Vec<db::FleetSecurityTool>,
    /// Products the agents look for, so the console can say what "none found" covers.
    catalog: Vec<CatalogEntry>,
}

/// `GET /api/v1/security-tools`: coverage per platform and every product found on the fleet.
pub async fn overview(
    State(st): State<AppState>,
    Query(q): Query<ToolsQuery>,
) -> ApiResult<Json<Overview>> {
    let stale_days = q.stale_days();
    let cut = Utc::now() - Duration::days(stale_days);
    let groups = caller_groups();
    let coverage = db::coverage(&st.pool, st.tenant_id, groups.as_deref(), cut).await?;
    let products = db::fleet(
        &st.pool,
        st.tenant_id,
        groups.as_deref(),
        q.platform.map(Platform::as_str),
        cut,
    )
    .await?;
    Ok(Json(Overview {
        stale_days,
        coverage,
        products,
        catalog: catalog()
            .products
            .iter()
            .map(|p| CatalogEntry {
                key: p.key.clone(),
                name: p.name.clone(),
                vendor: p.vendor.clone(),
                categories: p.categories.clone(),
            })
            .collect(),
    }))
}

/// `GET /api/v1/security-tools/devices?product_key=…`: devices that have one product.
pub async fn devices(
    State(st): State<AppState>,
    Query(q): Query<ToolsQuery>,
) -> ApiResult<Json<Vec<db::DeviceTool>>> {
    let key = q
        .product_key
        .clone()
        .ok_or_else(|| ApiError::BadRequest("`product_key` is required".into()))?;
    check_len("product_key", Some(&key), 200)?;
    let cut = Utc::now() - Duration::days(q.stale_days());
    let groups = caller_groups();
    Ok(Json(
        db::devices_with(&st.pool, st.tenant_id, groups.as_deref(), &key, cut).await?,
    ))
}

/// `GET /api/v1/security-tools/gaps?category=antimalware`: devices that report security tools
/// but run no active product of that category.
pub async fn gaps(
    State(st): State<AppState>,
    Query(q): Query<ToolsQuery>,
) -> ApiResult<Json<Vec<db::GapDevice>>> {
    let cat = q.category.as_deref().unwrap_or("antimalware");
    let c = Category::parse(cat);
    if c == Category::Unknown {
        return Err(ApiError::BadRequest(format!(
            "`category` must be one of {}",
            Category::ALL
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let groups = caller_groups();
    Ok(Json(
        db::gaps(&st.pool, st.tenant_id, groups.as_deref(), c.as_str()).await?,
    ))
}
