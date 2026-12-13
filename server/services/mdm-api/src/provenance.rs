// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The way of an app onto a device, for the console (docs/design/app-provenance-tracing.md, "The
//! chain in the console"): feed, catalog app, policy version, installer, install, programs.
//!
//! The device reports its end (inventory section `app_provenance`: policy version, package hash,
//! programs written); the server adds what it knows about those. What a device names is only ever
//! looked up in its own tenant, and a policy version or package the server doesn't have stays a
//! step without details. Devices whose agent reports no trace show what the app list says
//! (`traced: false`). Account names are left out for callers who may not see device users.

use crate::rbac::{grants, scope};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use mdm_core::provenance::{Channel, PolicySource, Trace, SECTION};
use mdm_http::{page_limit, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use std::collections::BTreeSet;
use uuid::Uuid;

/// The feed version the installed package came from.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct FeedStep {
    #[serde(skip)]
    app_id: Uuid,
    #[serde(skip)]
    sha256: String,
    pub feed_id: Uuid,
    pub feed_name: String,
    pub package_id: String,
    pub version: String,
    pub approved_by: Option<String>,
    pub approved_at: Option<DateTime<Utc>>,
}

/// The catalog app.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct AppStep {
    pub id: Uuid,
    pub name: String,
}

/// The policy version that had the app installed.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct PolicyStep {
    pub id: Uuid,
    pub name: String,
    pub version: i64,
    pub published_by: String,
    pub published_at: DateTime<Utc>,
    pub deleted: bool,
}

/// The package in the content store.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct PackageStep {
    pub sha256: String,
    pub filename: Option<String>,
    pub size: i64,
}

/// One app on one device with every step that is known.
#[derive(Debug, Clone, Serialize)]
pub struct Chain {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    /// False: the device's agent reports no trace, so only the app list is known.
    pub traced: bool,
    pub feed: Option<FeedStep>,
    pub app: Option<AppStep>,
    pub policy: Option<PolicyStep>,
    pub package: Option<PackageStep>,
    pub trace: Trace,
}

#[derive(Debug, Serialize)]
pub struct Chains {
    pub items: Vec<Chain>,
    /// More devices have the app than are listed.
    pub more: bool,
}

/// One installed app: the device, and the device's trace or what its app list says.
#[derive(FromRow)]
struct Row {
    device_id: Uuid,
    hostname: Option<String>,
    trace: Option<Value>,
    app_key: Option<String>,
    name: Option<String>,
    version: Option<String>,
    catalog_app_id: Option<Uuid>,
}

/// The package MyDM installed; after another program updated the app, the one before that.
fn package(t: &Trace) -> Option<&String> {
    t.catalog_app()?;
    match &t.first {
        Some(f) => f.sha256.as_ref(),
        None => t.installer.as_ref()?.sha256.as_ref(),
    }
}

/// The policy version it did so for.
fn policy(t: &Trace) -> Option<&PolicySource> {
    match &t.first {
        Some(f) => f.policy.as_ref(),
        None => t.policy.as_ref(),
    }
}

async fn build(st: &AppState, rows: Vec<Row>) -> ApiResult<Vec<Chain>> {
    let mut items: Vec<Chain> = rows
        .into_iter()
        .map(|r| {
            let trace = r
                .trace
                .and_then(|t| serde_json::from_value::<Trace>(t).ok());
            let traced = trace.is_some();
            let mut trace = trace.unwrap_or_else(|| Trace {
                app_key: r.app_key.unwrap_or_default(),
                name: r.name.unwrap_or_default(),
                version: r.version,
                app_id: r.catalog_app_id,
                channel: Channel::Mdm,
                ..Default::default()
            });
            if !grants("user.view") {
                trace.by = None;
            }
            Chain {
                device_id: r.device_id,
                hostname: r.hostname,
                traced,
                feed: None,
                app: None,
                policy: None,
                package: None,
                trace,
            }
        })
        .collect();

    let ids: Vec<Uuid> = items
        .iter()
        .filter_map(|c| c.trace.catalog_app())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let hashes: Vec<String> = items
        .iter()
        .filter_map(|c| package(&c.trace).cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (policies, versions): (Vec<Uuid>, Vec<i64>) = items
        .iter()
        .filter_map(|c| policy(&c.trace))
        .map(|p| (p.policy_id, p.version))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .unzip();

    let apps: Vec<AppStep> =
        sqlx::query_as("SELECT id, name FROM apps WHERE tenant_id = $1 AND id = ANY($2)")
            .bind(st.tenant_id)
            .bind(&ids)
            .fetch_all(&st.pool)
            .await?;
    let feeds: Vec<FeedStep> = sqlx::query_as(
        "SELECT DISTINCT ON (s.app_id, v.sha256) s.app_id, v.sha256, f.id AS feed_id,
                f.name AS feed_name, s.package_id, v.version, v.approved_by, v.approved_at
           FROM app_upstream_versions v
           JOIN app_sources s ON s.id = v.source_id AND s.tenant_id = v.tenant_id
           JOIN app_feeds f ON f.id = s.feed_id AND f.tenant_id = v.tenant_id
          WHERE v.tenant_id = $1 AND s.app_id = ANY($2) AND v.sha256 = ANY($3)
          ORDER BY s.app_id, v.sha256, v.approved_at NULLS LAST",
    )
    .bind(st.tenant_id)
    .bind(&ids)
    .bind(&hashes)
    .fetch_all(&st.pool)
    .await?;
    let packages: Vec<PackageStep> = sqlx::query_as(
        "SELECT sha256, filename, size FROM content_blobs WHERE tenant_id = $1 AND sha256 = ANY($2)",
    )
    .bind(st.tenant_id)
    .bind(&hashes)
    .fetch_all(&st.pool)
    .await?;
    let published: Vec<PolicyStep> = sqlx::query_as(
        "SELECT p.id, p.name, v.version, v.published_by, v.published_at,
                p.deleted_at IS NOT NULL AS deleted
           FROM unnest($2::uuid[], $3::bigint[]) AS w(id, version)
           JOIN policies p ON p.id = w.id AND p.tenant_id = $1
           JOIN policy_versions v ON v.policy_id = p.id AND v.version = w.version
                                 AND v.tenant_id = $1",
    )
    .bind(st.tenant_id)
    .bind(&policies)
    .bind(&versions)
    .fetch_all(&st.pool)
    .await?;

    for c in &mut items {
        let Some(id) = c.trace.catalog_app() else {
            continue;
        };
        c.app = apps.iter().find(|a| a.id == id).cloned();
        if let Some(sha) = package(&c.trace) {
            c.feed = feeds
                .iter()
                .find(|f| f.app_id == id && f.sha256 == *sha)
                .cloned();
            c.package = packages.iter().find(|p| p.sha256 == *sha).cloned();
        }
        if let Some(w) = policy(&c.trace) {
            c.policy = published
                .iter()
                .find(|p| p.id == w.policy_id && p.version == w.version)
                .cloned();
        }
    }
    Ok(items)
}

/// `GET /api/v1/devices/{id}/app-provenance`: how each app got onto the device, the apps MyDM
/// installed first.
pub async fn device(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Chains>> {
    crate::handlers::load_device(&st, id).await?;
    let mut rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT d.id AS device_id, d.hostname, t.trace, NULL::text AS app_key, NULL::text AS name,
                NULL::text AS version, NULL::uuid AS catalog_app_id
           FROM devices d
           JOIN device_inventory i ON i.device_id = d.id AND i.section = '{SECTION}'
          CROSS JOIN LATERAL jsonb_array_elements(i.data->'apps') AS t(trace)
          WHERE d.tenant_id = $1 AND d.id = $2"
    ))
    .bind(st.tenant_id)
    .bind(id)
    .fetch_all(&st.pool)
    .await?;
    let untraced: Vec<Row> = sqlx::query_as(
        "SELECT d.id AS device_id, d.hostname, NULL::jsonb AS trace, a.app_key, a.name, a.version,
                a.catalog_app_id
           FROM device_apps a JOIN devices d ON d.id = a.device_id
          WHERE d.tenant_id = $1 AND d.id = $2 AND a.origin = 'mdm'",
    )
    .bind(st.tenant_id)
    .bind(id)
    .fetch_all(&st.pool)
    .await?;
    let seen: BTreeSet<String> = rows
        .iter()
        .filter_map(|r| r.trace.as_ref()?["app_key"].as_str().map(String::from))
        .collect();
    rows.extend(
        untraced
            .into_iter()
            .filter(|r| r.app_key.as_ref().is_some_and(|k| !seen.contains(k))),
    );
    let mut items = build(&st, rows).await?;
    items.sort_by_key(|c| {
        (
            c.trace.channel != Channel::Mdm && c.trace.first.is_none(),
            c.trace.name.to_lowercase(),
            c.trace.app_key.clone(),
        )
    });
    Ok(Json(Chains { items, more: false }))
}

#[derive(Deserialize)]
pub struct AppQuery {
    limit: Option<i64>,
}

/// `GET /api/v1/apps/{id}/provenance`: how a catalog app got onto the devices MyDM installed it on
/// (those the caller may see), also where the app was updated by something else since; the newest
/// reports first.
pub async fn app(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<AppQuery>,
) -> ApiResult<Json<Chains>> {
    let known: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM apps WHERE tenant_id = $1 AND id = $2)")
            .bind(st.tenant_id)
            .bind(id)
            .fetch_one(&st.pool)
            .await?;
    if !known {
        return Err(ApiError::NotFound);
    }
    let limit = page_limit(q.limit);
    let mut rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT device_id, hostname, trace, app_key, name, version, catalog_app_id FROM (
         SELECT d.id AS device_id, d.hostname, t.trace, a.app_key, a.name, a.version,
                a.catalog_app_id, i.updated_at
           FROM device_apps a
           JOIN devices d ON d.id = a.device_id
           LEFT JOIN device_inventory i ON i.device_id = d.id AND i.section = '{SECTION}'
           LEFT JOIN LATERAL (
                SELECT x AS trace FROM jsonb_array_elements(i.data->'apps') x
                 WHERE x->>'app_key' = a.app_key AND x->>'app_id' = $2::text LIMIT 1) t ON true
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND a.catalog_app_id = $2
            AND a.origin = 'mdm' AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))
         UNION ALL
         SELECT d.id, d.hostname, x, x->>'app_key', x->>'name', x->>'version', $2, i.updated_at
           FROM devices d
           JOIN device_inventory i ON i.device_id = d.id AND i.section = '{SECTION}'
          CROSS JOIN LATERAL jsonb_array_elements(i.data->'apps') x
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND x #>> '{{first,app_id}}' = $2::text
            AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))) c
          ORDER BY updated_at DESC NULLS LAST, device_id, app_key
          LIMIT $4"
    ))
    .bind(st.tenant_id)
    .bind(id)
    .bind(scope())
    .bind(limit + 1)
    .fetch_all(&st.pool)
    .await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    Ok(Json(Chains {
        items: build(&st, rows).await?,
        more,
    }))
}
