// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Sites and edges (docs/design/network-edge-and-staging-sites.md, phase 1): `/api/v1/sites`
//! (a branch location and the device groups it serves) and `/api/v1/edges` (its content caches).
//! Adding an edge returns a one-time join token, shown once; the edge exchanges it for its own
//! credential at `POST /edge/v1/join` on `mdm-device`. Every change is audited.
//!
//! Devices learn their site's edges from `mdm.content_sources@1` in a managed policy per site,
//! `Edges: <site>` ([`sync_site`]): the addresses of the site's edges that aren't revoked (an edge
//! that hasn't joined yet is simply skipped by agents when it doesn't answer), assigned at
//! priority 0 to the site's groups and taken off groups that leave it; a new signed version only
//! when the list changed.

use crate::answers::Items;
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::secrets;
use mdm_db::{audit, edges, groups};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct NewSite {
    name: String,
    #[serde(default)]
    group_ids: Vec<Uuid>,
}

#[derive(Deserialize)]
pub struct SitePatch {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    group_ids: Option<Vec<Uuid>>,
}

#[derive(Deserialize)]
pub struct NewEdge {
    name: String,
    url: String,
}

fn clean_name(name: &str) -> ApiResult<&str> {
    let name = name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    check_len("name", Some(name), 100)?;
    Ok(name)
}

/// The address devices download from: http or https, a host, no credentials, query or fragment.
fn clean_url(url: &str) -> ApiResult<String> {
    let url = url.trim().trim_end_matches('/');
    check_len("url", Some(url), 300)?;
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| ApiError::BadRequest("`url` must start with http:// or https://".into()))?;
    let host = rest.split('/').next().unwrap_or_default();
    if host.is_empty() || rest.contains(['@', '?', '#', ' ']) {
        return Err(ApiError::BadRequest(
            "`url` must name a host, with no user, query or fragment".into(),
        ));
    }
    Ok(url.to_string())
}

async fn check_groups(st: &AppState, conn: &mut sqlx::PgConnection, ids: &[Uuid]) -> ApiResult<()> {
    for g in ids {
        if !groups::exists(conn, st.tenant_id, *g).await? {
            return Err(ApiError::BadRequest(format!("no device group {g}")));
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub struct ReportCount {
    reports: i64,
    devices: i64,
}

#[derive(Serialize)]
pub struct EdgeView {
    #[serde(flatten)]
    edge: edges::Edge,
    /// What devices reported about it in the last 24 hours, per kind.
    reports_24h: BTreeMap<String, ReportCount>,
}

#[derive(Serialize)]
pub struct SiteView {
    id: Uuid,
    name: String,
    created_at: chrono::DateTime<Utc>,
    /// Device groups that belong to the site.
    group_ids: Vec<Uuid>,
    edges: Vec<EdgeView>,
}

async fn site_view(st: &AppState, site: &edges::Site) -> ApiResult<SiteView> {
    let group_ids = edges::site_groups(&st.pool, st.tenant_id, site.id).await?;
    let reports = edges::report_summary(&st.pool, st.tenant_id).await?;
    let site_edges = edges::list_edges(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|e| e.site_id == site.id)
        .map(|e| {
            // What devices reported about the edge in the last 24 hours, per kind.
            let mut reports_24h = BTreeMap::new();
            for (id, kind, n, devices) in &reports {
                if *id == e.id {
                    reports_24h.insert(
                        kind.clone(),
                        ReportCount {
                            reports: *n,
                            devices: *devices,
                        },
                    );
                }
            }
            EdgeView {
                edge: e,
                reports_24h,
            }
        })
        .collect();
    Ok(SiteView {
        id: site.id,
        name: site.name.clone(),
        created_at: site.created_at,
        group_ids,
        edges: site_edges,
    })
}

/// `GET /api/v1/sites`: every site with its groups and edges.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Items<SiteView>>> {
    let mut items = vec![];
    for s in edges::list_sites(&st.pool, st.tenant_id).await? {
        items.push(site_view(&st, &s).await?);
    }
    Ok(Json(Items { items }))
}

/// `POST /api/v1/sites`
pub async fn create(
    State(st): State<AppState>,
    Json(body): Json<NewSite>,
) -> ApiResult<(StatusCode, Json<SiteView>)> {
    let name = clean_name(&body.name)?;
    let mut tx = st.pool.begin().await?;
    check_groups(&st, &mut tx, &body.group_ids).await?;
    let site = edges::create_site(&mut tx, st.tenant_id, name)
        .await?
        .ok_or_else(|| ApiError::BadRequest(format!("a site named `{name}` already exists")))?;
    edges::set_site_groups(&mut tx, st.tenant_id, site.id, &body.group_ids).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "site.create",
        &format!("site:{}", site.id),
        json!({ "name": name, "group_ids": body.group_ids }),
    )
    .await?;
    tx.commit().await?;
    resync(&st, site.id).await;
    Ok((StatusCode::CREATED, Json(site_view(&st, &site).await?)))
}

/// `PATCH /api/v1/sites/{id}`: rename, or set the groups it serves.
pub async fn update(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<SitePatch>,
) -> ApiResult<Json<SiteView>> {
    let mut tx = st.pool.begin().await?;
    let mut site = edges::site(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(n) = &body.name {
        let n = clean_name(n)?;
        if !edges::rename_site(&mut tx, st.tenant_id, id, n).await? {
            return Err(ApiError::BadRequest(format!(
                "a site named `{n}` already exists"
            )));
        }
        site.name = n.to_string();
    }
    if let Some(g) = &body.group_ids {
        check_groups(&st, &mut tx, g).await?;
        edges::set_site_groups(&mut tx, st.tenant_id, id, g).await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "site.update",
        &format!("site:{id}"),
        json!({ "name": body.name, "group_ids": body.group_ids }),
    )
    .await?;
    tx.commit().await?;
    resync(&st, id).await;
    Ok(Json(site_view(&st, &site).await?))
}

/// `DELETE /api/v1/sites/{id}`: its groups are released and its edges revoked.
pub async fn delete(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    edges::site(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    edges::delete_site(&mut tx, st.tenant_id, id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "site.delete",
        &format!("site:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    resync(&st, id).await;
    Ok(StatusCode::NO_CONTENT)
}

/// A join token, its hash and expiry (`edge.join_token_hours`).
async fn join_token(st: &AppState) -> ApiResult<(String, String, chrono::DateTime<Utc>)> {
    let hours = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("edge.join_token_hours");
    let token = secrets::generate_secret("mdmedj");
    let hash = secrets::hash_secret(&token);
    Ok((token, hash, Utc::now() + Duration::hours(hours.max(1))))
}

#[derive(Serialize)]
pub struct NewEdgeOut {
    edge: edges::Edge,
    /// One-time token the edge joins with, in this answer only.
    join_token: String,
    join_expires_at: chrono::DateTime<Utc>,
}

/// `POST /api/v1/sites/{id}/edges`: a new edge, with its one-time join token (shown once).
pub async fn add_edge(
    State(st): State<AppState>,
    Path(site_id): Path<Uuid>,
    Json(body): Json<NewEdge>,
) -> ApiResult<(StatusCode, Json<NewEdgeOut>)> {
    let name = clean_name(&body.name)?;
    let url = clean_url(&body.url)?;
    let (token, hash, expires) = join_token(&st).await?;
    let mut tx = st.pool.begin().await?;
    edges::site(&mut tx, st.tenant_id, site_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let actor = crate::rbac::actor();
    let edge = edges::create_edge(
        &mut tx,
        st.tenant_id,
        site_id,
        name,
        &url,
        &hash,
        expires,
        &actor,
    )
    .await?
    .ok_or_else(|| ApiError::BadRequest(format!("an edge named `{name}` already exists")))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "edge.create",
        &format!("edge:{}", edge.id),
        json!({ "site_id": site_id, "name": name, "url": url, "join_expires_at": expires }),
    )
    .await?;
    tx.commit().await?;
    resync(&st, site_id).await;
    Ok((
        StatusCode::CREATED,
        Json(NewEdgeOut {
            edge,
            join_token: token,
            join_expires_at: expires,
        }),
    ))
}

#[derive(Serialize)]
pub struct JoinToken {
    /// One-time token the edge joins with, in this answer only.
    join_token: String,
    join_expires_at: chrono::DateTime<Utc>,
}

/// `POST /api/v1/edges/{id}/join-token`: a new join token (the edge joins again; its old
/// credential stops working).
pub async fn new_join_token(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<JoinToken>> {
    let (token, hash, expires) = join_token(&st).await?;
    let mut tx = st.pool.begin().await?;
    if !edges::renew_join(&mut tx, st.tenant_id, id, &hash, expires).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "edge.join_token",
        &format!("edge:{id}"),
        json!({ "join_expires_at": expires }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(JoinToken {
        join_token: token,
        join_expires_at: expires,
    }))
}

/// `DELETE /api/v1/edges/{id}`: revoke at once (its credential and join token stop working).
pub async fn revoke(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    let site_id = edges::edge(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?
        .site_id;
    if !edges::revoke_edge(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "edge.revoke",
        &format!("edge:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    resync(&st, site_id).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Bring a site's managed policy in line with its edges and groups (see the module docs). Without
/// signing (no `MDM_KEK`) nothing is published and devices keep using the server.
pub async fn sync_site(st: &AppState, site_id: Uuid, actor: &str) -> ApiResult<()> {
    let mut conn = st.pool.acquire().await?;
    let Some(sp) = edges::site_policy(&mut conn, st.tenant_id, site_id).await? else {
        return Ok(());
    };
    let (urls, groups) = if sp.deleted {
        (vec![], vec![])
    } else {
        (
            edges::site_urls(&mut conn, st.tenant_id, site_id).await?,
            edges::site_groups_in(&mut conn, st.tenant_id, site_id).await?,
        )
    };
    drop(conn);
    if sp.policy_id.is_none() && (urls.is_empty() || groups.is_empty()) {
        return Ok(()); // nothing for any device yet
    }
    if st.signer.is_none() {
        tracing::warn!(%site_id, "site edges are delivered in a signed policy: the server needs MDM_KEK");
        return Ok(());
    }
    let policy_id = match sp.policy_id {
        Some(p) => p,
        None => create_site_policy(st, site_id, &sp.name, actor).await?,
    };
    let value = json!({ "sources": urls.iter().map(|u| json!({ "url": u })).collect::<Vec<_>>() });
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('site_managed:' || $1::text, 0))")
        .bind(site_id)
        .execute(&mut *tx)
        .await?;
    let latest = edges::latest_version(&mut tx, st.tenant_id, policy_id).await?;
    let version = match latest {
        Some(v) if sp.published_sources.as_ref() == Some(&value) => v,
        _ => {
            let setting: mdm_core::policy::Setting = serde_json::from_value(json!({
                "type": "mdm.content_sources@1",
                "value": value,
            }))
            .map_err(|e| ApiError::Internal(e.into()))?;
            let v =
                crate::policy::sign_policy_version(st, &mut tx, policy_id, vec![setting], actor)
                    .await?
                    .version;
            edges::set_site_policy(&mut tx, st.tenant_id, site_id, policy_id, Some(&value)).await?;
            v
        }
    };
    let before = edges::groups_with_policy(&mut tx, st.tenant_id, policy_id).await?;
    for g in groups
        .iter()
        .chain(before.iter().filter(|g| !groups.contains(g)))
    {
        let want = groups.contains(g);
        let assigned = mdm_db::policies::assignments(&mut tx, st.tenant_id, *g).await?;
        if want
            && assigned
                .iter()
                .any(|a| a.policy_id == policy_id && a.version == version && a.priority == 0)
        {
            continue;
        }
        let mut items: Vec<(Uuid, i64, i32)> = assigned
            .iter()
            .filter(|a| a.policy_id != policy_id)
            .map(|a| (a.policy_id, a.version, a.priority))
            .collect();
        if want {
            items.push((policy_id, version, 0));
        }
        crate::policy::sign_group_assignments(st, &mut tx, *g, &items, actor).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The site's managed policy (its own transaction, so the publish can read it).
async fn create_site_policy(
    st: &AppState,
    site_id: Uuid,
    site: &str,
    actor: &str,
) -> ApiResult<Uuid> {
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('site_managed:' || $1::text, 0))")
        .bind(site_id)
        .execute(&mut *tx)
        .await?;
    if let Some(p) = edges::site_policy(&mut tx, st.tenant_id, site_id)
        .await?
        .and_then(|s| s.policy_id)
    {
        return Ok(p); // made meanwhile by another request
    }
    let description = "Kept by Sites: the edges devices of this site download from. Change the site's edges there.";
    let base = format!("Edges: {site}");
    let mut candidate = base.clone();
    let mut n = 1;
    let p = loop {
        let mut sp = sqlx::Acquire::begin(&mut *tx).await?;
        match mdm_db::policies::create(&mut sp, st.tenant_id, &candidate, Some(description), actor)
            .await
        {
            Ok(p) => {
                sp.commit().await?;
                break p;
            }
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() && n < 20 => {
                sp.rollback().await?;
                n += 1;
                candidate = format!("{base} ({n})");
            }
            Err(e) => return Err(e.into()),
        }
    };
    edges::set_site_policy(&mut tx, st.tenant_id, site_id, p.id, None).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        actor,
        "policy.create",
        &format!("policy:{}", p.id),
        json!({"name": candidate, "managed_by": "sites", "site_id": site_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(p.id)
}

/// Keep every site's `Edges:` policy current, once a minute: changes made outside `mdm-api`
/// (an edge revoked by `mdm-device` after devices reported bad files) reach devices within a
/// minute. Publishes only when a site's list changed.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            let ids = match edges::site_ids(&st.pool, st.tenant_id).await {
                Ok(ids) => ids,
                Err(e) => {
                    tracing::warn!("listing sites: {e}");
                    continue;
                }
            };
            for id in ids {
                if let Err(e) = sync_site(&st, id, "system:sites").await {
                    tracing::warn!(site = %id, "publishing the site's edges failed: {e}");
                }
            }
        }
    });
}

/// Sync after a change, logging rather than failing the admin's request (the change itself is
/// committed; the next change or a restart publishes again).
async fn resync(st: &AppState, site_id: Uuid) {
    if let Err(e) = sync_site(st, site_id, &crate::rbac::actor()).await {
        tracing::warn!(%site_id, "publishing the site's edges failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_addresses_are_checked() {
        assert_eq!(
            clean_url("http://edge1.branch.lan:8081/").unwrap(),
            "http://edge1.branch.lan:8081"
        );
        assert!(clean_url("https://edge1").is_ok());
        assert!(clean_url("ftp://edge1").is_err());
        assert!(clean_url("http://user:pw@edge1").is_err());
        assert!(clean_url("http://edge1/?x=1").is_err());
        assert!(clean_url("https://").is_err());
    }
}
