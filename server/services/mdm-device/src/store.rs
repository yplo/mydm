// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Unapproved apps in the device's app store (PLAN.md, "App lifecycle and internal app store":
//! full-screen store; `mdm_core::store`):
//!
//! - `GET /device/v1/store/catalog?q=&offset=&limit=`: feed packages for the device's platform
//!   from the server's cached catalogues, with the device's latest request for each.
//! - `POST /device/v1/store/requests`: a person on the device asks for one; it waits under App
//!   store requests in the console. Audited.
//!
//! - `POST /device/v1/store/details`: how the apps the device's own policies name are described to
//!   people (publisher, category, description, website), for those the settings say little about.
//!
//! The first two answer only when a policy assigned to the device's group sets `mdm.agent_ui@1`
//! `store_show_unapproved` (the agent checks its merged policy too) and otherwise `403`. Blocked
//! packages (the app blocklist) are never listed or requested. Older agents never call these.
//!
//! An item carries the icon that comes with MyDM for a well-known package (`crate::catalog_icons`),
//! else the kind of app it is. Where its feed gives no description (winget's index has none), it
//! carries the one of a package of the same name on another feed for the platform.

use crate::catalog_icons::CatalogIcon;
use crate::{AppState, AuthedDevice};
use axum::extract::{Query, State};
use axum::Json;
use mdm_core::store::{
    shorten, AppDetails, CatalogApp, CatalogPage, DetailsAnswer, DetailsRequest, RequestState,
    RequestStatus, StoreRequest, MAX_DETAILS, MAX_REASON,
};
use mdm_core::store_icons::picture_for_app;
use mdm_db::feed_packages::{described, listed_names};
use mdm_db::store as db;
use mdm_feeds::FeedKind;
use mdm_http::{ApiError, ApiResult};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

/// Open requests one device may hold at once.
const MAX_PENDING: i64 = 20;
/// Catalogue searches at once; more wait their turn, so that many people searching can't take the
/// database from the devices' syncs. A search the person gave up leaves the queue by itself.
const SEARCHES: usize = 4;
static SEARCHING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(SEARCHES);

#[derive(Deserialize)]
pub struct CatalogQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    offset: u32,
    #[serde(default)]
    limit: Option<u32>,
}

fn state_of(s: &str) -> RequestState {
    match s {
        "pending" => RequestState::Pending,
        "approved" => RequestState::Approved,
        "denied" => RequestState::Denied,
        _ => RequestState::Unknown,
    }
}

async fn allowed(st: &AppState, tenant_id: Uuid, device_id: Uuid) -> ApiResult<String> {
    if !db::unapproved_allowed(&st.pool, tenant_id, device_id).await? {
        return Err(ApiError::Forbidden {
            code: "not_allowed",
            message: "unapproved apps aren't listed for this device",
        });
    }
    let platform: String =
        sqlx::query_scalar("SELECT platform FROM devices WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id)
            .bind(device_id)
            .fetch_one(&st.pool)
            .await?;
    Ok(platform)
}

/// The package format a Linux device installs, from the distribution its agent reports in the
/// `os` inventory section (`None`: not reported, or another platform).
async fn native_format(
    st: &AppState,
    tenant_id: Uuid,
    device_id: Uuid,
) -> ApiResult<Option<&'static str>> {
    let dist: Option<String> = sqlx::query_scalar(
        "SELECT i.data ->> 'distribution' FROM device_inventory i
           JOIN devices d ON d.id = i.device_id
          WHERE d.tenant_id = $1 AND i.device_id = $2 AND i.section = 'os'",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(&st.pool)
    .await?
    .flatten();
    Ok(dist
        .as_deref()
        .and_then(mdm_core::store::linux_package_format))
}

/// The package format of a feed kind's packages.
fn kind_format(k: mdm_feeds::FeedKind) -> &'static str {
    match k {
        mdm_feeds::FeedKind::Apt => "deb",
        mdm_feeds::FeedKind::Rpm => "rpm",
        mdm_feeds::FeedKind::Alpine => "apk",
        mdm_feeds::FeedKind::Freebsd => "pkg",
        _ => "",
    }
}

/// Feed kinds whose packages install on `platform`; on Linux only the device's own package
/// format once its agent reported the distribution (an Ubuntu PC never sees EL9 rpms). Alpine
/// feeds only for Alpine devices.
fn kinds(platform: &str, native: Option<&str>) -> Vec<&'static str> {
    use mdm_feeds::FeedKind::*;
    [
        NugetV2,
        NugetV3,
        WingetGithub,
        WingetRest,
        Apt,
        Rpm,
        Alpine,
        Freebsd,
        Fdroid,
    ]
    .into_iter()
    .filter(|k| k.platform() == platform)
    .filter(|k| match (kind_format(*k), native) {
        ("apk", n) => n == Some("apk"),
        (f, n) => mdm_core::store::linux_format_fits(f, n),
    })
    .map(|k| k.as_str())
    .collect()
}

/// Descriptions of packages whose own feed gives none (winget's index), by name in lower case:
/// from a package of the same name on another feed for this platform.
async fn described_elsewhere(
    st: &AppState,
    tenant_id: Uuid,
    rows: &[(String, db::CatalogRow)],
) -> ApiResult<HashMap<String, String>> {
    let mut out = HashMap::new();
    let bare: Vec<&(String, db::CatalogRow)> = rows
        .iter()
        .filter(|(_, r)| r.description.is_none())
        .collect();
    let Some((_, one)) = bare.first() else {
        return Ok(out);
    };
    let platform = FeedKind::parse(&one.feed_kind).platform();
    let names: Vec<String> = bare.iter().flat_map(|(n, _)| listed_names(n)).collect();
    for d in described(&st.pool, tenant_id, &names, &[]).await? {
        let kind = FeedKind::parse(&d.feed_kind);
        if kind.platform() != platform || matches!(kind, FeedKind::Helm | FeedKind::Oci) {
            continue;
        }
        let name = d.name.unwrap_or(d.package_id).to_lowercase();
        let name = name.trim_end_matches(" (install)").to_string();
        out.entry(name).or_insert(d.description);
    }
    Ok(out)
}

pub async fn catalog(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Query(q): Query<CatalogQuery>,
) -> ApiResult<Json<CatalogPage>> {
    let platform = allowed(&st, dev.tenant_id, dev.id).await?;
    let native = native_format(&st, dev.tenant_id, dev.id).await?;
    let query = mdm_core::store::clean_query(&q.q);
    let limit = mdm_core::store::page_size(q.limit);
    let turn = SEARCHING.acquire().await;
    let (total, rows) = db::catalog(
        &st.pool,
        dev.tenant_id,
        dev.id,
        &kinds(&platform, native),
        &query,
        q.offset as i64,
        limit as i64,
    )
    .await?;
    drop(turn);
    let blocks = mdm_db::app_discovery::blocklist(&st.pool, dev.tenant_id).await?;
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|r| mdm_db::app_discovery::blocked_by(&blocks, r.feed_id, &r.package_id).is_none())
        .map(|r| {
            let name = r.name.clone().filter(|n| !n.trim().is_empty());
            (name.unwrap_or_else(|| r.package_id.clone()), r)
        })
        .collect();
    let elsewhere = described_elsewhere(&st, dev.tenant_id, &rows).await?;
    let settings = st.settings.get(&st.pool, dev.tenant_id).await?;
    let icons = if settings.bool("app_icons.substitutes") {
        let packages = rows.iter().map(|(_, r)| {
            let kind = mdm_feeds::FeedKind::parse(&r.feed_kind);
            (kind, r.feed_url.as_str(), r.package_id.as_str())
        });
        st.catalog_icons.for_packages(packages).await
    } else {
        vec![CatalogIcon::None; rows.len()]
    };
    let items = rows
        .into_iter()
        .zip(icons)
        .map(|((name, r), icon)| CatalogApp {
            icon_kind: match &icon {
                CatalogIcon::Picture(_) => None,
                CatalogIcon::Kind(k) => Some(k.clone()),
                CatalogIcon::None => Some(picture_for_app(&name, None).id()),
            },
            icon: match icon {
                CatalogIcon::Picture(p) => Some(p),
                _ => None,
            },
            description: r
                .description
                .as_ref()
                .or_else(|| elsewhere.get(&name.to_lowercase()))
                .and_then(|d| shorten(d, 500)),
            name,
            feed_id: r.feed_id,
            package_id: r.package_id,
            version: r.version,
            publisher: r.publisher,
            source: Some(r.feed_name),
            app_id: r.app_id,
            request: match (r.request_id, r.request_state, r.requested_at) {
                (Some(id), Some(s), Some(at)) => Some(RequestStatus {
                    id,
                    state: state_of(&s),
                    requested_at: at,
                    decided_at: r.decided_at,
                    note: r.note,
                }),
                _ => None,
            },
        })
        .collect();
    Ok(Json(CatalogPage {
        total: total.max(0) as u32,
        offset: q.offset,
        items,
    }))
}

pub async fn request(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(b): Json<StoreRequest>,
) -> ApiResult<Json<RequestStatus>> {
    let platform = allowed(&st, dev.tenant_id, dev.id).await?;
    let pkg = b.package_id.trim();
    if pkg.is_empty() || pkg.len() > 200 {
        return Err(ApiError::BadRequest(
            "package_id is 1 to 200 characters".into(),
        ));
    }
    let Some((package_id, name, kind)) =
        db::package(&st.pool, dev.tenant_id, b.feed_id, pkg).await?
    else {
        return Err(ApiError::BadRequest(
            "no such package in the catalogue".into(),
        ));
    };
    let native = native_format(&st, dev.tenant_id, dev.id).await?;
    if !kinds(&platform, native).contains(&mdm_feeds::FeedKind::parse(&kind).as_str()) {
        return Err(ApiError::BadRequest(
            "that package is for another platform".into(),
        ));
    }
    let blocks = mdm_db::app_discovery::blocklist(&st.pool, dev.tenant_id).await?;
    if mdm_db::app_discovery::blocked_by(&blocks, b.feed_id, &package_id).is_some() {
        return Err(ApiError::Conflict("this app can't be requested".into()));
    }
    if db::pending_count(&st.pool, dev.tenant_id, dev.id).await? >= MAX_PENDING {
        return Err(ApiError::Conflict(
            "too many open requests from this device; wait for an answer".into(),
        ));
    }
    let clean = |s: Option<&str>, max: usize| {
        s.map(|t| {
            t.chars()
                .filter(|c| !c.is_control())
                .take(max)
                .collect::<String>()
        })
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
    };
    let reason = clean(b.reason.as_deref(), MAX_REASON);
    let user = clean(b.user.as_deref(), 100);
    let name: String = name.chars().take(200).collect();
    let mut tx = st.pool.begin().await?;
    let (r, new) = db::insert(
        &mut tx,
        dev.tenant_id,
        &db::NewRequest {
            device_id: dev.id,
            feed_id: b.feed_id,
            package_id: &package_id,
            name: &name,
            reason: reason.as_deref(),
            user_name: user.as_deref(),
        },
    )
    .await?;
    if new {
        mdm_db::audit::append(
            &mut tx,
            dev.tenant_id,
            &format!("device:{}", dev.id),
            "store.request",
            &format!("store_request:{}", r.id),
            json!({"feed_id": b.feed_id, "package_id": package_id, "name": name,
                   "user": user, "reason": reason}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(RequestStatus {
        id: r.id,
        state: state_of(&r.state),
        requested_at: r.requested_at,
        decided_at: r.decided_at,
        note: r.note,
    }))
}

/// The catalogue apps (`mdm.app_id`) the settings of a stored policy envelope name.
fn named_apps(env: serde_json::Value, out: &mut BTreeSet<Uuid>) {
    let policy = serde_json::from_value::<mdm_core::envelope::Envelope>(env)
        .ok()
        .and_then(|e| e.payload_bytes().ok())
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let settings = policy.as_ref().and_then(|p| p["settings"].as_array());
    out.extend(settings.into_iter().flatten().filter_map(|s| {
        let id = s.pointer("/value/mdm/app_id")?.as_str()?;
        id.parse::<Uuid>().ok()
    }));
}

/// How apps are described to people, for the device's App Store: only apps named by a policy the
/// device gets. The others are left out, whether or not they exist.
pub async fn details(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(b): Json<DetailsRequest>,
) -> ApiResult<Json<DetailsAnswer>> {
    if b.apps.len() > MAX_DETAILS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_DETAILS} apps at once"
        )));
    }
    let mut out = DetailsAnswer::default();
    if b.apps.is_empty() {
        return Ok(Json(out));
    }
    let mut named = BTreeSet::new();
    let device = mdm_db::devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    for g in mdm_db::user_groups::policy_groups(&st.pool, dev.tenant_id, &device).await? {
        for env in mdm_db::policies::assigned_envelopes(&st.pool, dev.tenant_id, g).await? {
            named_apps(env, &mut named);
        }
    }
    let held: HashMap<Uuid, Option<String>> = b
        .apps
        .into_iter()
        .filter(|a| named.contains(&a.app_id))
        .map(|a| (a.app_id, a.hash))
        .collect();
    let ids: Vec<Uuid> = held.keys().copied().collect();
    for a in db::app_details(&st.pool, dev.tenant_id, &ids).await? {
        let mut d = AppDetails {
            app_id: a.id,
            hash: String::new(),
            name: a.name,
            publisher: a.publisher,
            category: a.category,
            description: a.description,
            website: a.website,
        }
        .clean();
        let text = serde_json::to_vec(&d).map_err(|e| ApiError::Internal(e.into()))?;
        d.hash = hex::encode(&Sha256::digest(text)[..16]);
        if held.get(&a.id).and_then(Option::as_ref) == Some(&d.hash) {
            out.unchanged.push(a.id);
        } else {
            out.apps.push(d);
        }
    }
    Ok(Json(out))
}
