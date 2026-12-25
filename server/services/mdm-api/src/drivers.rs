// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/drivers`: driver updates delivered from the MDM's cache (PLAN.md, "Driver updates
//! from Windows Update").
//!
//! Staging looks up the hardware IDs Windows devices report (`pnp_devices`) in the Microsoft
//! Update Catalog and stores candidates (`mdm_db::drivers`). Here admins see them with the devices
//! each is an update for, approve or roll them back per group (`update_approvals`, item kind
//! `driver`), and the server keeps one managed policy per group (`Drivers: <group>`, priority 0)
//! holding a single `windows.driver_updates@1` setting with the group's approved drivers whose
//! file staging has fetched. Devices never contact Microsoft for drivers.
//!
//! Permissions: reading needs `app.view`; approving needs `app.update.approve`, and for one group
//! also `policy.publish` and `group.assign` in the caller's scope (as other update approvals).
//! Blocks (`driver_blocks`) win over approvals: a blocked driver isn't counted, can't be approved
//! for those groups and leaves their policies, and Windows Update installs no drivers there.
//! An install approval is refused when the driver would take the cache over `drivers.cache_max_gb`
//! or is larger than `drivers.cache_max_file_mb`.
//!
//! Older agents report `windows.driver_updates@1` as `unsupported` (counted as compliant) and
//! never send `pnp_devices`, so their devices are "not reported" here (AGENTS.md rule 5).

use crate::{policy, update_approvals::may_approve_for, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use mdm_core::policy::Setting;
use mdm_db::{audit, drivers as db, groups, policies, update_approvals};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// The setting type the managed policy carries.
pub const SETTING_TYPE: &str = "windows.driver_updates@1";

fn policy_name(group: &str) -> String {
    format!("Drivers: {group}")
}

fn guid(s: &str) -> ApiResult<String> {
    let s = s.trim().to_ascii_lowercase();
    let ok = s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        });
    if ok {
        Ok(s)
    } else {
        Err(ApiError::BadRequest("not a catalog update ID".into()))
    }
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    #[serde(default)]
    group_id: Option<Uuid>,
    /// Only drivers that are an update for at least one device.
    #[serde(default)]
    needed: bool,
}

fn scope_groups(q: Option<Uuid>) -> ApiResult<Option<Vec<Uuid>>> {
    let scope = crate::rbac::scope();
    match (q, scope) {
        (Some(g), Some(s)) if !s.contains(&g) => Err(ApiError::NotFound),
        (Some(g), _) => Ok(Some(vec![g])),
        (None, Some(s)) => Ok(Some(s.into_iter().collect())),
        (None, None) => Ok(None),
    }
}

#[derive(Serialize)]
pub struct DriverRow {
    driver: db::DriverUpdate,
    /// Devices that have the hardware and run an older driver, without those it is blocked for.
    devices_needing: usize,
    /// Devices it would be an update for, if it weren't blocked for their group.
    devices_blocked: usize,
    /// Devices it is newer for but left out, because the driver in use didn't come from Windows.
    devices_own_driver: usize,
    /// Blocked for every group, or for the group asked about (`group_id`).
    blocked: bool,
    approvals: Vec<update_approvals::Approval>,
}

#[derive(Serialize)]
pub struct ReportingDevices {
    windows: i64,
    /// Those whose agent reports its hardware.
    reporting: usize,
}

#[derive(Serialize)]
pub struct CacheUse {
    bytes: i64,
    max_bytes: i64,
    max_file_bytes: i64,
}

#[derive(Serialize)]
pub struct LookupSummary {
    hardware_ids: usize,
    checked: usize,
    errors: usize,
    last_checked: Option<chrono::DateTime<chrono::Utc>>,
    discovery: bool,
}

/// Whether the Microsoft Update Catalog's pages can still be read.
#[derive(Serialize)]
pub struct CatalogState {
    changed: bool,
    ok_at: Option<chrono::DateTime<chrono::Utc>>,
    changed_at: Option<chrono::DateTime<chrono::Utc>>,
    error: Option<String>,
}

#[derive(Serialize)]
pub struct DriverList {
    drivers: Vec<DriverRow>,
    devices: ReportingDevices,
    cache: CacheUse,
    lookups: LookupSummary,
    /// PCs use the organization's own WSUS server: no lookups, downloads or approvals here.
    own_wsus: bool,
    catalog: CatalogState,
    /// Drivers devices don't get, whatever is approved.
    blocks: Vec<db::Block>,
}

/// `GET /api/v1/drivers`: candidates with how many devices each is an update for, their
/// approvals, and the cache's use against its cap.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<DriverList>> {
    let groups = scope_groups(q.group_id)?;
    let fleet = db::fleet_hardware(&st.pool, st.tenant_id, groups.as_deref()).await?;
    let windows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM devices WHERE tenant_id = $1 AND status <> 'retired' AND platform = 'windows'
            AND ($2::uuid[] IS NULL OR device_group_id = ANY($2))",
    )
    .bind(st.tenant_id)
    .bind(groups.as_deref())
    .fetch_one(&st.pool)
    .await?;
    let approvals = update_approvals::list(
        &st.pool,
        st.tenant_id,
        Some("driver"),
        None,
        None,
        false,
        10_000,
    )
    .await?;
    let blocks = db::blocks(&st.pool, st.tenant_id).await?;
    let mut out = Vec::new();
    for d in db::list(&st.pool, st.tenant_id).await? {
        let (stopped, needing) = split_blocked(&fleet, &blocks, &d);
        if q.needed && needing.is_empty() {
            continue;
        }
        out.push(DriverRow {
            approvals: approvals
                .iter()
                .filter(|a| a.item_id == d.update_id)
                .cloned()
                .collect(),
            devices_needing: needing.len(),
            devices_blocked: stopped.len(),
            devices_own_driver: db::devices_with_own_driver(&fleet, &d),
            blocked: db::blocked(&blocks, &d, q.group_id),
            driver: d,
        });
    }
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    let lookups = db::lookups(&st.pool, st.tenant_id).await?;
    let catalog = db::catalog_status(&st.pool, st.tenant_id).await?;
    Ok(Json(DriverList {
        drivers: out,
        devices: ReportingDevices {
            windows,
            reporting: fleet.len(),
        },
        cache: CacheUse {
            bytes: db::cache_bytes(&st.pool, st.tenant_id).await?,
            max_bytes: values.int("drivers.cache_max_gb") << 30,
            max_file_bytes: values.int("drivers.cache_max_file_mb") << 20,
        },
        own_wsus: mdm_db::settings::own_wsus(&values),
        lookups: LookupSummary {
            hardware_ids: lookups.len(),
            checked: lookups.iter().filter(|l| l.checked_at.is_some()).count(),
            errors: lookups.iter().filter(|l| l.error.is_some()).count(),
            last_checked: lookups.iter().filter_map(|l| l.checked_at).max(),
            discovery: values.bool("drivers.discovery") && !mdm_db::settings::own_wsus(&values),
        },
        // The catalog has no API: when its pages change, lookups stop and this says so (drivers
        // already kept still reach devices; drivers can be added by hand meanwhile).
        catalog: CatalogState {
            changed: catalog.changed(),
            ok_at: catalog.ok_at,
            changed_at: catalog.changed_at,
            error: catalog.changed_error,
        },
        blocks: visible(blocks),
    }))
}

/// The devices a driver is an update for: those it is blocked for, and the others.
fn split_blocked(
    fleet: &[db::DeviceHardware],
    blocks: &[db::Block],
    d: &db::DriverUpdate,
) -> (Vec<Uuid>, Vec<Uuid>) {
    let group: std::collections::HashMap<Uuid, Option<Uuid>> = fleet
        .iter()
        .map(|h| (h.device_id, h.device_group_id))
        .collect();
    db::devices_needing(fleet, d)
        .into_iter()
        .partition(|id| db::blocked(blocks, d, group.get(id).copied().flatten()))
}

/// The blocks a caller may see: those for every group and for the groups of their scope.
fn visible(blocks: Vec<db::Block>) -> Vec<db::Block> {
    let scope = crate::rbac::scope();
    blocks
        .into_iter()
        .filter(|b| match (&scope, b.device_group_id) {
            (Some(s), Some(g)) => s.contains(&g),
            _ => true,
        })
        .collect()
}

#[derive(Serialize)]
pub struct BlockList {
    blocks: Vec<db::Block>,
}

/// `GET /api/v1/drivers/blocks`: the drivers devices don't get, whatever is approved.
pub async fn blocks(State(st): State<AppState>) -> ApiResult<Json<BlockList>> {
    Ok(Json(BlockList {
        blocks: visible(db::blocks(&st.pool, st.tenant_id).await?),
    }))
}

#[derive(Deserialize)]
pub struct NewBlock {
    /// The device group; every group when absent.
    #[serde(default)]
    group_id: Option<Uuid>,
    /// Only this driver (its catalog update ID). Not with `driver_class` or `provider`.
    #[serde(default)]
    update_id: Option<String>,
    /// Drivers of this class, e.g. `Display`.
    #[serde(default)]
    driver_class: Option<String>,
    /// Drivers of this provider, e.g. `NVIDIA`.
    #[serde(default)]
    provider: Option<String>,
    /// Every driver: required when nothing else says what to block.
    #[serde(default)]
    all_drivers: bool,
    #[serde(default)]
    reason: Option<String>,
    /// `windows` (default), `linux` or `freebsd`: a block holds on that platform only.
    #[serde(default)]
    platform: Option<String>,
    /// Linux and FreeBSD: one driver package, held where it is installed.
    #[serde(default)]
    package: Option<String>,
}

/// `POST /api/v1/drivers/blocks`: block one driver, a class and/or provider, or every driver, for
/// a group or for all. Blocked drivers leave the groups' Drivers policies and can't be approved
/// there; installed drivers stay. Windows Update installs no drivers on those devices either:
/// Windows can only turn its driver updates off as a whole.
pub async fn add_block(
    State(st): State<AppState>,
    Json(b): Json<NewBlock>,
) -> ApiResult<(StatusCode, Json<db::Block>)> {
    may_approve_for(b.group_id)?;
    let text = |name: &str, v: &Option<String>, max: usize| -> ApiResult<Option<String>> {
        let v = v.as_deref().map(str::trim).filter(|s| !s.is_empty());
        if v.is_some_and(|s| s.chars().count() > max) {
            return Err(ApiError::BadRequest(format!(
                "{name} is at most {max} characters"
            )));
        }
        Ok(v.map(str::to_string))
    };
    let class = text("driver_class", &b.driver_class, 200)?;
    let provider = text("provider", &b.provider, 200)?;
    let reason = text("reason", &b.reason, 500)?;
    let update_id = b.update_id.as_deref().map(guid).transpose()?;
    let platform = b.platform.as_deref().unwrap_or("windows");
    if !matches!(platform, "windows" | "linux" | "freebsd") {
        return Err(ApiError::BadRequest(
            "platform is windows, linux or freebsd".into(),
        ));
    }
    let package = text("package", &b.package, 200)?;
    if platform == "windows" && package.is_some() {
        return Err(ApiError::BadRequest(
            "package is for Linux and FreeBSD blocks; block Windows drivers by update_id, class or provider".into(),
        ));
    }
    if platform != "windows" && (update_id.is_some() || class.is_some() || provider.is_some()) {
        return Err(ApiError::BadRequest(
            "Linux and FreeBSD blocks name a package, or all_drivers".into(),
        ));
    }
    let kinds = [
        update_id.is_some(),
        class.is_some() || provider.is_some(),
        package.is_some(),
        b.all_drivers,
    ];
    if kinds.iter().filter(|k| **k).count() != 1 {
        return Err(ApiError::BadRequest(
            "say what to block: update_id, driver_class and/or provider, package, or all_drivers"
                .into(),
        ));
    }
    let driver = match &update_id {
        Some(id) => Some(
            db::get(&st.pool, st.tenant_id, id)
                .await?
                .ok_or(ApiError::NotFound)?,
        ),
        None => None,
    };
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if let Some(g) = b.group_id {
        if !groups::exists(&mut tx, st.tenant_id, g).await? {
            return Err(ApiError::NotFound);
        }
    }
    let new = db::NewBlock {
        device_group_id: b.group_id,
        driver_class: class.as_deref(),
        provider: provider.as_deref(),
        update_id: update_id.as_deref(),
        reason: reason.as_deref(),
        platform: Some(platform),
        package: package.as_deref(),
    };
    let row = db::add_block(&mut tx, st.tenant_id, &new, &actor)
        .await?
        .ok_or_else(|| ApiError::Conflict("these drivers are blocked there already".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "driver.block",
        &format!("driver_block:{}", row.id),
        json!({"group_id": b.group_id, "update_id": update_id, "driver_class": class,
               "provider": provider, "all_drivers": b.all_drivers, "reason": reason,
               "platform": platform, "package": package,
               "title": driver.map(|d| d.title)}),
    )
    .await?;
    tx.commit().await?;
    if let Err(e) = sync_all(&st, &actor).await {
        tracing::warn!(error = ?e, "driver policies not brought up to date");
    }
    Ok((StatusCode::CREATED, Json(row)))
}

/// `DELETE /api/v1/drivers/blocks/{id}`: lift a block. Drivers approved for the group are
/// delivered again.
pub async fn remove_block(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let row = visible(db::blocks(&st.pool, st.tenant_id).await?)
        .into_iter()
        .find(|b| b.id == id)
        .ok_or(ApiError::NotFound)?;
    may_approve_for(row.device_group_id)?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !db::remove_block(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "driver.unblock",
        &format!("driver_block:{id}"),
        json!({"group_id": row.device_group_id, "update_id": row.update_id,
               "driver_class": row.driver_class, "provider": row.provider}),
    )
    .await?;
    tx.commit().await?;
    if let Err(e) = sync_all(&st, &actor).await {
        tracing::warn!(error = ?e, "driver policies not brought up to date");
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct LookupList {
    lookups: Vec<db::Lookup>,
}

/// `GET /api/v1/drivers/lookups`: the hardware IDs staging searches and what each found.
pub async fn lookups(State(st): State<AppState>) -> ApiResult<Json<LookupList>> {
    Ok(Json(LookupList {
        lookups: db::lookups(&st.pool, st.tenant_id).await?,
    }))
}

#[derive(Serialize)]
pub struct NeedingHardware {
    name: Option<String>,
    instance_id: String,
    driver: Option<mdm_core::drivers::DriverInUse>,
    /// Windows' problem code; 0 means it works.
    problem: Option<u32>,
}

#[derive(Serialize)]
pub struct NeedingDevice {
    device_id: Uuid,
    /// The device's name; null when it never sent one.
    hostname: Option<String>,
    device_group_id: Option<Uuid>,
    hardware: Option<NeedingHardware>,
}

#[derive(Serialize)]
pub struct DriverDetail {
    driver: db::DriverUpdate,
    /// Devices the driver is an update for.
    devices: Vec<NeedingDevice>,
    approvals: Vec<update_approvals::Approval>,
}

/// `GET /api/v1/drivers/{update_id}`: one driver, the devices it is an update for, its approvals.
pub async fn get(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<DriverDetail>> {
    let id = guid(&id)?;
    let d = db::get(&st.pool, st.tenant_id, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let groups = scope_groups(None)?;
    let fleet = db::fleet_hardware(&st.pool, st.tenant_id, groups.as_deref()).await?;
    let blocks = db::blocks(&st.pool, st.tenant_id).await?;
    let (_, needing) = split_blocked(&fleet, &blocks, &d);
    let ids: Vec<Uuid> = fleet
        .iter()
        .map(|h| h.device_id)
        .filter(|id| needing.contains(id))
        .collect();
    let mut names = db::device_names(&st.pool, st.tenant_id, &ids).await?;
    let devices = fleet
        .iter()
        .filter(|h| needing.contains(&h.device_id))
        .map(|h| {
            let hit = h
                .devices
                .iter()
                .find(|x| db::is_update(x, &d, d.version.as_deref().unwrap_or_default()));
            NeedingDevice {
                device_id: h.device_id,
                hostname: names.remove(&h.device_id),
                device_group_id: h.device_group_id,
                hardware: hit.map(|x| NeedingHardware {
                    name: x.name.clone(),
                    instance_id: x.instance_id.clone(),
                    driver: x.driver.clone(),
                    problem: x.problem,
                }),
            }
        })
        .collect();
    let approvals = update_approvals::list(
        &st.pool,
        st.tenant_id,
        Some("driver"),
        Some(&id),
        None,
        true,
        500,
    )
    .await?;
    Ok(Json(DriverDetail {
        driver: d,
        devices,
        approvals,
    }))
}

#[derive(Deserialize)]
pub struct Manual {
    /// The `.cab` uploaded to the content store (`POST /api/v1/content`).
    sha256: String,
    title: String,
    version: String,
    hardware_ids: Vec<String>,
    #[serde(default)]
    driver_class: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    architectures: Vec<String>,
    /// The driver's date (its INF's `DriverVer`).
    #[serde(default)]
    version_date: Option<chrono::NaiveDate>,
}

/// Most hardware IDs a driver carries (in the list and in the Drivers policy).
const MAX_HARDWARE_IDS: usize = 2000;

fn version_ok(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    (1..=4).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 10 && p.bytes().all(|b| b.is_ascii_digit()))
}

fn sha256(s: &str) -> ApiResult<String> {
    let sha = s.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(
            "sha256 is the uploaded file's hash".into(),
        ));
    }
    Ok(sha)
}

/// An uploaded `.cab`, its size and its signature. Only files signed by Microsoft pass (spec
/// approved 2 Dec 2026), read from the store in pieces on a blocking thread.
async fn verified_cab(
    st: &AppState,
    sha: &str,
) -> ApiResult<(i64, std::path::PathBuf, mdm_feeds::authenticode::Verified)> {
    let missing = || ApiError::BadRequest("upload the .cab to the content store first".into());
    let blob = mdm_db::apps::blob(&st.pool, st.tenant_id, sha)
        .await?
        .ok_or_else(missing)?;
    let path = st
        .content
        .as_ref()
        .and_then(|c| c.path(sha))
        .filter(|p| p.exists())
        .ok_or_else(missing)?;
    let (roots, file) = (st.driver_roots.clone(), path.clone());
    let verified = tokio::task::spawn_blocking(move || {
        mdm_feeds::authenticode::verify_cab_file(&file, &roots, chrono::Utc::now())
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(|e| ApiError::BadRequest(format!("driver file refused: {e}")))?;
    Ok((blob.size, path, verified))
}

#[derive(Deserialize)]
pub struct Inspect {
    /// The `.cab` uploaded to the content store (`POST /api/v1/content`).
    sha256: String,
}

/// What an uploaded driver `.cab` says about itself.
#[derive(Serialize)]
pub struct Inspected {
    sha256: String,
    size: i64,
    signer: String,
    signed_at: Option<chrono::DateTime<chrono::Utc>>,
    package: mdm_pkginfo::inf::DriverPackage,
    /// How many hardware IDs the package lists; `package` carries 2000 at most.
    hardware_ids_total: usize,
    devices: InspectedDevices,
    /// Drivers in the list that already use this file.
    existing: Vec<InspectedExisting>,
}

#[derive(Serialize)]
pub struct InspectedDevices {
    /// Devices with the hardware.
    fitting: usize,
    /// Those that run an older driver; absent when the package names no version.
    needing: Option<usize>,
}

#[derive(Serialize)]
pub struct InspectedExisting {
    update_id: String,
    title: String,
    version: Option<String>,
}

/// `POST /api/v1/drivers/inspect`: what an uploaded driver `.cab` says about itself, to fill in
/// `drivers/manual`: its signature is checked first, then its INF files are read for name,
/// version, class, provider, processors and hardware IDs, with how many devices it fits and
/// whether the file was added before. Changes nothing.
pub async fn inspect(
    State(st): State<AppState>,
    Json(b): Json<Inspect>,
) -> ApiResult<Json<Inspected>> {
    let sha = sha256(&b.sha256)?;
    let (size, path, verified) = verified_cab(&st, &sha).await?;
    let package = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
        let file = std::io::BufReader::new(std::fs::File::open(path)?);
        let infs = mdm_wsus::cabx::extract_any(file, |n| n.to_ascii_lowercase().ends_with(".inf"))?;
        Ok(mdm_pkginfo::inf::package(
            infs.iter().map(|(n, d)| (n.as_str(), d.as_slice())),
        ))
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(|e| ApiError::BadRequest(format!("the .cab can't be read: {e}")))?;
    let mut package = package.ok_or_else(|| {
        ApiError::BadRequest("no INF file in the .cab: it isn't a driver package".into())
    })?;
    let groups = scope_groups(None)?;
    let fleet = db::fleet_hardware(&st.pool, st.tenant_id, groups.as_deref()).await?;
    let fits: std::collections::HashSet<Uuid> = fleet
        .iter()
        .filter(|h| db::arch_fits(h.arch.as_deref(), &package.architectures))
        .filter(|h| {
            h.devices
                .iter()
                .any(|d| mdm_core::drivers::match_rank(d, &package.hardware_ids).is_some())
        })
        .map(|h| h.device_id)
        .collect();
    let package_date = package.date.as_ref().map(|d| d.to_string());
    let needing = package.version.as_deref().map(|v| {
        fleet
            .iter()
            .filter(|h| fits.contains(&h.device_id))
            .filter(|h| {
                h.devices.iter().any(|d| {
                    let ids = &package.hardware_ids;
                    mdm_core::drivers::is_update_for(d, ids, v, package_date.as_deref())
                })
            })
            .count()
    });
    // Display drivers can list more IDs than a driver may carry: keep the fleet's own first.
    let total = package.hardware_ids.len();
    if total > MAX_HARDWARE_IDS {
        let own: std::collections::HashSet<String> = fleet
            .iter()
            .flat_map(|h| &h.devices)
            .flat_map(|d| d.hardware_ids.iter().chain(&d.compatible_ids))
            .map(|i| mdm_core::drivers::norm_id(i))
            .collect();
        package.hardware_ids.sort_by_key(|i| !own.contains(i));
        package.hardware_ids.truncate(MAX_HARDWARE_IDS);
    }
    let existing = db::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|d| d.file_sha256.as_deref() == Some(&sha))
        .map(|d| InspectedExisting {
            update_id: d.update_id,
            title: d.title,
            version: d.version,
        })
        .collect();
    Ok(Json(Inspected {
        sha256: sha,
        size,
        signer: verified.signer,
        signed_at: verified.signed_at,
        package,
        hardware_ids_total: total,
        devices: InspectedDevices {
            fitting: fits.len(),
            needing,
        },
        existing,
    }))
}

/// `DELETE /api/v1/drivers/{update_id}`: remove a driver that was added by hand and isn't
/// approved, offered or being rolled back anywhere. Its file goes with the next cleanup.
pub async fn remove(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let id = guid(&id)?;
    let d = db::get(&st.pool, st.tenant_id, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if d.found_for != db::MANUAL {
        return Err(ApiError::Conflict(
            "only drivers added by hand can be removed".into(),
        ));
    }
    let mut tx = st.pool.begin().await?;
    if !db::remove_manual(&mut tx, st.tenant_id, &id).await? {
        return Err(ApiError::Conflict(
            "the driver is approved, offered or being rolled back for a group: revoke that first"
                .into(),
        ));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "driver.remove",
        &format!("driver:{id}"),
        json!({"title": d.title, "version": d.version, "sha256": d.file_sha256}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct AddedDriver {
    driver: Option<db::DriverUpdate>,
}

/// `POST /api/v1/drivers/manual`: add a driver by hand from a `.cab` uploaded to the content store
/// (a driver package downloaded from the Microsoft Update Catalog or a hardware maker), when
/// lookups can't run (air-gapped sites, or the catalog's pages changed). It is then approved like
/// any other driver. Devices check the package's signatures before installing, and Windows only
/// installs it where its INF fits the hardware.
pub async fn manual(
    State(st): State<AppState>,
    Json(b): Json<Manual>,
) -> ApiResult<(StatusCode, Json<AddedDriver>)> {
    crate::windows_update::refuse_with_own_wsus(&st, "drivers").await?;
    let sha = sha256(&b.sha256)?;
    let title = b.title.trim();
    if title.is_empty() || title.len() > 500 {
        return Err(ApiError::BadRequest("title is 1 to 500 characters".into()));
    }
    if !version_ok(b.version.trim()) {
        return Err(ApiError::BadRequest(
            "version is the driver's version, e.g. 12.19.2.68".into(),
        ));
    }
    let ids: Vec<String> = b
        .hardware_ids
        .iter()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .collect();
    if ids.is_empty()
        || ids.len() > MAX_HARDWARE_IDS
        || ids
            .iter()
            .any(|h| h.len() < 3 || h.len() > 400 || !h.contains('\\'))
    {
        return Err(ApiError::BadRequest(
            r"hardware_ids: 1 to 2000 IDs such as PCI\VEN_8086&DEV_15BB".into(),
        ));
    }
    for (name, v) in [("driver_class", &b.driver_class), ("provider", &b.provider)] {
        if v.as_deref().is_some_and(|s| s.len() > 200) {
            return Err(ApiError::BadRequest(format!(
                "{name} is at most 200 characters"
            )));
        }
    }
    let (size, _, verified) = verified_cab(&st, &sha).await?;
    let update_id = Uuid::new_v4().to_string();
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    db::upsert(
        &mut tx,
        st.tenant_id,
        &db::Candidate {
            update_id: update_id.clone(),
            title: title.into(),
            driver_class: b.driver_class.clone(),
            provider: b.provider.clone(),
            version: Some(b.version.trim().into()),
            version_date: b.version_date,
            architectures: b.architectures.clone(),
            hardware_ids: ids,
            size: Some(size),
            ..Default::default()
        },
        db::MANUAL,
    )
    .await?;
    db::set_file(
        &mut tx,
        st.tenant_id,
        &update_id,
        "manual",
        None,
        &sha,
        size,
    )
    .await?;
    db::set_signature(
        &mut tx,
        st.tenant_id,
        &update_id,
        Ok((&verified.signer, verified.signed_at)),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "driver.add",
        &format!("driver:{update_id}"),
        json!({"title": title, "version": b.version.trim(), "sha256": sha,
               "signer": verified.signer, "signed_at": verified.signed_at}),
    )
    .await?;
    tx.commit().await?;
    let d = db::get(&st.pool, st.tenant_id, &update_id).await?;
    Ok((StatusCode::CREATED, Json(AddedDriver { driver: d })))
}

#[derive(Deserialize)]
pub struct Approve {
    #[serde(default)]
    group_id: Option<Uuid>,
    /// `install`, `optional` (offered to users in the App store, installed when they ask) or
    /// `uninstall` (roll back to the previous driver).
    #[serde(default = "install")]
    action: String,
    #[serde(default)]
    reason: Option<String>,
}

fn install() -> String {
    "install".into()
}

/// `POST /api/v1/drivers/{update_id}/approve`: approve a driver (or its rollback) for a group or
/// every group. Staging then fetches its file and the group's Drivers policy carries it.
pub async fn approve(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(b): Json<Approve>,
) -> ApiResult<(StatusCode, Json<update_approvals::Approval>)> {
    let id = guid(&id)?;
    may_approve_for(b.group_id)?;
    if b.action != "uninstall" {
        crate::windows_update::refuse_with_own_wsus(&st, "drivers").await?;
    }
    if !matches!(b.action.as_str(), "install" | "optional" | "uninstall") {
        return Err(ApiError::BadRequest(
            "action is install, optional or uninstall".into(),
        ));
    }
    let d = db::get(&st.pool, st.tenant_id, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if b.action != "uninstall" {
        if db::blocked(&db::blocks(&st.pool, st.tenant_id).await?, &d, b.group_id) {
            return Err(ApiError::Conflict(
                "this driver is blocked there (Driver updates, Blocked drivers): lift the block first"
                    .into(),
            ));
        }
        let values = st.settings.get(&st.pool, st.tenant_id).await?;
        let max = values.int("drivers.cache_max_gb") << 30;
        if max == 0 {
            return Err(ApiError::Conflict(
                "driver delivery is off (Settings: Driver updates, space for driver files is 0)"
                    .into(),
            ));
        }
        let size = d.file_size.or(d.size).unwrap_or(0);
        if size > values.int("drivers.cache_max_file_mb") << 20 {
            return Err(ApiError::Conflict(format!(
                "the driver is {} MB, larger than the largest driver file allowed (Settings: Driver updates)",
                size >> 20
            )));
        }
        let used = db::cache_bytes(&st.pool, st.tenant_id).await?;
        let already = d.file_sha256.is_some()
            && update_approvals::list(
                &st.pool,
                st.tenant_id,
                Some("driver"),
                Some(&id),
                None,
                false,
                1,
            )
            .await?
            .iter()
            .any(|a| a.action != "uninstall");
        if !already && used + size > max {
            return Err(ApiError::Conflict(format!(
                "the driver files kept would take {} MB of the {} MB allowed (Settings: Driver updates); roll back or revoke other drivers first",
                (used + size) >> 20,
                max >> 20
            )));
        }
    }
    let reason = b
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| r.chars().take(500).collect::<String>());
    let mut tx = st.pool.begin().await?;
    if let Some(g) = b.group_id {
        if !groups::exists(&mut tx, st.tenant_id, g).await? {
            return Err(ApiError::NotFound);
        }
    }
    let actor = crate::rbac::actor();
    let rule = reason
        .as_ref()
        .map(|r| format!("approved by an admin: {r}"));
    let (row, old) = update_approvals::put(
        &mut tx,
        st.tenant_id,
        &update_approvals::NewApproval {
            item_kind: "driver",
            item_id: &id,
            group_id: b.group_id,
            action: &b.action,
            route: "agent",
            deadline: None,
            rule: rule.as_deref(),
        },
        &actor,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "driver.approve",
        &format!("driver:{id}"),
        json!({"id": row.id, "group_id": b.group_id, "action": b.action, "reason": reason,
               "title": d.title, "version": d.version, "replaces": old.as_ref().map(|o| o.id)}),
    )
    .await?;
    tx.commit().await?;
    // Groups pick it up now if the file is already kept, otherwise once staging fetched it.
    if let Err(e) = sync_all(&st, &actor).await {
        tracing::warn!(error = ?e, "driver policies not brought up to date");
    }
    Ok((StatusCode::CREATED, Json(row)))
}

/// The `windows.driver_updates@1` value for a group: its effective driver approvals without blocked
/// drivers (their rollbacks stay), installs only once their file is kept, sorted by update ID so the value (and the policy) only changes when an
/// approval or file does.
async fn group_value(st: &AppState, group_id: Uuid, blocks: &[db::Block]) -> ApiResult<Value> {
    let mut conn = st.pool.acquire().await?;
    let approvals: Vec<update_approvals::Approval> =
        update_approvals::active_for_groups(&mut conn, st.tenant_id, &[group_id])
            .await?
            .into_iter()
            .filter(|a| a.item_kind == "driver")
            .collect();
    drop(conn);
    let mut items = Vec::new();
    for a in approvals {
        let Some(d) = db::get(&st.pool, st.tenant_id, &a.item_id).await? else {
            continue;
        };
        let Some(version) = d.version.clone() else {
            continue;
        };
        if a.action != "uninstall" && db::blocked(blocks, &d, Some(group_id)) {
            continue;
        }
        let mut item = json!({
            "update_id": d.update_id,
            "title": d.title,
            "version": version,
            "hardware_ids": d.hardware_ids,
            "action": a.action,
        });
        // Agents compare it with the date of the driver in use; older ones only the version.
        if let Some(day) = d.version_date {
            item["version_date"] = json!(day.to_string());
        }
        if let Some(c) = &d.driver_class {
            item["class"] = json!(c);
        }
        if let Some(p) = &d.provider {
            item["provider"] = json!(p);
        }
        match (&a.action[..], &d.file_sha256) {
            ("install" | "optional", Some(sha)) => {
                item["sha256"] = json!(sha);
                item["size"] = json!(d.file_size.unwrap_or(0));
            }
            ("install" | "optional", None) => continue, // not fetched yet
            _ => {}
        }
        items.push(item);
    }
    items.sort_by(|a, b| a["update_id"].as_str().cmp(&b["update_id"].as_str()));
    Ok(json!({"exclude_from_windows_update": true, "drivers": items}))
}

async fn lock_group(conn: &mut sqlx::PgConnection, group_id: Uuid) -> ApiResult<()> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('drivers_managed:' || $1::text, 0))",
    )
    .bind(group_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Bring one group's Drivers policy in line with its approvals: created the first time the group
/// has an approved driver to deliver or a block, a new signed version when the list changed, kept
/// assigned at priority 0. A policy made only for a block lets Windows Update install drivers again
/// once no block is left; one that delivered drivers keeps that off, as it always did.
pub async fn sync_group(st: &AppState, group_id: Uuid, actor: &str) -> ApiResult<bool> {
    let mut all_blocks = db::blocks(&st.pool, st.tenant_id).await?;
    all_blocks.retain(|b| b.applies_to(Some(group_id)));
    // Windows' rules decide the Windows setting; Linux and FreeBSD blocks only hold packages.
    let blocks: Vec<db::Block> = all_blocks
        .iter()
        .filter(|b| b.platform == "windows")
        .cloned()
        .collect();
    let mut value = group_value(st, group_id, &blocks).await?;
    // Linux and FreeBSD driver packages (docs/design/driver-updates-on-every-platform.md), kept
    // in the stored value beside Windows' list so a change to either makes a new version.
    let packages = crate::driver_packages::group_settings(st, group_id, &all_blocks).await?;
    // Firmware of Linux devices (docs/design/linux-firmware-updates-fwupd.md), kept there too.
    let firmware = crate::firmware::group_setting(st, group_id).await?;
    let mut conn = st.pool.acquire().await?;
    let existing = db::managed_policy(&mut conn, st.tenant_id, group_id).await?;
    drop(conn);
    let empty = value["drivers"].as_array().is_none_or(|a| a.is_empty())
        && packages.is_empty()
        && firmware.is_none();
    if existing.is_none() && empty && all_blocks.is_empty() {
        return Ok(false);
    }
    let for_block = empty && existing.as_ref().is_none_or(|m| m.for_block);
    if for_block && blocks.is_empty() {
        value["exclude_from_windows_update"] = json!(false);
    }
    if !packages.is_empty() {
        value["packages"] = json!(packages);
    }
    if let Some(f) = firmware {
        value["firmware"] = f;
    }
    if st.signer.is_none() {
        return Err(ApiError::Unavailable(
            "drivers are delivered in a signed policy: the server needs MDM_KEK".into(),
        ));
    }
    let policy_id = match &existing {
        Some(m) => m.policy_id,
        None => create_managed(st, group_id, for_block, actor).await?,
    };
    let mut tx = st.pool.begin().await?;
    lock_group(&mut tx, group_id).await?;
    let current = db::managed_policy(&mut tx, st.tenant_id, group_id).await?;
    let assigned = policies::assignments(&mut tx, st.tenant_id, group_id).await?;
    let mut version = assigned
        .iter()
        .find(|a| a.policy_id == policy_id)
        .map(|a| a.version);
    let published = current.as_ref().and_then(|m| m.value.clone());
    let mut changed = false;
    if published.as_ref() != Some(&value) || version.is_none() {
        let latest = policies::get(&st.pool, st.tenant_id, policy_id)
            .await?
            .and_then(|p| p.latest_version);
        let v = if published.as_ref() == Some(&value) && latest.is_some() {
            latest.unwrap_or_default()
        } else {
            changed = true;
            policy::sign_policy_version(st, &mut tx, policy_id, settings_of(&value)?, actor)
                .await?
                .version
        };
        db::store_managed_policy(
            &mut tx,
            st.tenant_id,
            group_id,
            policy_id,
            &value,
            for_block,
        )
        .await?;
        version = Some(v);
    }
    let version = version.unwrap_or_default();
    let unchanged = assigned
        .iter()
        .any(|a| a.policy_id == policy_id && a.version == version && a.priority == 0);
    if !unchanged {
        let mut items: Vec<(Uuid, i64, i32)> = assigned
            .iter()
            .filter(|a| a.policy_id != policy_id)
            .map(|a| (a.policy_id, a.version, a.priority))
            .collect();
        items.push((policy_id, version, 0));
        policy::sign_group_assignments(st, &mut tx, group_id, &items, actor).await?;
        changed = true;
    }
    tx.commit().await?;
    Ok(changed)
}

/// The policy's settings from the stored value: Windows' list, and one setting per Linux or
/// FreeBSD driver package (with its platform, so other devices drop it in the merge).
fn settings_of(value: &Value) -> ApiResult<Vec<Setting>> {
    let mut win = value.clone();
    let packages = win
        .as_object_mut()
        .and_then(|o| o.remove("packages"))
        .and_then(|p| p.as_array().cloned())
        .unwrap_or_default();
    let firmware = win.as_object_mut().and_then(|o| o.remove("firmware"));
    let mut out = vec![json!({"type": SETTING_TYPE, "value": win})];
    if let Some(f) = firmware {
        out.push(json!({
            "type": mdm_core::fwupd::SETTING_TYPE,
            "platforms": ["linux"],
            "value": f,
        }));
    }
    let mut ids = std::collections::BTreeSet::new();
    for p in packages {
        let platform = if p["format"] == "pkg" {
            "freebsd"
        } else {
            "linux"
        };
        out.push(json!({
            "type": crate::driver_packages::SETTING_TYPE,
            "id": package_setting_id(&p, &mut ids),
            "platforms": [platform],
            "value": p,
        }));
    }
    out.into_iter()
        .map(|s| serde_json::from_value(s).map_err(|e| ApiError::Internal(e.into())))
        .collect()
}

/// A package setting's ID, the same from one version of the policy to the next: a hold and the
/// install that follows when the block is lifted must not share one, or the agent sees a changed
/// value instead of a dropped hold and never lifts it. A second setting for the same package and
/// role (another feed) gets a number.
fn package_setting_id(p: &Value, ids: &mut std::collections::BTreeSet<String>) -> String {
    let package = p["package_name"].as_str().unwrap_or_default();
    let role = if p["action"] == "hold" { "hold" } else { "pkg" };
    let base = format!("driver-{role}-{package}");
    let mut id = base.clone();
    let mut n = 2;
    while !ids.insert(id.clone()) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

async fn create_managed(
    st: &AppState,
    group_id: Uuid,
    for_block: bool,
    actor: &str,
) -> ApiResult<Uuid> {
    let name = groups::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|g| g.id == group_id)
        .map(|g| g.name)
        .ok_or(ApiError::NotFound)?;
    let mut tx = st.pool.begin().await?;
    lock_group(&mut tx, group_id).await?;
    if let Some(m) = db::managed_policy(&mut tx, st.tenant_id, group_id).await? {
        return Ok(m.policy_id);
    }
    let description = "Kept by the Driver updates page. Approve or roll back drivers there.";
    let mut candidate = policy_name(&name);
    let mut n = 1;
    let p = loop {
        let mut sp = sqlx::Acquire::begin(&mut *tx).await?;
        match policies::create(&mut sp, st.tenant_id, &candidate, Some(description), actor).await {
            Ok(p) => {
                sp.commit().await?;
                break p;
            }
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() && n < 20 => {
                sp.rollback().await?;
                n += 1;
                candidate = format!("{} ({n})", policy_name(&name));
            }
            Err(e) => return Err(e.into()),
        }
    };
    db::store_managed_policy(
        &mut tx,
        st.tenant_id,
        group_id,
        p.id,
        &Value::Null,
        for_block,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        actor,
        "policy.create",
        &format!("policy:{}", p.id),
        json!({"name": candidate, "managed_by": "drivers", "device_group_id": group_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(p.id)
}

/// Every group (after an approval, and from the update engine's round once staging fetched a
/// file). Returns how many groups got a new policy version or assignment.
pub async fn sync_all(st: &AppState, actor: &str) -> ApiResult<usize> {
    let mut n = 0;
    for g in groups::list(&st.pool, st.tenant_id).await? {
        if sync_group(st, g.id, actor).await? {
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod package_id_tests {
    use super::*;

    #[test]
    fn a_hold_and_an_install_never_share_an_id() {
        let mut ids = std::collections::BTreeSet::new();
        let hold = json!({"package_name": "sl", "action": "hold"});
        let inst = json!({"package_name": "sl", "action": "install"});
        assert_eq!(package_setting_id(&hold, &mut ids), "driver-hold-sl");
        assert_eq!(package_setting_id(&inst, &mut ids), "driver-pkg-sl");
        assert_eq!(package_setting_id(&inst, &mut ids), "driver-pkg-sl-2");
        // A later policy without the hold gives the install the same ID as before.
        let mut later = std::collections::BTreeSet::new();
        assert_eq!(package_setting_id(&inst, &mut later), "driver-pkg-sl");
    }
}
