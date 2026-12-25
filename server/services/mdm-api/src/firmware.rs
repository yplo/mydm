// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/firmware`: firmware of Linux devices (docs/design/linux-firmware-updates-fwupd.md).
//! Security path: approved firmware is written as root.
//!
//! Staging reads the Linux Vendor Firmware Service's signed list. Here admins see the releases for
//! the parts their devices report, approve one per group (`update_approvals`, item kind
//! `firmware`), and add a cabinet by hand where the server has no internet; it must carry the same
//! signature. An approved release whose file is kept goes into the group's managed policy
//! `Drivers: <group>` as `linux.firmware_updates@1` (crate::drivers). Going back to an older
//! version is an approval of its own that names the versions it goes back from.
//!
//! Permissions: as for drivers, `app.view` to read and `app.update.approve` to approve. An approval
//! is taken back through `DELETE /api/v1/update-approvals/{id}`.

use crate::{update_approvals::may_approve_for, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use mdm_core::fwupd::{self, Action, Fit, Item};
use mdm_db::{audit, firmware as db, groups, update_approvals};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Largest cabinet read by hand; the biggest on the LVFS are a few hundred MB.
const MAX_CAB: i64 = 1 << 30;

#[derive(Deserialize, Default)]
pub struct ListQuery {
    #[serde(default)]
    group_id: Option<Uuid>,
    /// Only releases that are an update for at least one device, or approved somewhere.
    #[serde(default)]
    needed: bool,
}

#[derive(Serialize)]
pub struct FirmwareRow {
    release: db::Release,
    /// Devices it is an update for.
    devices_needing: usize,
    /// Devices with the part, whatever version it runs.
    devices_with_part: usize,
    approvals: Vec<update_approvals::Approval>,
}

#[derive(Serialize)]
pub struct ReportingLinux {
    linux: i64,
    /// Those whose fwupd answered.
    reporting: usize,
}

#[derive(Serialize)]
pub struct FirmwareList {
    firmware: Vec<FirmwareRow>,
    devices: ReportingLinux,
    /// When the maker's list was last read, and what went wrong.
    catalog: db::CatalogStatus,
    /// Whether staging looks for firmware at all (setting `drivers.discovery`).
    discovery: bool,
}

fn groups_in_scope(q: Option<Uuid>) -> ApiResult<Option<Vec<Uuid>>> {
    match (q, crate::rbac::scope()) {
        (Some(g), Some(s)) if !s.contains(&g) => Err(ApiError::NotFound),
        (Some(g), _) => Ok(Some(vec![g])),
        (None, Some(s)) => Ok(Some(s.into_iter().collect())),
        (None, None) => Ok(None),
    }
}

/// The part a release is for and the version it runs.
fn part<'a>(r: &Item, d: &'a db::DeviceFirmware) -> Option<(&'a fwupd::Device, Fit)> {
    let mut seen = None;
    for x in &d.devices {
        match fwupd::fit(r, x, &d.devices) {
            Fit::NotHere => {}
            f @ Fit::Update { .. } => return Some((x, f)),
            f => seen = Some((x, f)),
        }
    }
    seen
}

/// `GET /api/v1/firmware`: releases for the parts the fleet reports, how many devices each is an
/// update for, their approvals, and the state of the maker's list.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<FirmwareList>> {
    let scope = groups_in_scope(q.group_id)?;
    let fleet = db::fleet(&st.pool, st.tenant_id, scope.as_deref()).await?;
    let linux: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM devices WHERE tenant_id = $1 AND status <> 'retired'
            AND platform = 'linux' AND ($2::uuid[] IS NULL OR device_group_id = ANY($2))",
    )
    .bind(st.tenant_id)
    .bind(scope.as_deref())
    .fetch_one(&st.pool)
    .await?;
    let approvals = update_approvals::list(
        &st.pool,
        st.tenant_id,
        Some(db::KIND),
        None,
        None,
        false,
        10_000,
    )
    .await?;
    let mut firmware = vec![];
    for release in db::list(&st.pool, st.tenant_id).await? {
        let item = release.item(Action::Install, vec![], None);
        let (mut needing, mut with) = (0, 0);
        for d in &fleet {
            if let Some((_, f)) = part(&item, d) {
                with += 1;
                needing += usize::from(matches!(f, Fit::Update { .. }));
            }
        }
        let own: Vec<_> = approvals
            .iter()
            .filter(|a| a.item_id == release.release_id)
            .cloned()
            .collect();
        if q.needed && needing == 0 && own.is_empty() {
            continue;
        }
        firmware.push(FirmwareRow {
            devices_needing: needing,
            devices_with_part: with,
            approvals: own,
            release,
        });
    }
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    Ok(Json(FirmwareList {
        firmware,
        devices: ReportingLinux {
            linux,
            reporting: fleet.len(),
        },
        catalog: db::status(&st.pool, st.tenant_id).await?,
        discovery: values.bool("drivers.discovery"),
    }))
}

#[derive(Serialize)]
pub struct PartDevice {
    device_id: Uuid,
    hostname: Option<String>,
    device_group_id: Option<Uuid>,
    part: String,
    /// The version it runs, written as the release writes its own; absent when it can't be told.
    version: Option<String>,
    /// `update`, `current` or `unclear` (fwupd can't update it, or its version can't be compared).
    state: &'static str,
    /// What fwupd says about its last update.
    last: Option<fwupd::Outcome>,
}

#[derive(Serialize)]
pub struct FirmwareDetail {
    release: db::Release,
    devices: Vec<PartDevice>,
    approvals: Vec<update_approvals::Approval>,
}

/// `GET /api/v1/firmware/{release_id}`: one release, the devices with the part and what they run,
/// and its approvals, also those taken back.
pub async fn get(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<FirmwareDetail>> {
    let release = db::get(&st.pool, st.tenant_id, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let scope = groups_in_scope(None)?;
    let item = release.item(Action::Install, vec![], None);
    let devices = db::fleet(&st.pool, st.tenant_id, scope.as_deref())
        .await?
        .iter()
        .filter_map(|d| {
            let (x, f) = part(&item, d)?;
            Some(PartDevice {
                device_id: d.device_id,
                hostname: d.hostname.clone(),
                device_group_id: d.device_group_id,
                part: x.name.clone(),
                version: fwupd::installed_version(x, &release.version_format),
                state: match f {
                    Fit::Update { .. } => "update",
                    Fit::Nothing => "current",
                    _ => "unclear",
                },
                last: x.last.clone(),
            })
        })
        .collect();
    let approvals = update_approvals::list(
        &st.pool,
        st.tenant_id,
        Some(db::KIND),
        Some(&id),
        None,
        true,
        500,
    )
    .await?;
    Ok(Json(FirmwareDetail {
        release,
        devices,
        approvals,
    }))
}

fn install() -> String {
    "install".into()
}

#[derive(Deserialize)]
pub struct Approve {
    release_id: String,
    #[serde(default)]
    group_id: Option<Uuid>,
    /// `install`, `optional` (offered in the App Store) or `downgrade`.
    #[serde(default = "install")]
    action: String,
    /// `downgrade`: the versions it goes back from.
    #[serde(default)]
    from_versions: Vec<String>,
    #[serde(default)]
    reason: Option<String>,
}

fn action(s: &str) -> Option<Action> {
    match s {
        "install" => Some(Action::Install),
        "optional" => Some(Action::Optional),
        "downgrade" => Some(Action::Downgrade),
        _ => None,
    }
}

/// `POST /api/v1/firmware/approve`: approve a release for a group or every group. Staging then
/// fetches its file and the group's Drivers policy carries it. Approving again allows devices
/// where it failed one more attempt.
pub async fn approve(
    State(st): State<AppState>,
    Json(b): Json<Approve>,
) -> ApiResult<(StatusCode, Json<update_approvals::Approval>)> {
    may_approve_for(b.group_id)?;
    let bad = |m: &str| ApiError::BadRequest(m.into());
    let act = action(&b.action).ok_or_else(|| bad("action is install, optional or downgrade"))?;
    let release = db::get(&st.pool, st.tenant_id, &b.release_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut from: Vec<String> = b
        .from_versions
        .iter()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect();
    from.sort();
    from.dedup();
    if act == Action::Downgrade {
        if from.is_empty() || from.len() > 100 || from.iter().any(|v| v.len() > 100) {
            return Err(bad(
                "going back names 1 to 100 versions in `from_versions` it goes back from",
            ));
        }
        let format = &release.version_format;
        if from
            .iter()
            .any(|v| !fwupd::compare(v, &release.version, format).is_gt())
        {
            return Err(bad("`from_versions` are newer than the release itself"));
        }
    } else if !from.is_empty() {
        return Err(bad("`from_versions` is for `downgrade`"));
    }
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    if values.int("drivers.cache_max_gb") == 0 {
        return Err(ApiError::Conflict(
            "driver delivery is off (Settings: Driver updates, space for driver files is 0)".into(),
        ));
    }
    if release.file_sha256.is_none() && release.size > values.int("drivers.cache_max_file_mb") << 20
    {
        return Err(ApiError::Conflict(format!(
            "the firmware is {} MB, larger than the largest driver file allowed (Settings: Driver updates)",
            release.size >> 20
        )));
    }
    if release.file_sha256.is_none() && release.url.is_none() {
        return Err(ApiError::Conflict(
            "the file of this release is gone: add it again by hand".into(),
        ));
    }
    let new = release.item(act, from.clone(), None);
    let mut tx = st.pool.begin().await?;
    if let Some(g) = b.group_id {
        if !groups::exists(&mut tx, st.tenant_id, g).await? {
            return Err(ApiError::NotFound);
        }
    }
    // Another approval that would undo this one, and the other way round, without end.
    for (a, other) in active_items(&st, &mut tx).await? {
        let same = a.item_id == b.release_id && a.group_id == b.group_id;
        let meets = a.group_id.is_none() || b.group_id.is_none() || a.group_id == b.group_id;
        if !same && meets && db::opposed(&new, &other) {
            return Err(ApiError::Conflict(format!(
                "{} {} is approved as well, and one would undo the other: revoke that first",
                other.name.as_deref().unwrap_or(&other.release_id),
                other.version
            )));
        }
    }
    let reason = b
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| r.chars().take(500).collect::<String>());
    let rule = reason
        .as_ref()
        .map(|r| format!("approved by an admin: {r}"));
    let actor = crate::rbac::actor();
    let na = update_approvals::NewApproval {
        item_kind: db::KIND,
        item_id: &b.release_id,
        group_id: b.group_id,
        action: &b.action,
        route: "agent",
        deadline: None,
        rule: rule.as_deref(),
    };
    let (row, old) = if act == Action::Downgrade {
        db::put_downgrade(&mut tx, st.tenant_id, &na, &from, &actor).await?
    } else {
        let (row, old) = update_approvals::put(&mut tx, st.tenant_id, &na, &actor).await?;
        (row, old.map(|o| o.id))
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "firmware.approve",
        &format!("firmware:{}", b.release_id),
        json!({"id": row.id, "group_id": b.group_id, "action": b.action, "from_versions": from,
               "reason": reason, "name": release.name, "version": release.version,
               "replaces": old}),
    )
    .await?;
    tx.commit().await?;
    // Groups pick it up now if the file is already kept, otherwise once staging fetched it.
    if let Err(e) = crate::drivers::sync_all(&st, &actor).await {
        tracing::warn!(error = ?e, "driver policies not brought up to date");
    }
    Ok((StatusCode::CREATED, Json(row)))
}

/// Every active approval with its entry.
async fn active_items(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
) -> ApiResult<Vec<(update_approvals::Approval, Item)>> {
    let rows = update_approvals::list(
        &st.pool,
        st.tenant_id,
        Some(db::KIND),
        None,
        None,
        false,
        10_000,
    )
    .await?;
    entries(st, conn, rows).await
}

async fn entries(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    rows: Vec<update_approvals::Approval>,
) -> ApiResult<Vec<(update_approvals::Approval, Item)>> {
    let ids: Vec<Uuid> = rows.iter().map(|a| a.id).collect();
    let mut from = db::from_versions(conn, st.tenant_id, &ids).await?;
    let mut out = vec![];
    for a in rows {
        let (Some(act), Some(r)) = (
            action(&a.action),
            db::get(&st.pool, st.tenant_id, &a.item_id).await?,
        ) else {
            continue;
        };
        let item = r.item(act, from.remove(&a.id).unwrap_or_default(), Some(a.id));
        out.push((a, item));
    }
    Ok(out)
}

/// The value of `linux.firmware_updates@1` for a group: its approved firmware whose file is kept,
/// sorted, so the policy changes only when an approval or a file does. `None` without any.
pub async fn group_setting(st: &AppState, group_id: Uuid) -> ApiResult<Option<Value>> {
    let mut conn = st.pool.acquire().await?;
    let rows: Vec<_> = update_approvals::active_for_groups(&mut conn, st.tenant_id, &[group_id])
        .await?
        .into_iter()
        .filter(|a| a.item_kind == db::KIND)
        .collect();
    let mut items = vec![];
    for (a, item) in entries(st, &mut conn, rows).await? {
        let kept = db::get(&st.pool, st.tenant_id, &a.item_id)
            .await?
            .is_some_and(|r| r.file_sha256.is_some());
        if kept {
            items.push(item);
        }
    }
    if items.is_empty() {
        return Ok(None);
    }
    items.sort_by(|a, b| a.release_id.cmp(&b.release_id));
    // More than the setting takes: far beyond what one group's hardware needs.
    items.truncate(500);
    Ok(Some(json!({
        "only_approved": true,
        "min_battery_percent": 30,
        "firmware": items,
    })))
}

#[derive(Deserialize)]
pub struct AddFile {
    /// The `.cab` uploaded to the content store (`POST /api/v1/content`).
    sha256: String,
}

/// `POST /api/v1/firmware/files`: add firmware by hand from a `.cab` uploaded to the content store,
/// for sites without internet. Its description and firmware must be signed by the Linux Vendor
/// Firmware Service. It is then approved like any other release.
pub async fn add_file(
    State(st): State<AppState>,
    Json(b): Json<AddFile>,
) -> ApiResult<(StatusCode, Json<db::Release>)> {
    let missing = || ApiError::BadRequest("upload the .cab to the content store first".into());
    let sha = b.sha256.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest("not a SHA-256".into()));
    }
    let blob = mdm_db::apps::blob(&st.pool, st.tenant_id, &sha)
        .await?
        .ok_or_else(missing)?;
    if blob.size > MAX_CAB {
        return Err(ApiError::BadRequest("firmware is at most 1 GB".into()));
    }
    let path = st
        .content
        .as_ref()
        .and_then(|c| c.path(&sha))
        .filter(|p| p.exists())
        .ok_or_else(missing)?;
    let (roots, hash, size) = (st.firmware_roots.clone(), sha.clone(), blob.size as u64);
    let releases = tokio::task::spawn_blocking(move || {
        let f = std::io::BufReader::new(std::fs::File::open(path)?);
        mdm_feeds::lvfs::read_cabinet(f, &hash, size, &roots, chrono::Utc::now())
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(|e| ApiError::BadRequest(format!("firmware file refused: {e}")))?;
    let r = releases.first().ok_or_else(missing)?;
    let new = db::NewRelease {
        release_id: r.id(),
        component_id: r.component_id.clone(),
        name: r.name.clone(),
        vendor: r.vendor.clone(),
        guids: r.guids.clone(),
        needs_guids: r.needs_guids.clone(),
        version: r.version.clone(),
        version_format: r.version_format.clone(),
        protocol: r.protocol.clone(),
        urgency: r.urgency.clone(),
        released_at: r.released_at,
        notes: r.notes.clone(),
        issues: r.issues.clone(),
        requires: r.requires.clone(),
        url: None,
        cab_digest: sha.clone(),
        size: blob.size,
    };
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    db::upsert(&mut tx, st.tenant_id, &new, "upload").await?;
    db::set_file(&mut tx, st.tenant_id, &new.release_id, &sha).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "firmware.add",
        &format!("firmware:{}", new.release_id),
        json!({"name": new.name, "version": new.version, "sha256": sha}),
    )
    .await?;
    tx.commit().await?;
    let row = db::get(&st.pool, st.tenant_id, &new.release_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok((StatusCode::CREATED, Json(row)))
}
