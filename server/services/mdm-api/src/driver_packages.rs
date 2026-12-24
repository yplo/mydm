// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/drivers/packages`: driver packages for Linux and FreeBSD
//! (docs/design/driver-updates-on-every-platform.md).
//!
//! A driver package is a feed package whose kernel modules serve hardware: declared by the package
//! (staging stores Debian `Modaliases:` and rpm `modalias(...)` as `driver_package_hardware`) or
//! linked to a reported hardware ID by hand (`driver_package_links`, FreeBSD's packages declare
//! nothing). The list shows only packages some device of that platform reports hardware for, and
//! counts only that platform's devices of the package's style and release: rules never cross
//! platforms (owner, 21 Dec 2026).
//!
//! Approving a version (`update_approvals`, kind `driver`, item `pkg:<feed>:<package>:<version>`)
//! tracks the package as an app if it isn't, so staging downloads and checks it like any tracked
//! package; once that version is converted, the group's Drivers policy carries it as a
//! `desktop.driver_package@1` setting (crate::drivers::sync_group). Blocks of a package become a
//! hold on the devices.
//!
//! Permissions as the Windows driver routes: reading `app.view`, approving, linking and the Secure
//! Boot mark `app.update.approve` (and for one group `policy.publish` and `group.assign` in scope).

use crate::{update_approvals::may_approve_for, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use mdm_db::driver_packages as db;
use mdm_db::{audit, drivers as win, groups, update_approvals};
use mdm_feeds::FeedKind;
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// A required text field: present and at most `max` characters.
fn nonempty(field: &str, value: &str, max: usize) -> ApiResult<()> {
    if value.is_empty() {
        return Err(ApiError::BadRequest(format!("`{field}` is required")));
    }
    check_len(field, Some(value), max)
}

/// The setting type a group's Drivers policy carries per package.
pub const SETTING_TYPE: &str = "desktop.driver_package@1";

fn platform(p: &str) -> ApiResult<&'static str> {
    match p {
        "linux" => Ok("linux"),
        "freebsd" => Ok("freebsd"),
        _ => Err(ApiError::BadRequest(
            "platform is linux or freebsd (Windows drivers are under /api/v1/drivers)".into(),
        )),
    }
}

#[derive(Deserialize)]
pub struct ListQuery {
    platform: String,
    #[serde(default)]
    group_id: Option<Uuid>,
}

/// One package in the list.
#[derive(Serialize)]
pub struct PackageRow {
    #[serde(flatten)]
    offer: db::Offer,
    /// The approval item ID.
    item_id: String,
    /// Devices with hardware it serves (of its style and release).
    devices_with_hardware: usize,
    /// Devices it is an update for.
    devices_needing: usize,
    /// Devices that keep a working driver from elsewhere it would otherwise update.
    devices_keeping_own: usize,
    signed_for_secure_boot: bool,
    /// Blocked for every group (`true`), or for some (`group_ids`).
    blocked_everywhere: bool,
    blocked_groups: Vec<Uuid>,
    approvals: Vec<update_approvals::Approval>,
}

#[derive(Serialize)]
pub struct PackageList {
    platform: String,
    /// Devices of the platform that report their hardware.
    reporting: usize,
    packages: Vec<PackageRow>,
}

/// `GET /api/v1/drivers/packages?platform=linux|freebsd[&group_id=]`: driver packages for
/// hardware this platform's devices report, with how many devices each is an update for.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<PackageList>> {
    let p = platform(&q.platform)?;
    let groups = match (q.group_id, crate::rbac::scope()) {
        (Some(g), _) => Some(vec![g]),
        (None, Some(s)) => Some(s),
        (None, None) => None,
    };
    let fleet = db::fleet(&st.pool, st.tenant_id, p, groups.as_deref()).await?;
    let offers = db::offers_in_use(&fleet, db::offers(&st.pool, st.tenant_id, p).await?);
    let blocks: Vec<win::Block> = win::blocks(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|b| b.platform == p)
        .collect();
    let mut rows = vec![];
    for offer in offers {
        let item_id = db::item_id(offer.feed_id, &offer.package_id, &offer.version);
        let approvals = update_approvals::list(
            &st.pool,
            st.tenant_id,
            Some("driver"),
            Some(&item_id),
            None,
            false,
            100,
        )
        .await?;
        let covering: Vec<&win::Block> = blocks
            .iter()
            .filter(|b| b.package.is_none() || b.package.as_deref() == Some(&offer.package_id))
            .filter(|b| b.update_id.is_none() && b.driver_class.is_none() && b.provider.is_none())
            .collect();
        rows.push(PackageRow {
            devices_with_hardware: db::devices_with_hardware(&fleet, &offer),
            devices_needing: db::devices_needing(&fleet, &offer).len(),
            devices_keeping_own: db::devices_with_own_driver(&fleet, &offer),
            signed_for_secure_boot: db::signed_for_secure_boot(
                &st.pool,
                st.tenant_id,
                offer.feed_id,
                &offer.package_id,
            )
            .await?,
            blocked_everywhere: covering.iter().any(|b| b.device_group_id.is_none()),
            blocked_groups: covering.iter().filter_map(|b| b.device_group_id).collect(),
            approvals,
            item_id,
            offer,
        });
    }
    Ok(Json(PackageList {
        platform: p.into(),
        reporting: fleet.len(),
        packages: rows,
    }))
}

#[derive(Deserialize)]
pub struct Approve {
    feed_id: Uuid,
    package_id: String,
    version: String,
    #[serde(default)]
    group_id: Option<Uuid>,
    /// `install`, or `uninstall` (roll back: remove it where MyDM installed it).
    #[serde(default = "install")]
    action: String,
    /// Mark the package's modules as signed with a key the firmware trusts.
    #[serde(default)]
    signed_for_secure_boot: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

fn install() -> String {
    "install".into()
}

/// `POST /api/v1/drivers/packages/approve`: approve a driver package version (or its rollback)
/// for a group or every group. The package is tracked if it isn't, so staging fetches and checks
/// it; the groups' Drivers policies carry it once it is converted.
pub async fn approve(
    State(st): State<AppState>,
    Json(b): Json<Approve>,
) -> ApiResult<(StatusCode, Json<update_approvals::Approval>)> {
    may_approve_for(b.group_id)?;
    if !matches!(b.action.as_str(), "install" | "uninstall") {
        return Err(ApiError::BadRequest(
            "action is install or uninstall".into(),
        ));
    }
    let package = b.package_id.trim();
    let version = b.version.trim();
    nonempty("package_id", package, 200)?;
    nonempty("version", version, 100)?;
    let feed = mdm_db::app_updates::feed(&st.pool, st.tenant_id, b.feed_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("no such feed".into()))?;
    let kind = FeedKind::parse(&feed.kind);
    let p = match kind {
        FeedKind::Apt | FeedKind::Rpm => "linux",
        FeedKind::Freebsd => "freebsd",
        _ => {
            return Err(ApiError::BadRequest(
                "driver packages come from apt, rpm or FreeBSD feeds".into(),
            ))
        }
    };
    // Only a package this platform's devices have hardware for, at the feed's version.
    let fleet = db::fleet(&st.pool, st.tenant_id, p, None).await?;
    let offer = db::offers_in_use(&fleet, db::offers(&st.pool, st.tenant_id, p).await?)
        .into_iter()
        .find(|o| o.feed_id == b.feed_id && o.package_id == package)
        .ok_or_else(|| {
            ApiError::Conflict(
                "no device reports hardware this package serves (declared or linked)".into(),
            )
        })?;
    if b.action == "install" && offer.version != version {
        return Err(ApiError::Conflict(format!(
            "the feed offers {} {}, not {version}",
            offer.package_id, offer.version
        )));
    }
    if b.action == "install" {
        let blocked = win::blocks(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .any(|bl| {
                bl.platform == p
                    && bl.applies_to(b.group_id)
                    && bl.update_id.is_none()
                    && (bl.package.is_none() || bl.package.as_deref() == Some(package))
            });
        if blocked {
            return Err(ApiError::Conflict(
                "this driver package is blocked there: lift the block first".into(),
            ));
        }
    }
    let reason = b
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| r.chars().take(500).collect::<String>());
    // Track it so staging fetches and checks the package, as for any app.
    if b.action == "install"
        && db::tracked_source(&st.pool, st.tenant_id, b.feed_id, package)
            .await?
            .is_none()
    {
        let src: crate::app_updates::NewSource = serde_json::from_value(json!({
            "feed_id": b.feed_id, "package_id": package, "approval": "manual",
            "quarantine_days": 0, "min_watch_hours": 0, "prefs": {"driver": true},
        }))
        .map_err(|e| ApiError::Internal(e.into()))?;
        crate::app_updates::track_source(&st, src).await?;
        crate::app_approve::after_add(&st).await;
    }
    let item_id = db::item_id(b.feed_id, package, version);
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if let Some(g) = b.group_id {
        if !groups::exists(&mut tx, st.tenant_id, g).await? {
            return Err(ApiError::NotFound);
        }
    }
    if let Some(signed) = b.signed_for_secure_boot {
        db::set_signed_for_secure_boot(&mut tx, st.tenant_id, b.feed_id, package, signed, &actor)
            .await?;
    }
    let rule = reason
        .as_ref()
        .map(|r| format!("approved by an admin: {r}"));
    let (row, old) = update_approvals::put(
        &mut tx,
        st.tenant_id,
        &update_approvals::NewApproval {
            item_kind: "driver",
            item_id: &item_id,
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
        &format!("driver:{item_id}"),
        json!({"id": row.id, "platform": p, "feed": feed.name, "package_id": package,
               "version": version, "group_id": b.group_id, "action": b.action,
               "signed_for_secure_boot": b.signed_for_secure_boot, "reason": reason,
               "replaces": old.as_ref().map(|o| o.id)}),
    )
    .await?;
    tx.commit().await?;
    if let Err(e) = crate::drivers::sync_all(&st, &actor).await {
        tracing::warn!(error = ?e, "driver policies not brought up to date");
    }
    Ok((StatusCode::CREATED, Json(row)))
}

/// The `desktop.driver_package@1` settings of a group: its approved driver packages whose version
/// staging has converted, and a hold per package blocked for the group. Sorted, so the policy
/// only changes when an approval, a block or a file does.
pub async fn group_settings(
    st: &AppState,
    group_id: Uuid,
    blocks: &[win::Block],
) -> ApiResult<Vec<Value>> {
    let mut conn = st.pool.acquire().await?;
    let approvals: Vec<update_approvals::Approval> =
        update_approvals::active_for_groups(&mut conn, st.tenant_id, &[group_id])
            .await?
            .into_iter()
            .filter(|a| a.item_kind == "driver")
            .collect();
    drop(conn);
    let mut out = vec![];
    for a in approvals {
        let Some((feed_id, package, version)) = db::parse_item_id(&a.item_id) else {
            continue;
        };
        let blocked = blocks.iter().any(|b| {
            b.platform != "windows"
                && b.update_id.is_none()
                && (b.package.is_none() || b.package.as_deref() == Some(package.as_str()))
        });
        if a.action != "uninstall" && blocked {
            continue;
        }
        // The hardware: declared by this version, or linked by hand.
        let Some(feed) = mdm_db::app_updates::feed(&st.pool, st.tenant_id, feed_id).await? else {
            continue;
        };
        let p = match FeedKind::parse(&feed.kind) {
            FeedKind::Freebsd => "freebsd",
            _ => "linux",
        };
        let Some(offer) = db::offers(&st.pool, st.tenant_id, p)
            .await?
            .into_iter()
            .find(|o| o.feed_id == feed_id && o.package_id == package)
        else {
            continue;
        };
        let Some((_, converted)) =
            db::converted(&st.pool, st.tenant_id, feed_id, &package, &version).await?
        else {
            continue; // not fetched yet
        };
        let mut v = json!({
            "name": converted["name"].as_str().unwrap_or(&package),
            "action": if a.action == "uninstall" { "remove" } else { "install" },
            "format": offer.style,
            "version": version,
            "package_name": package,
            "hardware": offer.patterns,
            "release": offer.release,
            "signed_for_secure_boot":
                db::signed_for_secure_boot(&st.pool, st.tenant_id, feed_id, &package).await?,
        });
        if converted["mdm"].is_object() {
            v["mdm"] = converted["mdm"].clone();
        }
        // The approval install plans check (mdm_core::install_plan::driver_package_item).
        if v["mdm"].is_object() {
            v["mdm"]["approval"] = json!(db::item_id(feed_id, &package, &version));
        }
        if offer.release.is_none() {
            v.as_object_mut().map(|o| o.remove("release"));
        }
        out.push(v);
    }
    // Holds: a blocked package is held where it is installed.
    for b in blocks.iter().filter(|b| b.platform != "windows") {
        let Some(package) = &b.package else { continue };
        let format = held_format(st, &b.platform, package).await?;
        if let Some(format) = format {
            out.push(json!({
                "name": package, "action": "hold", "format": format, "package_name": package,
            }));
        }
    }
    out.sort_by(|a, b| {
        (a["package_name"].as_str(), a["action"].as_str())
            .cmp(&(b["package_name"].as_str(), b["action"].as_str()))
    });
    out.dedup_by(|a, b| a["package_name"] == b["package_name"] && a["action"] == b["action"]);
    Ok(out)
}

/// The package format a hold uses: the style of a feed offering the package on that platform.
async fn held_format(st: &AppState, platform: &str, package: &str) -> ApiResult<Option<String>> {
    Ok(db::offers(&st.pool, st.tenant_id, platform)
        .await?
        .into_iter()
        .find(|o| o.package_id == package)
        .map(|o| o.style))
}

#[derive(Deserialize)]
pub struct NewLink {
    platform: String,
    feed_id: Uuid,
    package_id: String,
    /// A hardware ID a device of the platform reported (or a pattern of it, as modprobe reads).
    hardware_id: String,
}

/// `POST /api/v1/drivers/packages/links`: link a feed package to hardware by hand (packages
/// that declare nothing, FreeBSD's above all). The hardware must be something a device of that
/// platform reports.
pub async fn add_link(
    State(st): State<AppState>,
    Json(b): Json<NewLink>,
) -> ApiResult<(StatusCode, Json<db::Link>)> {
    may_approve_for(None)?;
    let p = platform(&b.platform)?;
    let package = b.package_id.trim();
    let hw = b.hardware_id.trim();
    nonempty("package_id", package, 200)?;
    nonempty("hardware_id", hw, 256)?;
    if hw.len() < 5 {
        return Err(ApiError::BadRequest("hardware_id is too short".into()));
    }
    if hw.contains('\\') || !hw.contains(':') || hw.chars().any(|c| c.is_whitespace()) {
        return Err(ApiError::BadRequest(
            "hardware_id is a Linux or FreeBSD hardware ID such as pci:v00008086d000015BB…".into(),
        ));
    }
    let feed = mdm_db::app_updates::feed(&st.pool, st.tenant_id, b.feed_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("no such feed".into()))?;
    let kind = FeedKind::parse(&feed.kind);
    let style = match (p, kind) {
        ("linux", FeedKind::Apt) => "deb",
        ("linux", FeedKind::Rpm) => "rpm",
        ("freebsd", FeedKind::Freebsd) => "pkg",
        _ => {
            return Err(ApiError::BadRequest(format!(
                "a {} feed has no {p} driver packages",
                feed.kind
            )))
        }
    };
    let fleet = db::fleet(&st.pool, st.tenant_id, p, None).await?;
    let pattern = vec![hw.to_string()];
    let seen = fleet.iter().any(|d| {
        d.hardware
            .devices
            .iter()
            .any(|x| mdm_core::drivers::match_rank(x, &pattern).is_some())
    });
    if !seen {
        return Err(ApiError::Conflict(format!(
            "no {p} device reports hardware {hw}"
        )));
    }
    let release = mdm_feeds::closure::release(kind, &feed.url, &feed.options);
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let row = db::add_link(
        &mut tx,
        st.tenant_id,
        &db::NewLink {
            platform: p,
            feed_id: b.feed_id,
            package_id: package,
            hardware_id: hw,
            style,
            release: release.as_deref(),
        },
        &actor,
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("this package is linked to that hardware already".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "driver.link",
        &format!("driver_link:{}", row.id),
        json!({"platform": p, "feed": feed.name, "package_id": package, "hardware_id": hw}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(row)))
}

#[derive(Serialize)]
pub struct LinkList {
    links: Vec<db::Link>,
}

/// `GET /api/v1/drivers/packages/links`: the links made by hand.
pub async fn links(State(st): State<AppState>) -> ApiResult<Json<LinkList>> {
    Ok(Json(LinkList {
        links: db::links(&st.pool, st.tenant_id).await?,
    }))
}

/// `DELETE /api/v1/drivers/packages/links/{id}`.
pub async fn remove_link(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    may_approve_for(None)?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !db::remove_link(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "driver.unlink",
        &format!("driver_link:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    if let Err(e) = crate::drivers::sync_all(&st, &actor).await {
        tracing::warn!(error = ?e, "driver policies not brought up to date");
    }
    Ok(StatusCode::NO_CONTENT)
}
