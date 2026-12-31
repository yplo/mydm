// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Agent and server updates from the console (PLAN.md, "Agent and server updates from the
//! console"; docs/contracts/v1.md §14).
//!
//! - `GET /api/v1/agent-updates`: overview: releases with their rollout, group rules, agent
//!   versions in use, the publisher's index and its packages.
//! - `PUT /api/v1/agent-updates/groups/{id}`: a group's mode, extra delay and pinned version.
//! - `POST /api/v1/agent-updates/now`: Update now for devices or groups (target + command).
//! - `POST /api/v1/agent-updates/releases/{version}/halt|resume`.
//! - `POST /api/v1/agent-source/refresh`, `POST /api/v1/agent-source/packages/{sha256}/fetch`.
//! - `GET|POST /api/v1/server-update`, `POST /api/v1/server-update/{id}/cancel`: the newest
//!   server image the index lists, and an Owner's approval to install it.
//! - `GET /api/v1/server-update/plan`, `POST /api/v1/server-update/{id}/report`: for the host
//!   updater (`deploy/mdm-host-update.sh`), with an API token of a role that has `server.update`.
//!
//! The image's bundled agent packages (`MDM_AGENT_BUNDLE_DIR`, the `-agents` image variant) are
//! read here: [`spawn_bundle`] registers the bundled index and copies a package into the content
//! store when something needs it. Internet sources are staging's.

use crate::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{Timelike, Utc};
use mdm_core::policy::CommandType;
use mdm_core::release::{is_newer, parse_version};
use mdm_core::updates::{self, AgentIndex, IndexSignature, RolloutMode, ServerImage};
use mdm_db::agent_updates as db;
use mdm_db::audit;
use mdm_db::settings::{AUTO_RELEASE, AUTO_RELEASE_WAIT};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

pub use mdm_http::SERVER_VERSION;

/// How long after its last report a started host update still counts as running.
const HOST_UPDATE_HOURS: i64 = 2;

/// Whether the host updater is replacing this server right now (reported `started`, not finished).
pub async fn host_update_running(st: &AppState) -> sqlx::Result<bool> {
    Ok(db::open_server_update(&st.pool, st.tenant_id)
        .await?
        .is_some_and(|u| {
            u.status == "started"
                && Utc::now() - u.updated_at < chrono::Duration::hours(HOST_UPDATE_HOURS)
        }))
}

/// Callers limited to some device groups may act only on those groups and their devices.
fn in_scope(group: Option<Uuid>) -> ApiResult<()> {
    match crate::rbac::scope() {
        None => Ok(()),
        Some(groups) if group.is_some_and(|g| groups.contains(&g)) => Ok(()),
        Some(_) => Err(ApiError::Forbidden {
            code: "out_of_scope",
            message: "outside your device groups",
        }),
    }
}

async fn group_exists(st: &AppState, id: Uuid) -> ApiResult<()> {
    let mut conn = st.pool.acquire().await?;
    if mdm_db::groups::exists(&mut conn, st.tenant_id, id).await? {
        Ok(())
    } else {
        Err(ApiError::NotFound)
    }
}

/// The settings that decide which devices get a release, and when.
#[derive(Serialize)]
pub struct UpdateSettings {
    mode: String,
    delay_hours: i64,
    spread_days: i64,
    /// Address of the publisher's signed agent index.
    source_url: String,
    source_keys_set: bool,
    /// An ML-DSA publisher key is pinned: indexes need their second signature.
    source_pq_keys_set: bool,
    prefetch: bool,
    trial_group: String,
    /// The trial group named above exists.
    trial_group_found: bool,
    trial_hours: i64,
    trial_min_devices: u32,
    ab_percent: u8,
    ab_hours: i64,
    require_promotion: bool,
    /// Shares in percent of a gradual rollout.
    stages: Vec<u8>,
    max_failure_percent: u8,
    auto_release: bool,
    auto_release_wait_hours: i64,
}

/// Whether new versions of the publisher's index can go out without the tenant's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoReleaseState {
    /// The published key manifest lists the key that signed the index.
    Ready,
    /// The publisher's key isn't registered yet.
    NoKey,
    /// Registered, but no published key manifest lists it.
    NotInManifest,
    /// Agent releases need the tenant's ML-DSA-65 signature here, which an automatic one lacks.
    DualSigning,
    /// An ML-DSA publisher key is pinned, and the held index has no valid signature of it.
    NoSecondSignature,
    /// No index was read yet.
    NoIndex,
    /// The held index has expired or can't be read.
    BadIndex,
}

impl AutoReleaseState {
    fn why(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NoKey => {
                "the publisher's agent index isn't signed with MyDM's key that agents carry: allow the publisher's key under Settings, Signing keys"
            }
            Self::NotInManifest => {
                "publish a key manifest that lists the publisher's key first, under Settings, Signing keys"
            }
            Self::DualSigning => {
                "agent releases need your own ML-DSA-65 signature on this server, which an automatic release doesn't have"
            }
            Self::NoSecondSignature => {
                "the publisher's agent index was read without the ML-DSA signature this server requires: check for new versions again"
            }
            Self::NoIndex => "the server hasn't read the publisher's agent index yet",
            Self::BadIndex => "the publisher's agent index on this server has expired or can't be read",
        }
    }
}

#[derive(Serialize)]
pub struct AutoReleaseView {
    state: AutoReleaseState,
    /// Devices whose agent is too old to take these versions: they need one more signed release.
    devices_need_signed: i64,
}

#[derive(Serialize)]
pub struct ReleaseRollout {
    phase: String,
    since: chrono::DateTime<Utc>,
    stats: Value,
    promoted_at: Option<chrono::DateTime<Utc>>,
    promoted_by: Option<String>,
    /// Share of the fleet the release is offered to in this phase.
    percent: u8,
}

#[derive(Serialize)]
pub struct ReleaseView {
    version: String,
    kid: String,
    created_at: chrono::DateTime<Utc>,
    created_by: String,
    /// `signed` by the tenant, or taken from the `publisher`'s index automatically.
    source: String,
    expires_at: chrono::DateTime<Utc>,
    expired: bool,
    halted_at: Option<chrono::DateTime<Utc>>,
    rollout_starts_at: chrono::DateTime<Utc>,
    rollout_percent: u8,
    /// Null until the rollout engine has seen the release.
    rollout: Option<ReleaseRollout>,
    packages: Vec<mdm_core::release::ReleasePackage>,
}

#[derive(Serialize)]
pub struct VersionCount {
    platform: String,
    agent_version: Option<String>,
    devices: i64,
}

#[derive(Serialize)]
pub struct IndexSummary {
    serial: Option<i64>,
    published_at: Option<String>,
    expires_at: Option<String>,
    agent_versions: Option<Vec<String>>,
}

#[derive(Serialize)]
pub struct SourceView {
    url: String,
    serial: Option<i64>,
    kid: Option<String>,
    checked_at: Option<chrono::DateTime<Utc>>,
    fetched_at: Option<chrono::DateTime<Utc>>,
    /// Why the last check failed.
    error: Option<String>,
    refresh_requested_at: Option<chrono::DateTime<Utc>>,
    index: Option<IndexSummary>,
}

#[derive(Serialize)]
pub struct AgentUpdates {
    settings: UpdateSettings,
    auto_release: AutoReleaseView,
    releases: Vec<ReleaseView>,
    groups: Vec<db::GroupRule>,
    /// Devices per platform and agent version.
    versions: Vec<VersionCount>,
    /// The latest Update now requests.
    targets: Vec<db::Target>,
    /// Null before the index was first checked.
    source: Option<SourceView>,
    packages: Vec<ListedPackage>,
}

/// A package of the publisher's index, with the systems the index says it is made for.
#[derive(Serialize)]
pub struct ListedPackage {
    #[serde(flatten)]
    package: db::SourcePackage,
    /// Empty when the held index doesn't say (indexes up to 26.12.16, versions it dropped).
    supports: Vec<updates::SupportedOs>,
}

/// Supported systems by package hash, from the index the server holds.
fn supported_systems(
    index: Option<&Value>,
) -> std::collections::HashMap<String, Vec<updates::SupportedOs>> {
    index
        .and_then(|i| serde_json::from_value::<updates::AgentIndex>(i.clone()).ok())
        .map(|i| {
            i.agents
                .into_iter()
                .flat_map(|r| r.packages)
                .map(|p| (p.sha256, p.supports))
                .collect()
        })
        .unwrap_or_default()
}

pub async fn overview(State(st): State<AppState>) -> ApiResult<Json<AgentUpdates>> {
    let v = crate::settings::values(&st).await?;
    let releases = mdm_db::releases::list(&st.pool, st.tenant_id).await?;
    let halted: std::collections::HashMap<String, chrono::DateTime<Utc>> =
        db::halted(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .collect();
    let rollouts: std::collections::HashMap<String, db::RolloutRow> =
        db::rollouts(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|r| (r.version.clone(), r))
            .collect();
    let (strategy, trial_group) = db::strategy(&st.pool, st.tenant_id, &v).await?;
    let delay = v.int("agent_updates.delay_hours");
    let spread = v.int("agent_updates.spread_days");
    let now = Utc::now();
    let releases = releases
        .into_iter()
        .map(|r| {
            let start = r.created_at + chrono::Duration::hours(first_delay(&r, delay, &v));
            let share = updates::share(now - start, spread);
            ReleaseView {
                packages: release_packages(&r.envelope),
                halted_at: halted.get(&r.version).copied(),
                rollout: rollouts.get(&r.version).map(|ro| ReleaseRollout {
                    phase: ro.phase.clone(),
                    since: ro.phase_started_at,
                    stats: ro.stats.clone(),
                    promoted_at: ro.promoted_at,
                    promoted_by: ro.promoted_by.clone(),
                    percent: match mdm_core::updates::Phase::parse(&ro.phase) {
                        mdm_core::updates::Phase::Gradual => mdm_core::updates::staged_share(
                            now - ro.phase_started_at,
                            strategy.spread_days,
                            &strategy.stages,
                        ),
                        mdm_core::updates::Phase::Complete => 100,
                        _ => 0,
                    },
                }),
                version: r.version,
                kid: r.kid,
                created_at: r.created_at,
                created_by: r.created_by,
                source: r.source,
                expires_at: r.expires_at,
                expired: r.expires_at <= now,
                rollout_starts_at: start,
                rollout_percent: share,
            }
        })
        .collect();
    let counts = db::version_counts(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|(platform, agent_version, devices)| VersionCount {
            platform,
            agent_version,
            devices,
        })
        .collect();
    let source = db::source_state(&st.pool, st.tenant_id).await?;
    let mut supports = supported_systems(source.as_ref().and_then(|s| s.index_json.as_ref()));
    let index_summary = source
        .as_ref()
        .and_then(|s| s.index_json.as_ref())
        .map(|i| {
            let text = |v: &Value| v.as_str().map(str::to_string);
            IndexSummary {
                serial: i["serial"].as_i64(),
                published_at: text(&i["published_at"]),
                expires_at: text(&i["expires_at"]),
                agent_versions: i["agents"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|r| text(&r["version"])).collect()),
            }
        });
    Ok(Json(AgentUpdates {
        settings: UpdateSettings {
            mode: v.str("agent_updates.mode"),
            delay_hours: delay,
            spread_days: spread,
            source_url: db::source_url(&v),
            source_keys_set: !db::source_keys(&v).trim().is_empty(),
            source_pq_keys_set: !db::source_pq_keys(&v).trim().is_empty(),
            prefetch: v.bool("agent_source.prefetch"),
            trial_group: v.str("agent_updates.trial_group"),
            trial_group_found: trial_group.is_some(),
            trial_hours: strategy.trial_hours,
            trial_min_devices: strategy.trial_min_devices,
            ab_percent: strategy.ab_percent,
            ab_hours: strategy.ab_hours,
            require_promotion: strategy.require_promotion,
            stages: strategy.stages,
            max_failure_percent: strategy.max_failure_percent,
            auto_release: v.bool(AUTO_RELEASE),
            auto_release_wait_hours: v.int(AUTO_RELEASE_WAIT),
        },
        auto_release: {
            let trusted = trusted_index(&st).await?;
            let cap = publisher_capability(trusted.as_ref().ok());
            AutoReleaseView {
                state: match trusted {
                    Ok(_) => AutoReleaseState::Ready,
                    Err(state) => state,
                },
                devices_need_signed: db::need_signed_release(&st.pool, st.tenant_id, cap).await?,
            }
        },
        releases,
        groups: db::group_rules(&st.pool, st.tenant_id).await?,
        versions: counts,
        targets: db::recent_targets(&st.pool, st.tenant_id).await?,
        source: source.map(|s| SourceView {
            url: s.url,
            serial: s.serial,
            kid: s.kid,
            checked_at: s.checked_at,
            fetched_at: s.fetched_at,
            error: s.error,
            refresh_requested_at: s.refresh_requested_at,
            index: index_summary,
        }),
        packages: db::packages(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|package| ListedPackage {
                supports: supports.remove(&package.sha256).unwrap_or_default(),
                package,
            })
            .collect(),
    }))
}

/// The packages a stored release envelope lists (flavour, hash, size), for the console.
fn release_packages(envelope: &Value) -> Vec<mdm_core::release::ReleasePackage> {
    serde_json::from_value::<mdm_core::envelope::Envelope>(envelope.clone())
        .ok()
        .and_then(|e| e.payload_bytes().ok())
        .and_then(|b| mdm_core::envelope::parse_payload::<mdm_core::release::AgentRelease>(&b).ok())
        .map(|r| r.packages)
        .unwrap_or_default()
}

#[derive(Deserialize)]
pub struct GroupRuleIn {
    /// `automatic`, `manual`, `paused`, or null for the global setting.
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    extra_delay_hours: i32,
    #[serde(default)]
    pin_version: Option<String>,
}

pub async fn put_group(
    State(st): State<AppState>,
    Path(group_id): Path<Uuid>,
    Json(b): Json<GroupRuleIn>,
) -> ApiResult<StatusCode> {
    in_scope(Some(group_id))?;
    if let Some(m) = &b.mode {
        if RolloutMode::parse(m) == RolloutMode::Unknown {
            return Err(ApiError::BadRequest(
                "`mode` must be automatic, manual or paused (or null)".into(),
            ));
        }
    }
    if !(0..=24 * 90).contains(&b.extra_delay_hours) {
        return Err(ApiError::BadRequest(
            "`extra_delay_hours` must be 0-2160".into(),
        ));
    }
    let pin = b.pin_version.filter(|p| !p.trim().is_empty());
    if pin.as_deref().is_some_and(|p| parse_version(p).is_none()) {
        return Err(ApiError::BadRequest(
            "`pin_version` must be a version like 0.4.2".into(),
        ));
    }
    group_exists(&st, group_id).await?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    db::set_group_rule(
        &mut tx,
        st.tenant_id,
        group_id,
        b.mode.as_deref(),
        b.extra_delay_hours,
        pin.as_deref(),
        &actor,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "agent_update.group_rule",
        &format!("device_group:{group_id}"),
        json!({"mode": b.mode, "extra_delay_hours": b.extra_delay_hours, "pin_version": pin}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct UpdateNowIn {
    version: String,
    #[serde(default)]
    device_ids: Vec<Uuid>,
    #[serde(default)]
    group_ids: Vec<Uuid>,
}

#[derive(Serialize)]
pub struct UpdateNowOut {
    version: String,
    commands_sent: u32,
    /// Devices that can't take it or already run it.
    skipped: u32,
}

/// Update now: record the target (so the device is offered the version whatever the rollout
/// says, unless its group is paused or the release halted) and send each device `update_agent`
/// (or `sync` to an agent that doesn't know that command; it then finds the update within the
/// hour).
pub async fn update_now(
    State(st): State<AppState>,
    Json(b): Json<UpdateNowIn>,
) -> ApiResult<Json<UpdateNowOut>> {
    if b.device_ids.is_empty() && b.group_ids.is_empty() {
        return Err(ApiError::BadRequest(
            "name `device_ids` or `group_ids`".into(),
        ));
    }
    if b.device_ids.len() + b.group_ids.len() > 1000 {
        return Err(ApiError::BadRequest(
            "at most 1000 devices and groups".into(),
        ));
    }
    let rel = mdm_db::releases::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|r| r.version == b.version)
        .ok_or_else(|| ApiError::BadRequest(format!("no signed release {}", b.version)))?;
    if rel.expires_at <= Utc::now() {
        return Err(ApiError::Conflict(format!(
            "release {} has expired",
            b.version
        )));
    }
    if rel.from_publisher() && !crate::settings::values(&st).await?.bool(AUTO_RELEASE) {
        return Err(ApiError::Conflict(format!(
            "{} came from the publisher and automatic releases are off; sign it to send it",
            b.version
        )));
    }
    let keys = db::index_keys(&*crate::settings::values(&st).await?);
    if !mdm_db::releases::second_signature_ok(&st.pool, st.tenant_id, &rel, &keys).await? {
        return Err(ApiError::Conflict(format!(
            "{} came from the publisher without the ML-DSA signature this server requires; check for new versions again, or sign it to send it",
            b.version
        )));
    }
    if db::halted(&st.pool, st.tenant_id)
        .await?
        .iter()
        .any(|(v, _)| *v == b.version)
    {
        return Err(ApiError::Conflict(format!(
            "release {} is halted; resume it first",
            b.version
        )));
    }
    for g in &b.group_ids {
        in_scope(Some(*g))?;
    }
    // Devices: the named ones and the active desktop devices of the named groups.
    let mut devices = Vec::new();
    for id in &b.device_ids {
        let d = mdm_db::devices::get(&st.pool, st.tenant_id, *id)
            .await?
            .ok_or(ApiError::NotFound)?;
        in_scope(d.device_group_id)?;
        devices.push(d);
    }
    for g in &b.group_ids {
        group_exists(&st, *g).await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM devices WHERE tenant_id = $1 AND device_group_id = $2 AND status = 'active'
               AND platform IN ('windows', 'linux', 'freebsd')",
        )
        .bind(st.tenant_id)
        .bind(g)
        .fetch_all(&st.pool)
        .await?;
        for id in ids {
            if let Some(d) = mdm_db::devices::get(&st.pool, st.tenant_id, id).await? {
                devices.push(d);
            }
        }
    }
    let actor = crate::rbac::actor();
    // Before the transaction: one connection per request.
    let publisher_cap = if rel.from_publisher() {
        publisher_capability(trusted_index(&st).await?.as_ref().ok())
    } else {
        mdm_core::api::CAP_PUBLISHER_RELEASES
    };
    let mut tx = st.pool.begin().await?;
    for id in &b.device_ids {
        db::add_target(&mut tx, st.tenant_id, &b.version, Some(*id), None, &actor).await?;
    }
    for g in &b.group_ids {
        db::add_target(&mut tx, st.tenant_id, &b.version, None, Some(*g), &actor).await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "agent_update.update_now",
        &format!("agent_release:{}", b.version),
        json!({"devices": b.device_ids, "groups": b.group_ids}),
    )
    .await?;
    let mut sent = 0;
    let mut skipped = 0;
    let signing = st.signer.is_some();
    for d in &devices {
        if d.status != "active" || !matches!(d.platform.as_str(), "windows" | "linux" | "freebsd") {
            skipped += 1;
            continue;
        }
        if d.agent_version
            .as_deref()
            .is_some_and(|v| !is_newer(&b.version, v))
        {
            skipped += 1;
            continue;
        }
        if !signing {
            continue;
        }
        let mdm = mdm_db::inventory::current(&st.pool, d.id)
            .await?
            .into_iter()
            .find(|r| r.section == "mdm")
            .map(|r| r.data)
            .unwrap_or(Value::Null);
        if rel.from_publisher() && !mdm_core::api::has_capability(&mdm, publisher_cap) {
            // Its agent takes only releases the tenant signed.
            skipped += 1;
            continue;
        }
        let ty = if mdm_core::api::has_capability(&mdm, mdm_core::api::CAP_UPDATE_AGENT_COMMAND) {
            CommandType::UpdateAgent
        } else {
            CommandType::Sync
        };
        // "Update now" is a force-now: it goes even while the device holds back downloads (contract §45.2).
        let params = if ty == CommandType::UpdateAgent {
            json!({"critical": true})
        } else {
            json!({})
        };
        crate::policy::issue_command(&st, &mut tx, d.id, ty, &params, 86400).await?;
        sent += 1;
    }
    tx.commit().await?;
    Ok(Json(UpdateNowOut {
        version: b.version,
        commands_sent: sent,
        skipped,
    }))
}

pub async fn halt(
    State(st): State<AppState>,
    Path(version): Path<String>,
) -> ApiResult<StatusCode> {
    set_halt(&st, &version, true).await
}

pub async fn resume(
    State(st): State<AppState>,
    Path(version): Path<String>,
) -> ApiResult<StatusCode> {
    set_halt(&st, &version, false).await
}

async fn set_halt(st: &AppState, version: &str, halt: bool) -> ApiResult<StatusCode> {
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !db::set_halted(
        &mut tx,
        st.tenant_id,
        version,
        halt.then_some(actor.as_str()),
    )
    .await?
    {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        if halt {
            "agent_release.halt"
        } else {
            "agent_release.resume"
        },
        &format!("agent_release:{version}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn refresh_source(State(st): State<AppState>) -> ApiResult<StatusCode> {
    let v = crate::settings::values(&st).await?;
    let url = db::source_url(&v);
    if url.trim().is_empty() && bundle_dir().is_none() {
        return Err(ApiError::Conflict(
            "no agent index is configured (setting agent_source.url) and the image has no bundled agents".into(),
        ));
    }
    let mut tx = st.pool.begin().await?;
    db::request_refresh(&mut tx, st.tenant_id, &url).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "agent_source.refresh",
        "agent_source",
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::ACCEPTED)
}

#[derive(Serialize)]
pub struct FetchState {
    state: String,
}

pub async fn fetch_package(
    State(st): State<AppState>,
    Path(sha256): Path<String>,
) -> ApiResult<(StatusCode, Json<FetchState>)> {
    if !mdm_content::is_sha256(&sha256) {
        return Err(ApiError::NotFound);
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let state = db::want(&mut tx, st.tenant_id, &sha256, &actor)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "agent_source.fetch",
        &format!("content:{sha256}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(FetchState { state })))
}

/// When a signed release names a package the server hasn't stored but the index lists, ask for
/// it (so devices find it when the rollout reaches them). Returns the version the index lists it
/// under, when it lists it with that flavour.
pub async fn want_for_release(
    st: &AppState,
    flavour: &str,
    sha256: &str,
) -> ApiResult<Option<String>> {
    let Some(p) = db::package(&st.pool, st.tenant_id, sha256).await? else {
        return Ok(None);
    };
    if p.flavour != flavour {
        return Ok(None);
    }
    let mut conn = st.pool.acquire().await?;
    db::want(&mut conn, st.tenant_id, sha256, "agent_release").await?;
    Ok(Some(p.version))
}

// ---------------------------------------------------------------------------------------------
// Server (container) updates.

/// The newest server image in the verified index that is newer than this server, and whether
/// this server may update to it directly (`min_from`).
async fn available_server(st: &AppState) -> ApiResult<Option<(ServerImage, bool)>> {
    let Some(s) = db::source_state(&st.pool, st.tenant_id).await? else {
        return Ok(None);
    };
    let Some(idx) = s
        .index_json
        .and_then(|i| serde_json::from_value::<AgentIndex>(i).ok())
    else {
        return Ok(None);
    };
    let mut best: Option<ServerImage> = None;
    for img in idx.server {
        if is_newer(&img.version, SERVER_VERSION)
            && best
                .as_ref()
                .is_none_or(|b| is_newer(&img.version, &b.version))
        {
            best = Some(img);
        }
    }
    Ok(best.map(|b| {
        let direct = b
            .min_from
            .as_deref()
            .is_none_or(|m| !is_newer(m, SERVER_VERSION));
        (b, direct)
    }))
}

#[derive(Serialize)]
pub struct AvailableServer {
    version: String,
    image: String,
    digest: String,
    notes: Option<String>,
    published_at: Option<chrono::DateTime<Utc>>,
    /// Oldest version that may update to it directly.
    min_from: Option<String>,
    /// The running version may update to it directly.
    direct: bool,
}

#[derive(Serialize)]
pub struct ServerUpdates {
    running: &'static str,
    mode: String,
    hour_utc: i64,
    available: Option<AvailableServer>,
    requests: Vec<db::ServerUpdate>,
}

pub async fn server_update(State(st): State<AppState>) -> ApiResult<Json<ServerUpdates>> {
    let v = crate::settings::values(&st).await?;
    let avail = available_server(&st).await?;
    Ok(Json(ServerUpdates {
        running: SERVER_VERSION,
        mode: v.str("server_updates.mode"),
        hour_utc: v.int("server_updates.hour_utc"),
        available: avail.map(|(i, direct)| AvailableServer {
            version: i.version,
            image: i.image,
            digest: i.digest,
            notes: i.notes,
            published_at: i.published_at,
            min_from: i.min_from,
            direct,
        }),
        requests: db::server_updates(&st.pool, st.tenant_id).await?,
    }))
}

#[derive(Deserialize)]
pub struct ApproveIn {
    version: String,
}

/// An Owner approves the update the index offers; the host updater carries it out.
pub async fn approve_server_update(
    State(st): State<AppState>,
    Json(b): Json<ApproveIn>,
) -> ApiResult<(StatusCode, Json<db::ServerUpdate>)> {
    let (img, direct) = available_server(&st)
        .await?
        .filter(|(i, _)| i.version == b.version)
        .ok_or_else(|| {
            ApiError::Conflict(format!(
                "version {} is not the newest server image the agent index lists",
                b.version
            ))
        })?;
    if !direct {
        return Err(ApiError::Conflict(format!(
            "{} needs at least server {} first",
            img.version,
            img.min_from.unwrap_or_default()
        )));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let row = approve(&mut tx, &st, &img, false, &actor).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(row)))
}

async fn approve(
    tx: &mut sqlx::PgConnection,
    st: &AppState,
    img: &ServerImage,
    automatic: bool,
    actor: &str,
) -> ApiResult<db::ServerUpdate> {
    let row = db::add_server_update(
        &mut *tx,
        st.tenant_id,
        &img.version,
        &img.image,
        &img.digest,
        SERVER_VERSION,
        automatic,
        actor,
    )
    .await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        actor,
        "server_update.approve",
        &format!("server_update:{}", row.id),
        json!({"version": img.version, "image": img.image, "digest": img.digest, "from": SERVER_VERSION, "automatic": automatic}),
    )
    .await?;
    Ok(row)
}

/// Whether an open request can no longer be what the host updater should do, because this server
/// already runs that version or a newer one (updated by hand, say). One the updater reported
/// `started` stays open while its version is the running one: its final report is still to come.
fn outdated(u: &db::ServerUpdate) -> bool {
    match (parse_version(&u.version), parse_version(SERVER_VERSION)) {
        (Some(u_version), Some(running)) if u.status == "approved" => u_version <= running,
        (Some(u_version), Some(running)) => u_version < running,
        _ => false,
    }
}

/// Close open requests for a version this server is already past (`superseded`), so the host
/// updater never takes the server back and the console doesn't wait for it. Run at start: the
/// running version changes only then.
pub async fn supersede_outdated(st: &AppState) -> sqlx::Result<usize> {
    let mut closed = 0;
    for u in db::server_updates(&st.pool, st.tenant_id).await? {
        if !matches!(u.status.as_str(), "approved" | "started") || !outdated(&u) {
            continue;
        }
        let mut tx = st.pool.begin().await?;
        let message = format!("the server already runs {SERVER_VERSION}");
        if db::set_server_update_status(&mut tx, st.tenant_id, u.id, "superseded", Some(&message))
            .await?
            .is_some()
        {
            audit::append(
                &mut tx,
                st.tenant_id,
                "system:server-update",
                "server_update.supersede",
                &format!("server_update:{}", u.id),
                json!({"version": u.version, "running": SERVER_VERSION}),
            )
            .await?;
            closed += 1;
        }
        tx.commit().await?;
    }
    Ok(closed)
}

pub async fn cancel_server_update(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    db::set_server_update_status(&mut tx, st.tenant_id, id, "cancelled", Some(&actor))
        .await?
        .ok_or_else(|| {
            ApiError::Conflict("only an update not started yet can be cancelled".into())
        })?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "server_update.cancel",
        &format!("server_update:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct PlannedUpdate {
    id: Uuid,
    version: String,
    image: String,
    digest: String,
    status: String,
}

#[derive(Serialize)]
pub struct HostPlan {
    running: &'static str,
    /// The approved update to carry out, or null.
    update: Option<PlannedUpdate>,
}

/// `GET /api/v1/server-update/plan`: what the host updater should do now. In automatic mode an
/// update listed in the index is approved here during the configured hour.
pub async fn plan(State(st): State<AppState>) -> ApiResult<Json<HostPlan>> {
    let v = crate::settings::values(&st).await?;
    if db::open_server_update(&st.pool, st.tenant_id)
        .await?
        .is_none()
        && v.str("server_updates.mode") == "automatic"
        && Utc::now().hour() as i64 == v.int("server_updates.hour_utc")
    {
        if let Some((img, true)) = available_server(&st).await? {
            // Not twice for the same version (a failed one waits for a person).
            let tried = db::server_updates(&st.pool, st.tenant_id)
                .await?
                .iter()
                .any(|r| r.version == img.version && r.status != "cancelled");
            if !tried {
                let mut tx = st.pool.begin().await?;
                approve(&mut tx, &st, &img, true, "system:server-update").await?;
                tx.commit().await?;
            }
        }
    }
    // Never an older or the same version: the updater would take the server back.
    let open = db::open_server_update(&st.pool, st.tenant_id)
        .await?
        .filter(|u| !outdated(u));
    Ok(Json(HostPlan {
        running: SERVER_VERSION,
        update: open.map(|u| PlannedUpdate {
            id: u.id,
            version: u.version,
            image: u.image,
            digest: u.digest,
            status: u.status,
        }),
    }))
}

#[derive(Deserialize)]
pub struct ReportIn {
    /// `started`, `done`, `failed` or `rolled_back`.
    status: String,
    #[serde(default)]
    message: Option<String>,
}

pub async fn report(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ReportIn>,
) -> ApiResult<Json<db::ServerUpdate>> {
    if !matches!(
        b.status.as_str(),
        "started" | "done" | "failed" | "rolled_back"
    ) {
        return Err(ApiError::BadRequest(
            "`status` must be started, done, failed or rolled_back".into(),
        ));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let row =
        db::set_server_update_status(&mut tx, st.tenant_id, id, &b.status, b.message.as_deref())
            .await?
            .ok_or_else(|| {
                ApiError::Conflict("no open update with that id in a state that allows this".into())
            })?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        &format!("server_update.{}", b.status),
        &format!("server_update:{id}"),
        json!({"version": row.version, "message": b.message, "running": SERVER_VERSION}),
    )
    .await?;
    tx.commit().await?;
    if b.status != "started" {
        mdm_db::report_host_update(false);
    }
    Ok(Json(row))
}

// ---------------------------------------------------------------------------------------------
// Agents bundled in the image (`mydm:<version>-agents`).

/// `MDM_AGENT_BUNDLE_DIR` (the `-agents` image sets `/usr/share/mdm/agents`), when it holds an
/// index.
pub fn bundle_dir() -> Option<std::path::PathBuf> {
    let d = std::path::PathBuf::from(std::env::var("MDM_AGENT_BUNDLE_DIR").ok()?);
    d.join("agent-index.json").is_file().then_some(d)
}

/// Check the bundled index against the pinned publisher keys and register its packages
/// (state `available`; `prefetch` = wanted at once).
pub async fn register_bundle(st: &AppState) -> anyhow::Result<usize> {
    let Some(dir) = bundle_dir() else {
        return Ok(0);
    };
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let keys = db::index_keys(&v).map_err(anyhow::Error::msg)?;
    let bytes = tokio::fs::read(dir.join("agent-index.json")).await?;
    let sig: IndexSignature =
        serde_json::from_slice(&tokio::fs::read(dir.join("agent-index.json.sig")).await?)?;
    // Missing: refused below when an ML-DSA key is pinned, of no interest otherwise.
    let pq_sig = tokio::fs::read(dir.join(updates::PQ_SIGNATURE_FILE))
        .await
        .ok();
    let idx = updates::open_index(&bytes, &sig, pq_sig.as_deref(), &keys, None, Utc::now())?;
    let mut tx = st.pool.begin().await?;
    let n = db::upsert_packages(&mut tx, st.tenant_id, &idx, true).await?;
    // The bundled index also tells the console which server image it came with, when staging
    // has no internet index.
    if db::source_state(&st.pool, st.tenant_id)
        .await?
        .is_none_or(|s| s.index_json.is_none() || s.url == "bundle")
    {
        db::record_check(
            &mut tx,
            st.tenant_id,
            "bundle",
            Some(db::VerifiedIndex {
                index: &idx,
                sig: &sig,
                pq_sig: pq_sig.as_deref(),
                bytes: &bytes,
            }),
            None,
        )
        .await?;
        // record_check upserted the packages as internet ones: put the bundle URLs back.
        db::upsert_packages(&mut tx, st.tenant_id, &idx, true).await?;
    }
    if v.bool("agent_source.prefetch") {
        // Only the newest version, as staging does: older ones the cleanup removed stay removed.
        let newest = idx.agents.iter().max_by_key(|r| parse_version(&r.version));
        for p in newest.iter().flat_map(|r| &r.packages) {
            db::want(&mut tx, st.tenant_id, &p.sha256, "prefetch").await?;
        }
    }
    tx.commit().await?;
    Ok(n)
}

/// Copy wanted bundled packages into the content store (hash and size checked).
pub async fn copy_wanted_from_bundle(st: &AppState) -> anyhow::Result<usize> {
    let (Some(dir), Some(store)) = (bundle_dir(), st.content.as_ref()) else {
        return Ok(0);
    };
    let mut done = 0;
    for p in db::wanted(&st.pool, st.tenant_id, true).await? {
        let name = p.url.trim_start_matches(db::BUNDLE_PREFIX);
        let res = async {
            if name.contains("..") || name.contains('/') || name.contains('\\') || name.is_empty() {
                anyhow::bail!("bad file name in the bundled index: {name}");
            }
            let bytes = tokio::fs::read(dir.join(name)).await?;
            let stored = store.put_bytes(&bytes, bytes.len() as u64 + 1).await?;
            if stored.sha256 != p.sha256 || bytes.len() as i64 != p.size {
                anyhow::bail!("{name} does not match the signed index");
            }
            Ok(())
        }
        .await;
        let mut tx = st.pool.begin().await?;
        match res {
            Ok(()) => {
                db::mark_cached(&mut tx, st.tenant_id, &p, "system:agent-bundle").await?;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    "system:agent-bundle",
                    "agent_source.cached",
                    &format!("content:{}", p.sha256),
                    json!({"flavour": p.flavour, "version": p.version, "from": "bundle"}),
                )
                .await?;
                done += 1;
            }
            Err(e) => {
                db::mark_failed(&mut tx, st.tenant_id, &p.sha256, &format!("{e:#}")).await?;
            }
        }
        tx.commit().await?;
    }
    Ok(done)
}

/// Register the bundled index at start, then copy bundled packages when asked (`NOTIFY
/// mdm_agent_fetch`, and every minute in case a notification was missed).
pub fn spawn_bundle(st: AppState) {
    if bundle_dir().is_none() {
        return;
    }
    tokio::spawn(async move {
        match register_bundle(&st).await {
            Ok(n) => tracing::info!(new = n, "bundled agent packages registered"),
            Err(e) => tracing::warn!(error = %format!("{e:#}"), "bundled agent index not used"),
        }
        let mut listener = match sqlx::postgres::PgListener::connect_with(&st.pool).await {
            Ok(mut l) => {
                let _ = l.listen(db::FETCH_CHANNEL).await;
                Some(l)
            }
            Err(e) => {
                tracing::warn!(error = %e, "agent fetch listener");
                None
            }
        };
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            match listener.as_mut() {
                Some(l) => {
                    tokio::select! {
                        r = l.recv() => {
                            if let Err(e) = r {
                                tracing::warn!(error = %e, "agent fetch listener");
                                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                            }
                        }
                        _ = tick.tick() => {}
                    }
                }
                None => {
                    tick.tick().await;
                }
            }
            if let Err(e) = copy_wanted_from_bundle(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "copying bundled agent packages");
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Offline bundles uploaded in the console (air-gapped sites).

/// Files read from an uploaded bundle: the index, its signatures and every other regular file by
/// base name (at most `max` bytes in all).
struct BundleFiles {
    index: Vec<u8>,
    sig: Vec<u8>,
    pq_sig: Option<Vec<u8>>,
    files: std::collections::HashMap<String, Vec<u8>>,
}

fn read_bundle(path: &std::path::Path, max: u64) -> anyhow::Result<BundleFiles> {
    use std::io::Read;
    let mut head = [0u8; 2];
    std::fs::File::open(path)?.read_exact(&mut head)?;
    let f = std::fs::File::open(path)?;
    let reader: Box<dyn Read> = if head == [0x1f, 0x8b] {
        Box::new(flate2::read::GzDecoder::new(f))
    } else {
        Box::new(f)
    };
    let mut ar = tar::Archive::new(reader);
    let (mut index, mut sig, mut pq_sig) = (None, None, None);
    let mut files = std::collections::HashMap::new();
    let mut total = 0u64;
    for e in ar.entries()? {
        let mut e = e?;
        if !e.header().entry_type().is_file() {
            continue;
        }
        let name = e
            .path()?
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .unwrap_or_default();
        total += e.size();
        if total > max {
            anyhow::bail!("the bundle unpacks to more than the upload limit");
        }
        let mut buf = Vec::with_capacity(e.size() as usize);
        e.read_to_end(&mut buf)?;
        match name.as_str() {
            "agent-index.json" => index = Some(buf),
            "agent-index.json.sig" => sig = Some(buf),
            updates::PQ_SIGNATURE_FILE => pq_sig = Some(buf),
            "" => {}
            _ => {
                files.insert(name, buf);
            }
        }
    }
    Ok(BundleFiles {
        index: index.ok_or_else(|| anyhow::anyhow!("no agent-index.json in the bundle"))?,
        sig: sig.ok_or_else(|| anyhow::anyhow!("no agent-index.json.sig in the bundle"))?,
        pq_sig,
        files,
    })
}

#[derive(Serialize)]
pub struct StoredPackage {
    version: String,
    flavour: String,
}

#[derive(Serialize)]
pub struct BundleStored {
    serial: u64,
    stored: Vec<StoredPackage>,
    /// Flavours the index lists that the bundle doesn't hold.
    not_in_bundle: Vec<String>,
}

/// `POST /api/v1/agent-source/bundle`: an offline bundle (`.tar` or `.tar.gz` with
/// `agent-index.json`, its `.sig` and `.pq.sig` and the packages it lists). The index must verify
/// with the pinned publisher keys (the `.pq.sig` too when an ML-DSA key is pinned); every package whose SHA-256 and size
/// match it is stored and registered; anything else in the archive is ignored.
pub async fn upload_bundle(
    State(st): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> ApiResult<(StatusCode, Json<BundleStored>)> {
    let _ = headers;
    let store = crate::apps::store(&st)?.clone();
    let v = crate::settings::values(&st).await?;
    let max = v.int("content.max_upload_mb") as u64 * 1024 * 1024;
    let keys = db::index_keys(&v).map_err(ApiError::BadRequest)?;
    // The archive goes through the content store (streamed, size-limited) and is removed again.
    let tarball = store
        .put_stream(body.into_data_stream(), max, None)
        .await
        .map_err(crate::apps::content_err)?;
    let path = store
        .path(&tarball.sha256)
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("stored bundle has no path")))?;
    let read = tokio::task::spawn_blocking(move || read_bundle(&path, max))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    // Not registered anywhere: drop the archive whatever happens next (unless a package is the
    // same bytes, which can't be: a tar is never a package of its own index).
    let _ = store.remove(&tarball.sha256).await;
    let b = read.map_err(|e| ApiError::BadRequest(format!("bundle: {e:#}")))?;
    let sig: IndexSignature = serde_json::from_slice(&b.sig)
        .map_err(|e| ApiError::BadRequest(format!("agent-index.json.sig: {e}")))?;
    let held = db::source_state(&st.pool, st.tenant_id)
        .await?
        .and_then(|s| s.serial)
        .map(|s| s as u64);
    let idx = updates::open_index(&b.index, &sig, b.pq_sig.as_deref(), &keys, None, Utc::now())
        .map_err(|e| ApiError::BadRequest(format!("agent index: {e}")))?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    db::upsert_packages(&mut tx, st.tenant_id, &idx, false).await?;
    if held.is_none_or(|h| idx.serial >= h) {
        // Newer than what the server knows: it also tells the console about server images.
        db::record_check(
            &mut tx,
            st.tenant_id,
            "upload",
            Some(db::VerifiedIndex {
                index: &idx,
                sig: &sig,
                pq_sig: b.pq_sig.as_deref(),
                bytes: &b.index,
            }),
            None,
        )
        .await?;
    }
    tx.commit().await?;
    let mut stored = vec![];
    let mut missing = vec![];
    for r in &idx.agents {
        for p in &r.packages {
            let name = p.url.rsplit('/').next().unwrap_or(&p.url).to_string();
            let Some(bytes) = b.files.get(&name) else {
                missing.push(p.flavour.clone());
                continue;
            };
            let s = store
                .put_bytes(bytes, p.size + 1)
                .await
                .map_err(crate::apps::content_err)?;
            if s.sha256 != p.sha256 || s.size != p.size {
                return Err(ApiError::BadRequest(format!(
                    "{name} does not match the signed index"
                )));
            }
            let row = db::package(&st.pool, st.tenant_id, &p.sha256)
                .await?
                .ok_or(ApiError::NotFound)?;
            let mut tx = st.pool.begin().await?;
            if row.state != "cached" {
                db::mark_cached(&mut tx, st.tenant_id, &row, &actor).await?;
            }
            tx.commit().await?;
            stored.push(StoredPackage {
                version: r.version.clone(),
                flavour: p.flavour.clone(),
            });
        }
    }
    let mut tx = st.pool.begin().await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "agent_source.bundle",
        "agent_source",
        json!({"serial": idx.serial, "kid": sig.kid, "stored": stored.len(), "not_in_bundle": missing.len()}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(BundleStored {
            serial: idx.serial,
            stored,
            not_in_bundle: missing,
        }),
    ))
}

// ---------------------------------------------------------------------------------------------
// The rollout engine: trial, A/B test, promotion, gradual stages, automatic halt.

const ROLLOUT_ACTOR: &str = "system:rollout";

/// Hours before a release may start: the usual wait, and for one from the publisher at least the
/// wait before an automatic release.
fn first_delay(
    r: &mdm_db::releases::SignedRelease,
    delay_hours: i64,
    v: &mdm_db::settings::Values,
) -> i64 {
    if r.from_publisher() {
        delay_hours.max(v.int(AUTO_RELEASE_WAIT))
    } else {
        delay_hours
    }
}

/// The held index, checked as a device will check it: with the publisher key of the published key
/// manifest, else with MyDM's publisher key built into agents (`updates::BUILTIN_PUBLISHER_KEYS`,
/// which the manifest can still turn off), never the one pinned in the settings. On top of that
/// comes the ML-DSA key pinned in the settings, which devices don't know.
struct TrustedIndex {
    index: AgentIndex,
    published: db::IndexText,
    /// The key manifest's kid of the publisher key, or `builtin:<kid>`.
    kid: String,
}

impl TrustedIndex {
    /// Only agents with the built-in key take it: older ones need the key in their manifest.
    fn through_builtin_key(&self) -> bool {
        self.kid.starts_with(updates::BUILTIN_KID_PREFIX)
    }
}

/// The capability an agent needs to take the publisher's versions as the index is trusted now.
fn publisher_capability(trusted: Option<&TrustedIndex>) -> &'static str {
    if trusted.is_some_and(TrustedIndex::through_builtin_key) {
        mdm_core::api::CAP_BUILTIN_PUBLISHER
    } else {
        mdm_core::api::CAP_PUBLISHER_RELEASES
    }
}

async fn trusted_index(st: &AppState) -> ApiResult<Result<TrustedIndex, AutoReleaseState>> {
    use mdm_core::envelope::{parse_payload, Envelope, KeyManifest, TrustStore};
    let registered: Vec<String> =
        mdm_db::keys::verification_set(&st.pool, st.tenant_id, mdm_core::keys::KeyRole::Publisher)
            .await?
            .into_iter()
            .map(|k| k.kid)
            .collect();
    let Some(published) = db::source_text(&st.pool, st.tenant_id).await? else {
        return Ok(Err(AutoReleaseState::NoIndex));
    };
    // From the database, not the cache: a key pinned a moment ago counts, also for an index read
    // before it was pinned.
    let v = mdm_db::settings::load(&st.pool, st.tenant_id).await?;
    if !db::index_keys(&v).is_ok_and(|keys| published.check(&keys).is_ok()) {
        return Ok(Err(AutoReleaseState::NoSecondSignature));
    }
    let manifest = mdm_db::keys::latest_manifest(&st.pool, st.tenant_id)
        .await?
        .and_then(|m| serde_json::from_value::<Envelope>(m.body).ok())
        .and_then(|e| e.payload_bytes().ok())
        .and_then(|b| parse_payload::<KeyManifest>(&b).ok());
    let mut trust = TrustStore::new(st.tenant_id, vec![]);
    trust.manifest = manifest;
    let Ok(parsed) = serde_json::from_value::<IndexSignature>(published.sig.clone()) else {
        return Ok(Err(AutoReleaseState::BadIndex));
    };
    let now = Utc::now();
    let bytes = published.text.as_bytes();
    let opened = match updates::open_index_trusted(&trust, bytes, &parsed, now) {
        // Retired or revoked here since that manifest: no longer used either.
        Ok((_, kid)) if !registered.contains(&kid) => Err(updates::IndexError::NotTrusted),
        other => other,
    };
    let opened = match opened {
        Err(updates::IndexError::NotTrusted) => {
            updates::open_index_builtin(&trust, bytes, &parsed, now)
        }
        other => other,
    };
    Ok(match opened {
        Ok((index, kid)) => Ok(TrustedIndex {
            index,
            published,
            kid,
        }),
        Err(updates::IndexError::NotTrusted) if registered.is_empty() => {
            Err(AutoReleaseState::NoKey)
        }
        Err(updates::IndexError::NotTrusted) => Err(AutoReleaseState::NotInManifest),
        Err(updates::IndexError::DualSigning) => Err(AutoReleaseState::DualSigning),
        Err(_) => Err(AutoReleaseState::BadIndex),
    })
}

/// Turning automatic releases on needs a publisher key devices already trust, so the switch never
/// looks on while nothing can go out.
pub async fn check_auto_release(st: &AppState, turning_on: bool) -> ApiResult<()> {
    if turning_on {
        if let Err(state) = trusted_index(st).await? {
            return Err(ApiError::Conflict(format!(
                "automatic releases can't be turned on: {}",
                state.why()
            )));
        }
    }
    Ok(())
}

/// A version queued before an ML-DSA key was pinned stops until its index has that signature. Once
/// the held index has it and still lists the same packages, the version goes on with that index.
async fn refresh_queued(
    st: &AppState,
    t: &TrustedIndex,
    releases: &[mdm_db::releases::SignedRelease],
) -> anyhow::Result<()> {
    let v = mdm_db::settings::load(&st.pool, st.tenant_id).await?;
    let keys = db::index_keys(&v);
    let hashes = |r: mdm_core::release::AgentRelease| -> std::collections::BTreeSet<String> {
        r.packages.into_iter().map(|p| p.sha256).collect()
    };
    for r in releases {
        if mdm_db::releases::second_signature_ok(&st.pool, st.tenant_id, r, &keys).await? {
            continue;
        }
        let listed = updates::index_release(&t.index, &r.version, st.tenant_id).map(hashes);
        if listed.is_none() || listed != r.payload().map(hashes) {
            continue;
        }
        let mut conn = st.pool.acquire().await?;
        mdm_db::releases::replace_publisher_index(
            &mut conn,
            st.tenant_id,
            &r.version,
            &t.kid,
            &t.published,
        )
        .await?;
        tracing::info!(version = %r.version, "automatic agent release goes on with the index signed with ML-DSA");
    }
    Ok(())
}

/// Queue the newest version of the publisher's index while automatic releases are on
/// (docs/design/automatic-agent-releases.md). From then on it is a release like any other: it
/// waits, can be halted, and rolls out by the same rules.
async fn queue_automatic(st: &AppState, v: &mdm_db::settings::Values) -> anyhow::Result<()> {
    use mdm_core::updates::{AutoStep, KnownRelease, Phase};
    if !v.bool(AUTO_RELEASE) {
        return Ok(());
    }
    let t = match trusted_index(st)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
    {
        Ok(t) => t,
        Err(state) => {
            tracing::warn!(reason = state.why(), "no automatic agent release");
            return Ok(());
        }
    };
    let phases: std::collections::HashMap<String, Phase> = db::rollouts(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|r| (r.version, Phase::parse(&r.phase)))
        .collect();
    let halted: std::collections::HashSet<String> = db::halted(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|(v, _)| v)
        .collect();
    let releases = mdm_db::releases::list(&st.pool, st.tenant_id).await?;
    refresh_queued(st, &t, &releases).await?;
    let known: Vec<KnownRelease> = releases
        .iter()
        .map(|r| KnownRelease {
            waiting: r.from_publisher()
                && !halted.contains(&r.version)
                && phases.get(&r.version).is_none_or(|p| *p == Phase::Waiting),
            hashes: r
                .payload()
                .map(|p| p.packages.into_iter().map(|p| p.sha256).collect())
                .unwrap_or_default(),
            version: r.version.clone(),
        })
        .collect();
    let (version, requeue) = match updates::auto_step(&t.index, &known) {
        AutoStep::Nothing => return Ok(()),
        AutoStep::Queue(v) => (v, false),
        AutoStep::Requeue(v) => (v, true),
        AutoStep::Withdraw(version) => {
            let mut tx = st.pool.begin().await?;
            db::set_halted(&mut tx, st.tenant_id, &version, Some(ROLLOUT_ACTOR)).await?;
            audit::append(
                &mut tx,
                st.tenant_id,
                ROLLOUT_ACTOR,
                "agent_release.halt",
                &format!("agent_release:{version}"),
                json!({"reason": "the publisher took this version off its list"}),
            )
            .await?;
            tx.commit().await?;
            tracing::warn!(%version, "agent release halted: withdrawn by the publisher");
            return Ok(());
        }
    };
    let Some(release) = updates::index_release(&t.index, &version, st.tenant_id) else {
        return Ok(());
    };
    let missing = release.missing_desktop_addons();
    if !missing.is_empty() {
        // The same rule `release-sign` has: a desktop device would lose its tray.
        tracing::warn!(%version, missing = %missing.join(", "), "no automatic agent release: desktop add-ons are missing");
        return Ok(());
    }
    let payload = mdm_core::canonical::to_canonical(&release)?;
    // Only a container for the payload: without a signature no device takes it.
    let envelope = json!({
        "format": "unsigned", "type": "agent_release", "kid": t.kid,
        "payload": mdm_core::envelope::b64(&payload), "sig": "",
    });
    let mut tx = st.pool.begin().await?;
    let stored = mdm_db::releases::put_publisher(
        &mut tx,
        st.tenant_id,
        &mdm_db::releases::NewRelease {
            version: &version,
            kid: &t.kid,
            envelope: &envelope,
            payload_sha256: &mdm_core::secrets::sha256_hex(&payload),
            expires_at: release.expires_at,
            created_by: ROLLOUT_ACTOR,
        },
        &t.published,
        requeue,
    )
    .await?;
    if !stored {
        return Ok(()); // another round was faster
    }
    if requeue {
        let hashes: Vec<String> = release.packages.iter().map(|p| p.sha256.clone()).collect();
        db::forget_replaced(&mut tx, st.tenant_id, &version, &hashes).await?;
    }
    for p in &release.packages {
        db::want(&mut tx, st.tenant_id, &p.sha256, "agent_release").await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        ROLLOUT_ACTOR,
        if requeue {
            "agent_release.requeue"
        } else {
            "agent_release.queue"
        },
        &format!("agent_release:{version}"),
        json!({"kid": t.kid, "serial": t.index.serial, "packages": release.packages.len(),
               "wait_hours": v.int(AUTO_RELEASE_WAIT)}),
    )
    .await?;
    tx.commit().await?;
    tracing::info!(%version, "agent release queued from the publisher's index");
    Ok(())
}

/// One round over the tenant's unexpired releases: measure each one's health and move its phase
/// on (or halt it), writing every change to the audit log.
pub async fn rollout_round(st: &AppState) -> anyhow::Result<()> {
    use mdm_core::updates::{next_phase, Phase, Step};
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    if let Err(e) = queue_automatic(st, &v).await {
        // The releases already there still move on.
        tracing::warn!(error = %format!("{e:#}"), "automatic agent release");
    }
    let (strategy, trial_group) = db::strategy(&st.pool, st.tenant_id, &v).await?;
    let rows: std::collections::HashMap<String, db::RolloutRow> =
        db::rollouts(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|r| (r.version.clone(), r))
            .collect();
    let halted: std::collections::HashSet<String> = db::halted(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|(v, _)| v)
        .collect();
    let now = Utc::now();
    let index_keys = db::index_keys(&v);
    for rel in mdm_db::releases::unexpired(&st.pool, st.tenant_id, 20).await? {
        if rel.from_publisher() && !v.bool(AUTO_RELEASE) {
            continue; // offered to no one: it stays where it is
        }
        if !mdm_db::releases::second_signature_ok(&st.pool, st.tenant_id, &rel, &index_keys).await?
        {
            continue; // the same: no ML-DSA signature, though a key for it is pinned
        }
        let strategy = mdm_core::updates::Strategy {
            delay_hours: first_delay(&rel, strategy.delay_hours, &v),
            ..strategy.clone()
        };
        let (health, stats) = db::release_health(
            &st.pool,
            st.tenant_id,
            &rel.version,
            rel.created_at,
            trial_group,
        )
        .await?;
        let row = rows.get(&rel.version);
        let (phase, since, promoted) = match row {
            Some(r) => (
                Phase::parse(&r.phase),
                r.phase_started_at,
                r.promoted_at.is_some(),
            ),
            None => (Phase::Waiting, rel.created_at, false),
        };
        let mut tx = st.pool.begin().await?;
        let step = if halted.contains(&rel.version) {
            if phase == Phase::Halted {
                Step::Stay
            } else {
                Step::Move(Phase::Halted)
            }
        } else if phase == Phase::Halted {
            // Resumed by an admin: start over where it was before (from the trial).
            Step::Move(Phase::Waiting)
        } else {
            next_phase(
                &strategy,
                phase,
                since,
                rel.created_at,
                promoted,
                &health,
                now,
            )
        };
        match step {
            Step::Stay => {
                db::set_rollout(&mut tx, st.tenant_id, &rel.version, phase.as_str(), &stats)
                    .await?;
            }
            Step::Move(next) => {
                db::set_rollout(&mut tx, st.tenant_id, &rel.version, next.as_str(), &stats).await?;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    ROLLOUT_ACTOR,
                    "agent_release.phase",
                    &format!("agent_release:{}", rel.version),
                    json!({"from": phase.as_str(), "to": next.as_str(), "stats": stats}),
                )
                .await?;
            }
            Step::Halt(why) => {
                db::set_halted(&mut tx, st.tenant_id, &rel.version, Some(ROLLOUT_ACTOR)).await?;
                db::set_rollout(&mut tx, st.tenant_id, &rel.version, "halted", &stats).await?;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    ROLLOUT_ACTOR,
                    "agent_release.halt",
                    &format!("agent_release:{}", rel.version),
                    json!({"reason": why, "stats": stats}),
                )
                .await?;
                tracing::warn!(version = %rel.version, reason = %why, "agent release halted");
            }
        }
        tx.commit().await?;
    }
    Ok(())
}

/// Run the rollout engine every few minutes (`MDM_APP_UPDATES_TICK_SECS` paces it like the app
/// update engine; at most every 5 minutes).
pub fn spawn_rollouts(st: AppState, every: std::time::Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        loop {
            tick.tick().await;
            if let Err(e) = rollout_round(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "agent rollout round");
            }
        }
    });
}

#[derive(Serialize)]
pub struct Promoted {
    version: String,
    rollout: Option<db::RolloutRow>,
}

/// `POST /api/v1/agent-updates/releases/{version}/promote`: let a release past its trial / A/B
/// gate (with `agent_updates.require_promotion`). Promoting during the trial or A/B test lets it
/// go on to the gradual rollout as soon as those pass.
pub async fn promote(
    State(st): State<AppState>,
    Path(version): Path<String>,
) -> ApiResult<Json<Promoted>> {
    let actor = crate::rbac::actor();
    // Make sure the release has a rollout row (the engine may not have run yet).
    rollout_round(&st).await.map_err(ApiError::Internal)?;
    let mut tx = st.pool.begin().await?;
    if !db::promote(&mut tx, st.tenant_id, &version, &actor).await? {
        return Err(ApiError::Conflict(format!(
            "release {version} has no rollout, or was promoted already"
        )));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "agent_release.promote",
        &format!("agent_release:{version}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    rollout_round(&st).await.map_err(ApiError::Internal)?;
    let row = db::rollouts(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|r| r.version == version);
    Ok(Json(Promoted {
        version,
        rollout: row,
    }))
}

#[derive(Serialize)]
pub struct RolledOut {
    version: String,
    phase: &'static str,
    commands_sent: u32,
}

/// `POST /api/v1/agent-updates/releases/{version}/rollout-now`: skip the remaining phases (trial,
/// A/B test, Promote, stages) and offer the release to every device whose group allows automatic
/// updates; agents that know `update_agent` are told to look at once. Paused and manual groups,
/// pins and halted releases are respected.
pub async fn rollout_now(
    State(st): State<AppState>,
    Path(version): Path<String>,
) -> ApiResult<Json<RolledOut>> {
    let actor = crate::rbac::actor();
    rollout_round(&st).await.map_err(ApiError::Internal)?;
    let mut tx = st.pool.begin().await?;
    if !db::complete_now(&mut tx, st.tenant_id, &version, &actor).await? {
        return Err(ApiError::Conflict(format!(
            "release {version} is halted, already everywhere, or not tracked"
        )));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "agent_release.rollout_now",
        &format!("agent_release:{version}"),
        json!({}),
    )
    .await?;
    // Tell the agents that know the command to look now (others find it within the hour).
    let mut sent = 0;
    if st.signer.is_some() {
        let rows: Vec<(Uuid, Option<String>, Option<Uuid>)> = sqlx::query_as(
            "SELECT id, agent_version, device_group_id FROM devices
              WHERE tenant_id = $1 AND status = 'active' AND platform IN ('windows', 'linux', 'freebsd')",
        )
        .bind(st.tenant_id)
        .fetch_all(&st.pool)
        .await?;
        for (id, current, group) in rows {
            if current.as_deref().is_some_and(|c| !is_newer(&version, c))
                || in_scope(group).is_err()
            {
                continue;
            }
            let mdm = mdm_db::inventory::current(&st.pool, id)
                .await?
                .into_iter()
                .find(|r| r.section == "mdm")
                .map(|r| r.data)
                .unwrap_or(Value::Null);
            if mdm_core::api::has_capability(&mdm, mdm_core::api::CAP_UPDATE_AGENT_COMMAND) {
                crate::policy::issue_command(
                    &st,
                    &mut tx,
                    id,
                    CommandType::UpdateAgent,
                    &json!({}),
                    86400,
                )
                .await?;
                sent += 1;
            }
        }
    }
    tx.commit().await?;
    Ok(Json(RolledOut {
        version,
        phase: "complete",
        commands_sent: sent,
    }))
}
