// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Readiness report (docs/design/dependency-checks-and-automatic-setup.md, "Build spec, step
//! 1"): before a policy is published, which devices can carry out each of its settings, which
//! will set something up first and which are blocked, with the reason and the fix; server gaps
//! first. Predicted from the inventory devices already send (`mdm_core::readiness`), so it asks
//! no device and changes nothing. Devices that don't report a fact are `not_reported`, never
//! blocked (AGENTS.md rule 5).
//!
//! `POST /api/v1/readiness` (`policy.view`) and `GET /api/v1/devices/{id}/readiness`
//! (`device.view`); device-group scopes apply to both.

use crate::{effective, policy::SETTING_SCHEMAS, rbac, setting_support, AppState};
use axum::extract::{Path, State};
use axum::Json;
use mdm_core::device_setup::Setting as SetupSetting;
use mdm_core::keys::KeyRole;
use mdm_core::platform::Platform;
use mdm_core::policy::Setting;
use mdm_core::readiness::{self as rd, Check, Device, Outcome, Requirement, State as Rs, Where};
use mdm_db::{devices, keys, policies};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use uuid::Uuid;

/// Devices evaluated one by one at most; above this the answer has counts by server checks only.
pub const MAX_DEVICES: usize = 50_000;
/// Blocked devices listed per setting.
pub const MAX_LISTED: usize = 200;
/// Inventory older than this is not used (`not_reported`).
const MAX_AGE_DAYS: i32 = 30;

/// Requirements per setting type, from the embedded schemas.
pub fn requirements() -> &'static BTreeMap<String, Vec<Requirement>> {
    static R: OnceLock<BTreeMap<String, Vec<Requirement>>> = OnceLock::new();
    R.get_or_init(|| {
        SETTING_SCHEMAS
            .iter()
            .filter_map(|(t, text)| {
                let v: Value = serde_json::from_str(text).ok()?;
                // Malformed lists fail `every_schema_declares_valid_requirements`.
                let r = rd::requirements(&v).ok()?;
                (!r.is_empty()).then(|| (t.to_string(), r))
            })
            .collect()
    })
}

fn schema_of(t: &str) -> Option<Value> {
    let text = SETTING_SCHEMAS.iter().find(|(n, _)| *n == t)?.1;
    serde_json::from_str(text).ok()
}

fn title_of(t: &str) -> Option<String> {
    schema_of(t)?["title"].as_str().map(str::to_string)
}

/// The setting's value with its schema's defaults, as the agent will apply it.
fn value_of(s: &Setting) -> Value {
    match schema_of(&s.setting_type) {
        Some(schema) => rd::with_defaults(&schema, &s.value),
        None => s.value.clone(),
    }
}

fn server_outcome(id: &str, title: &str, gap: Option<(&str, &str)>) -> Outcome {
    Outcome {
        id: id.into(),
        title: title.into(),
        state: if gap.is_some() {
            Rs::Blocked
        } else {
            Rs::Ready
        },
        reason: gap.map(|g| g.0.to_string()),
        fix: gap.map(|g| g.1.to_string()).unwrap_or_default(),
        restart: false,
        recipe: None,
        recipe_state: None,
    }
}

/// Answer one named server check (`rd::SERVER_CHECKS`).
async fn server_check(st: &AppState, name: &str) -> ApiResult<Outcome> {
    let pool = &st.pool;
    let t = st.tenant_id;
    Ok(match name {
        "kek" => server_outcome(
            name,
            "Key-encryption key",
            st.signer.is_none().then_some((
                "MDM_KEK is not set, so nothing can be signed or sealed",
                "Set MDM_KEK on the server and restart it",
            )),
        ),
        "signing_keys" => {
            let policy = keys::active(pool, t, KeyRole::Policy).await?;
            let command = keys::active(pool, t, KeyRole::Command).await?;
            let gap = if st.signer.is_none() {
                Some((
                    "MDM_KEK is not set",
                    "Set MDM_KEK on the server and restart it",
                ))
            } else if policy.is_none() || command.is_none() {
                Some((
                    "no active policy or command signing key",
                    "Make and activate the signing keys under Settings, Signing keys",
                ))
            } else {
                None
            };
            server_outcome(name, "Signing keys", gap)
        }
        "vault_key" => {
            let k = keys::active(pool, t, KeyRole::Vault).await?;
            server_outcome(
                name,
                "Credential vault key",
                k.is_none().then_some((
                    "no active vault key, so devices can't escrow passwords or recovery keys",
                    "Make and activate a vault key under Settings, Signing keys",
                )),
            )
        }
        "content_store" => server_outcome(
            name,
            "Content store",
            st.content.is_none().then_some((
                "the content store is not configured",
                "Set MDM_CONTENT_DIR on the server",
            )),
        ),
        "staging" => {
            let last: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
                "SELECT max(last_poll_at) FROM app_sources WHERE tenant_id = $1",
            )
            .bind(t)
            .fetch_one(pool)
            .await?;
            let fresh = last.is_some_and(|l| chrono::Utc::now() - l < chrono::Duration::days(1));
            server_outcome(
                name,
                "Staging",
                (!fresh).then_some((
                    "staging hasn't checked a feed in the last day",
                    "Run staging (MDM_STAGING=connected) and track at least one app from a feed",
                )),
            )
        }
        "identity_provider" => {
            let p = mdm_db::oidc::get(pool, t).await?;
            server_outcome(
                name,
                "Identity provider",
                p.is_none().then_some((
                    "no identity provider is set up",
                    "Set up single sign-on under Settings, Single sign-on",
                )),
            )
        }
        "backups" => {
            let done: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
                "SELECT max(finished_at) FROM backups WHERE tenant_id = $1 AND status IN ('done', 'unverified')",
            )
            .bind(t)
            .fetch_one(pool)
            .await?;
            let fresh = done.is_some_and(|l| chrono::Utc::now() - l < chrono::Duration::days(2));
            server_outcome(
                name,
                "Backups",
                (!fresh).then_some((
                    "no backup finished in the last two days",
                    "Set MDM_BACKUP_DIR and MDM_BACKUP_RECIPIENTS, then check the Backups page",
                )),
            )
        }
        "device_sso" => {
            let on = crate::sso::config(st).await?;
            server_outcome(
                name,
                "Silent sign-on on managed devices",
                if st.sso_device_origin.is_none() {
                    Some((
                        "the server has no certificate address",
                        "Set MDM_SSO_DEVICE_URL and MDM_SSO_DEVICE_LISTEN on the server",
                    ))
                } else if on.is_none() {
                    Some((
                        "MyDM isn't the identity provider of any app",
                        "Turn on single sign-on for apps (sso.mode) under Settings",
                    ))
                } else if on.is_some_and(|c| c.device_origin.is_none()) {
                    Some((
                        "sign-in with managed devices is off",
                        "Turn on \"Sign in silently on managed devices\" under Settings",
                    ))
                } else if mdm_db::pki::active(pool, t, "device_identity")
                    .await?
                    .is_none()
                {
                    Some((
                        "there is no device identity CA",
                        "Make one under Settings, Certificates",
                    ))
                } else {
                    None
                },
            )
        }
        other => {
            return Err(ApiError::Internal(anyhow::anyhow!(
                "unknown server check {other}"
            )))
        }
    })
}

/// The server checks the settings name, each answered once, in a stable order.
async fn server_checks(
    st: &AppState,
    settings: &[Setting],
) -> ApiResult<BTreeMap<String, Outcome>> {
    let mut names: BTreeSet<String> = settings
        .iter()
        .filter_map(|s| requirements().get(&s.setting_type).map(|r| (s, r)))
        .flat_map(|(s, reqs)| {
            let value = value_of(s);
            reqs.iter()
                .filter(|r| r.place == Where::Server && rd::applies(r, &value))
                .filter_map(|r| match &r.check {
                    Check::Server { name } => Some(name.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .collect();
    // Every published setting is signed: the signing keys are checked for any policy.
    if !settings.is_empty() {
        names.insert("signing_keys".into());
    }
    let mut out = BTreeMap::new();
    for n in names {
        let o = server_check(st, &n).await?;
        out.insert(n, o);
    }
    Ok(out)
}

/// One device with its facts.
pub struct Fleet {
    pub id: Uuid,
    pub hostname: Option<String>,
    pub group_id: Option<Uuid>,
    pub facts: Device,
}

/// Inventory sections the requirements read (plus `mdm` for the agent's type list).
fn sections_needed() -> Vec<String> {
    let mut s: BTreeSet<String> = ["os", "mdm"].iter().map(|s| s.to_string()).collect();
    for r in requirements().values().flatten() {
        if let Check::Fact { pointer, .. } = &r.check {
            if let Some(sec) = pointer.trim_start_matches('/').split('/').next() {
                s.insert(sec.to_string());
            }
        }
        if matches!(r.check, Check::Edition { .. }) {
            s.insert("os".into());
        }
        if matches!(r.check, Check::Recipe { .. }) {
            s.insert(mdm_core::device_setup::SECTION.into());
        }
    }
    s.into_iter().collect()
}

async fn load_fleet(
    st: &AppState,
    groups: Option<&[Uuid]>,
    device: Option<Uuid>,
) -> ApiResult<(usize, Vec<Fleet>)> {
    let rows: Vec<(Uuid, Option<String>, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, hostname, platform, device_group_id FROM devices
          WHERE tenant_id = $1 AND status <> 'retired'
            AND ($2::uuid[] IS NULL OR device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR id = $3)
          ORDER BY hostname NULLS LAST, id
          LIMIT $4",
    )
    .bind(st.tenant_id)
    .bind(groups)
    .bind(device)
    .bind(MAX_DEVICES as i64 + 1)
    .fetch_all(&st.pool)
    .await?;
    if rows.len() > MAX_DEVICES {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM devices WHERE tenant_id = $1 AND status <> 'retired'
               AND ($2::uuid[] IS NULL OR device_group_id = ANY($2))",
        )
        .bind(st.tenant_id)
        .bind(groups)
        .fetch_one(&st.pool)
        .await?;
        return Ok((n as usize, vec![]));
    }
    let ids: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
    let inv: Vec<(Uuid, String, Value)> = sqlx::query_as(
        "SELECT i.device_id, i.section, i.data FROM device_inventory i
          JOIN devices d ON d.id = i.device_id AND d.tenant_id = $1
          WHERE i.device_id = ANY($2) AND i.section = ANY($3)
            AND i.observed_at > now() - make_interval(days => $4)",
    )
    .bind(st.tenant_id)
    .bind(&ids)
    .bind(sections_needed())
    .bind(MAX_AGE_DAYS)
    .fetch_all(&st.pool)
    .await?;
    let mut by: BTreeMap<Uuid, BTreeMap<String, Value>> = BTreeMap::new();
    for (d, s, v) in inv {
        by.entry(d).or_default().insert(s, v);
    }
    let fleet: Vec<Fleet> = rows
        .into_iter()
        .map(|(id, hostname, platform, group_id)| Fleet {
            id,
            hostname,
            group_id,
            facts: Device {
                platform,
                sections: by.remove(&id).unwrap_or_default(),
                setup: None,
            },
        })
        .collect();
    Ok((fleet.len(), fleet))
}

/// The `mdm.device_setup@1` among these settings.
pub(crate) fn setup_of(settings: &[Setting]) -> Option<SetupSetting> {
    settings
        .iter()
        .find(|s| s.type_name() == mdm_core::device_setup::SETTING_NAME)
        .map(|s| serde_json::from_value(s.value.clone()).unwrap_or_default())
}

/// Fill in the automatic setup each Linux device's policy allows: the setting among those being
/// checked, else the one its group already has. Looked up only where a recipe is asked for.
async fn add_setup(st: &AppState, settings: &[Setting], fleet: &mut [Fleet]) -> ApiResult<()> {
    let asked = settings.iter().any(|s| {
        requirements()
            .get(&s.setting_type)
            .is_some_and(|r| r.iter().any(|r| matches!(r.check, Check::Recipe { .. })))
    });
    if !asked {
        return Ok(());
    }
    let here = setup_of(settings);
    let mut by_group: BTreeMap<Option<Uuid>, Option<SetupSetting>> = BTreeMap::new();
    for d in fleet.iter_mut().filter(|d| d.facts.platform == "linux") {
        if here.is_some() {
            d.facts.setup = here.clone();
            continue;
        }
        if let std::collections::btree_map::Entry::Vacant(e) = by_group.entry(d.group_id) {
            let s = effective::group_settings(st, d.group_id, Platform::Linux).await?;
            e.insert(setup_of(&s));
        }
        d.facts.setup = by_group.get(&d.group_id).cloned().flatten();
    }
    Ok(())
}

/// The platforms a setting reaches: its own list, else its schema's `x-platforms`.
fn reaches(s: &Setting, platform: &str) -> bool {
    if !s.platforms.is_empty() {
        return s.platforms.iter().any(|p| p.as_str() == platform);
    }
    setting_support::platforms()
        .get(&s.setting_type)
        .is_none_or(|p| p.is_empty() || p.iter().any(|x| x == platform))
}

/// A requirement of a setting, as the report lists it.
#[derive(Serialize)]
pub struct RequirementSummary {
    pub id: String,
    pub title: String,
    #[serde(rename = "where")]
    pub place: Where,
    pub fix: String,
    pub setup: rd::Setup,
    pub restart: bool,
}

/// How many of the devices a setting reaches are in each state.
#[derive(Serialize, Default)]
pub struct Counts {
    pub ready: usize,
    pub setup: usize,
    pub blocked: usize,
    pub not_reported: usize,
}

/// A device that is blocked or needs setting up, with the requirements in that state.
#[derive(Serialize)]
pub struct ListedDevice {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub group_id: Option<Uuid>,
    pub requirements: Vec<Outcome>,
}

/// Readiness of one setting.
#[derive(Serialize)]
pub struct SettingReport {
    #[serde(rename = "type")]
    pub setting_type: String,
    pub id: String,
    pub title: Option<String>,
    pub requirements: Vec<RequirementSummary>,
    pub server_state: Rs,
    pub server: Vec<Outcome>,
    /// Devices the setting reaches.
    pub devices: usize,
    pub counts: Counts,
    /// Up to `MAX_LISTED` blocked devices.
    pub blocked: Vec<ListedDevice>,
    /// Up to `MAX_LISTED` devices that need setting up.
    pub setup: Vec<ListedDevice>,
    /// One device only: its state for the setting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<Rs>,
    /// One device only: every outcome, not only the blocking ones.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcomes: Option<Vec<Outcome>>,
}

/// A readiness report.
#[derive(Serialize)]
pub struct Report {
    pub server_state: Rs,
    /// Gaps first, then the checks that pass.
    pub server: Vec<Outcome>,
    pub devices: usize,
    pub evaluated: usize,
    /// Over `MAX_DEVICES`: only the server checks were evaluated; ask again for a group.
    pub too_many_devices: bool,
    pub settings: Vec<SettingReport>,
}

/// Answer of `POST /api/v1/readiness`.
#[derive(Serialize)]
pub struct PolicyReadiness {
    #[serde(flatten)]
    pub report: Report,
    /// Apps that need the same package in versions that exclude each other
    /// (docs/design/app-dependencies.md, "When dependencies change").
    pub app_conflicts: Vec<crate::app_dependencies::AppConflict>,
    /// The groups evaluated; `null` = every device in scope.
    pub group_ids: Option<Vec<Uuid>>,
}

/// Answer of `GET /api/v1/devices/{id}/readiness`.
#[derive(Serialize)]
pub struct DeviceReadiness {
    #[serde(flatten)]
    pub report: Report,
    /// Apps that need the same package in versions that exclude each other
    /// (docs/design/app-dependencies.md, "When dependencies change").
    pub app_conflicts: Vec<crate::app_dependencies::AppConflict>,
    pub device_id: Uuid,
}

/// The report for settings over a fleet (pure apart from the server answers; tested below).
pub fn report(
    settings: &[Setting],
    server: &BTreeMap<String, Outcome>,
    devices: usize,
    fleet: &[Fleet],
) -> Report {
    let empty = vec![];
    let mut items = vec![];
    for s in settings {
        let reqs = requirements().get(&s.setting_type).unwrap_or(&empty);
        let value = value_of(s);
        let srv: Vec<&Outcome> = reqs
            .iter()
            .filter(|r| r.place == Where::Server && rd::applies(r, &value))
            .filter_map(|r| match &r.check {
                Check::Server { name } => server.get(name),
                _ => None,
            })
            .collect();
        let server_state = srv.iter().fold(Rs::Ready, |a, o| a.worst(o.state));
        let mut counts = Counts::default();
        let mut blocked = vec![];
        let mut setup = vec![];
        let mut reached = 0;
        for d in fleet.iter().filter(|d| reaches(s, &d.facts.platform)) {
            reached += 1;
            let (state, outs) = rd::device_setting(&s.setting_type, reqs, &value, &d.facts);
            let key = match state {
                Rs::Ready => "ready",
                Rs::Setup => "setup",
                Rs::Blocked => "blocked",
                Rs::NotReported | Rs::Unknown => "not_reported",
            };
            *match key {
                "ready" => &mut counts.ready,
                "setup" => &mut counts.setup,
                "blocked" => &mut counts.blocked,
                _ => &mut counts.not_reported,
            } += 1;
            let entry = |want: Rs| ListedDevice {
                device_id: d.id,
                hostname: d.hostname.clone(),
                platform: d.facts.platform.clone(),
                group_id: d.group_id,
                requirements: outs.iter().filter(|o| o.state == want).cloned().collect(),
            };
            if state == Rs::Blocked && blocked.len() < MAX_LISTED {
                blocked.push(entry(Rs::Blocked));
            } else if state == Rs::Setup && setup.len() < MAX_LISTED {
                setup.push(entry(Rs::Setup));
            }
        }
        items.push(SettingReport {
            setting_type: s.setting_type.clone(),
            id: s.id.clone(),
            title: title_of(&s.setting_type),
            requirements: reqs
                .iter()
                .filter(|r| rd::applies(r, &value))
                .map(|r| RequirementSummary {
                    id: r.id.clone(),
                    title: r.title.clone(),
                    place: r.place,
                    fix: r.fix.clone(),
                    setup: r.setup,
                    restart: r.restart,
                })
                .collect(),
            server_state,
            server: srv.into_iter().cloned().collect(),
            devices: reached,
            counts,
            blocked,
            setup,
            state: None,
            outcomes: None,
        });
    }
    let worst_server = server.values().fold(Rs::Ready, |a, o| a.worst(o.state));
    let mut server_sorted: Vec<&Outcome> = server.values().collect();
    server_sorted.sort_by_key(|o| (o.state != Rs::Blocked, o.id.clone()));
    Report {
        server_state: worst_server,
        server: server_sorted.into_iter().cloned().collect(),
        devices,
        evaluated: fleet.len(),
        too_many_devices: fleet.is_empty() && devices > 0,
        settings: items,
    }
}

#[derive(Deserialize, Default)]
pub struct ReadinessRequest {
    #[serde(default)]
    policy_id: Option<Uuid>,
    #[serde(default)]
    version: Option<i64>,
    #[serde(default)]
    draft: bool,
    /// Settings as in a publish body, when not a stored policy.
    #[serde(default)]
    settings: Option<Vec<Value>>,
    #[serde(default)]
    group_id: Option<Uuid>,
}

/// `POST /api/v1/readiness`: readiness for a policy version, a policy's draft or a list of
/// settings, over a group, the groups the policy is assigned to, or every device in scope.
pub async fn readiness(
    State(st): State<AppState>,
    Json(req): Json<ReadinessRequest>,
) -> ApiResult<Json<PolicyReadiness>> {
    let scope = rbac::scope();
    let settings: Vec<Setting> = match (req.policy_id, req.version, req.draft, &req.settings) {
        (Some(p), Some(v), false, None) => {
            let mut conn = st.pool.acquire().await?;
            let row = policies::version(&mut conn, st.tenant_id, p, v)
                .await?
                .ok_or(ApiError::NotFound)?;
            effective::version_settings(row.envelope)?
        }
        (Some(p), None, true, None) => {
            let d = policies::draft(&st.pool, st.tenant_id, p)
                .await?
                .ok_or(ApiError::NotFound)?;
            parse_settings(
                d.body
                    .0
                    .get("settings")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
            )?
        }
        (_, None, false, Some(list)) => parse_settings(list.clone())?,
        _ => {
            return Err(ApiError::BadRequest(
                "give policy_id with version, policy_id with draft: true, or settings".into(),
            ))
        }
    };
    if settings.len() > 1000 {
        return Err(ApiError::BadRequest("at most 1000 settings".into()));
    }
    // Which groups: the one asked for, else those the policy is assigned to, else all in scope.
    let mut groups: Option<Vec<Uuid>> = match (req.group_id, req.policy_id) {
        (Some(g), _) => Some(vec![g]),
        (None, Some(p)) => {
            let g: Vec<Uuid> = sqlx::query_scalar(
                "SELECT DISTINCT group_id FROM group_policy_assignments WHERE tenant_id = $1 AND policy_id = $2",
            )
            .bind(st.tenant_id)
            .bind(p)
            .fetch_all(&st.pool)
            .await?;
            (!g.is_empty()).then_some(g)
        }
        (None, None) => None,
    };
    if let Some(s) = &scope {
        if req.group_id.is_some_and(|g| !s.contains(&g)) {
            return Err(ApiError::NotFound);
        }
        groups = Some(match groups {
            Some(g) => g.into_iter().filter(|g| s.contains(g)).collect(),
            None => s.clone(),
        });
    }
    let server = server_checks(&st, &settings).await?;
    let (devices, mut fleet) = load_fleet(&st, groups.as_deref(), None).await?;
    add_setup(&st, &settings, &mut fleet).await?;
    let report = report(&settings, &server, devices, &fleet);
    let app_conflicts =
        app_conflicts(&st, &settings, Some(groups.as_deref().unwrap_or(&[]))).await?;
    Ok(Json(PolicyReadiness {
        report,
        app_conflicts,
        group_ids: groups,
    }))
}

/// Apps of `settings` that need the same package as another app in a version the two can't share
/// (docs/design/app-dependencies.md, "When dependencies change"): with `groups`, also against the
/// Windows apps those groups already get, keeping only pairs with an app of `settings`.
async fn app_conflicts(
    st: &AppState,
    settings: &[Setting],
    groups: Option<&[Uuid]>,
) -> ApiResult<Vec<crate::app_dependencies::AppConflict>> {
    let mine = crate::app_dependencies::apps_of(settings);
    if mine.is_empty() {
        return Ok(vec![]);
    }
    let mut all = mine.clone();
    if let Some(groups) = groups {
        for g in groups.iter().take(MAX_CONFLICT_GROUPS) {
            let theirs = effective::group_settings(st, Some(*g), Platform::Windows).await?;
            all.extend(crate::app_dependencies::apps_of(&theirs));
        }
    }
    let ix = crate::app_dependencies::Index::load(st).await?;
    let touching = groups.map(|_| &mine);
    Ok(ix.conflicts_among(&all, touching))
}

/// Groups a policy's apps are compared against at most.
const MAX_CONFLICT_GROUPS: usize = 50;

fn parse_settings(list: Vec<Value>) -> ApiResult<Vec<Setting>> {
    list.into_iter()
        .map(|v| {
            serde_json::from_value(v).map_err(|e| ApiError::BadRequest(format!("setting: {e}")))
        })
        .collect()
}

/// `GET /api/v1/devices/{id}/readiness`: the device's readiness for its effective policy.
pub async fn device_readiness(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
) -> ApiResult<Json<DeviceReadiness>> {
    let d = devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = rbac::scope() {
        if !d.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    let platform: Platform = d.platform.parse().unwrap_or(Platform::Unknown);
    let settings = effective::group_settings(&st, d.device_group_id, platform).await?;
    let server = server_checks(&st, &settings).await?;
    let (_, mut fleet) = load_fleet(&st, None, Some(device_id)).await?;
    add_setup(&st, &settings, &mut fleet).await?;
    let mut report = report(&settings, &server, fleet.len(), &fleet);
    // One device: every outcome of each setting, not only the blocking ones.
    if let Some(dev) = fleet.first() {
        for (item, s) in report.settings.iter_mut().zip(&settings) {
            let reqs = requirements()
                .get(&s.setting_type)
                .cloned()
                .unwrap_or_default();
            let (state, outs) =
                rd::device_setting(&s.setting_type, &reqs, &value_of(s), &dev.facts);
            item.state = Some(if reaches(s, &dev.facts.platform) {
                state
            } else {
                Rs::Ready
            });
            item.outcomes = Some(outs);
        }
    }
    let app_conflicts = app_conflicts(&st, &settings, None).await?;
    Ok(Json(DeviceReadiness {
        report,
        app_conflicts,
        device_id,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_schema_declares_valid_requirements() {
        for (t, text) in SETTING_SCHEMAS {
            let v: Value = serde_json::from_str(text).unwrap();
            if let Err(e) = rd::requirements(&v) {
                panic!("{t}: {e}");
            }
        }
    }

    fn setting(t: &str, value: Value) -> Setting {
        serde_json::from_value(json!({"type": t, "value": value})).unwrap()
    }

    fn device(platform: &str, sections: Value) -> Fleet {
        Fleet {
            id: Uuid::new_v4(),
            hostname: Some(format!("{platform}-pc")),
            group_id: None,
            facts: Device {
                platform: platform.into(),
                sections: serde_json::from_value(sections).unwrap(),
                setup: None,
            },
        }
    }

    #[test]
    fn counts_blocked_and_not_reported_apart() {
        let s = setting("mdm.disk_encryption@1", json!({}));
        let fleet = vec![
            device(
                "windows",
                json!({"security": {"tpm_present": true}, "os": {"version": "Windows 11 Pro"}}),
            ),
            device(
                "windows",
                json!({"security": {"tpm_present": false}, "os": {"version": "Windows 11 Pro"}}),
            ),
            device("windows", json!({})),
            device("android", json!({})),
        ];
        let v = serde_json::to_value(report(&[s], &BTreeMap::new(), 4, &fleet)).unwrap();
        let item = &v["settings"][0];
        assert_eq!(item["devices"], 4);
        assert_eq!(item["counts"]["ready"], 2, "the phone needs no TPM: {item}");
        assert_eq!(item["counts"]["blocked"], 1);
        assert_eq!(
            item["counts"]["not_reported"], 1,
            "a PC that reports nothing (rule 5)"
        );
        assert_eq!(item["blocked"][0]["hostname"], "windows-pc");
        assert_eq!(item["blocked"][0]["requirements"][0]["id"], "tpm");
    }

    #[test]
    fn server_gaps_come_first() {
        let s = setting("windows.bitlocker@1", json!({}));
        let mut server = BTreeMap::new();
        server.insert(
            "vault_key".to_string(),
            server_outcome("vault_key", "Vault", Some(("no key", "make one"))),
        );
        let v = serde_json::to_value(report(&[s], &server, 0, &[])).unwrap();
        assert_eq!(v["server_state"], "blocked");
        assert_eq!(v["server"][0]["id"], "vault_key");
        assert_eq!(v["settings"][0]["server_state"], "blocked");
    }
}
