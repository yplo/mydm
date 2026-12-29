// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Effective policy of a device or a device group (docs/design/policy-model.md, "Effective
//! policy"): the group's signed manifest merged for one platform exactly as the agents merge it
//! (`mdm_core::policy::merge`), with every kept setting traced to the policy and policy version
//! that supplied it, and every value that lost listed with its policy, version and the reason.
//!
//! Read-only and computed on request from what devices are sent: no table, no device change.

use crate::{rbac, AppState};
use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use mdm_core::{
    envelope::{parse_payload, Envelope},
    platform::Platform,
    policy::{
        merge, split_type, GroupManifest, MergedSetting, PolicyRef, PolicyVersion, Scope, Setting,
    },
};
use mdm_db::{
    commands, devices, groups, policies,
    user_groups::{GroupRef, Holder},
};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct EffectiveQuery {
    /// `windows`, `linux` or `android`; default: the platform most of the group's devices run.
    #[serde(default)]
    platform: Option<String>,
    /// IDs of user groups, comma-separated: merge their policies too, as the devices whose person
    /// is in exactly these groups do. One of the sets in `devices.expected`, otherwise 404.
    #[serde(default)]
    user_groups: Option<String>,
}

/// One assigned policy version as the manifest names it.
#[derive(Clone)]
struct Source {
    /// The user group it comes through; `None`: the device's own group.
    user_group: Option<mdm_db::user_groups::GroupRef>,
    version: PolicyVersion,
    priority: i32,
    published_by: String,
    published_at: DateTime<Utc>,
}

/// What the latest signed manifests of one or more groups assign, read back from the stored
/// envelopes.
#[derive(Clone)]
struct Assigned {
    /// Of the first group's manifest (a device's own group).
    revision: i64,
    issued_at: DateTime<Utc>,
    refs: Vec<PolicyRef>,
    sources: Vec<Source>,
}

fn payload<T: serde::de::DeserializeOwned>(env: Value) -> ApiResult<T> {
    let env: Envelope = serde_json::from_value(env).map_err(|e| ApiError::Internal(e.into()))?;
    let bytes = env
        .payload_bytes()
        .map_err(|e| ApiError::Internal(e.into()))?;
    parse_payload(&bytes).map_err(|e| ApiError::Internal(e.into()))
}

/// The assignments of all these groups together, as an agent in them merges them.
async fn assigned_of(st: &AppState, groups: &[Uuid]) -> ApiResult<Option<Assigned>> {
    let mut found = Vec::new();
    for g in groups {
        found.extend(assigned(st, *g).await?);
    }
    Ok(combine(found))
}

/// Several groups' assignments as one: a policy version in two of them counts once, at its
/// highest priority.
fn combine(groups: impl IntoIterator<Item = Assigned>) -> Option<Assigned> {
    let mut out: Option<Assigned> = None;
    for a in groups {
        let Some(all) = &mut out else {
            out = Some(a);
            continue;
        };
        all.refs.extend(a.refs);
        for s in a.sources {
            let same = |x: &&mut Source| {
                x.version.policy_id == s.version.policy_id && x.version.version == s.version.version
            };
            match all.sources.iter_mut().find(same) {
                Some(x) if x.priority < s.priority => *x = s,
                Some(_) => {}
                None => all.sources.push(s),
            }
        }
    }
    out
}

/// The merged hashes one request needs on one platform: each group's assignments are read once
/// and each set of groups is merged once, however many devices are in it.
struct Merges<'a> {
    st: &'a AppState,
    platform: Platform,
    assigned: HashMap<Uuid, Option<Assigned>>,
    hashes: HashMap<Vec<Uuid>, Option<String>>,
}

impl<'a> Merges<'a> {
    fn new(st: &'a AppState, platform: Platform) -> Self {
        Self {
            st,
            platform,
            assigned: HashMap::new(),
            hashes: HashMap::new(),
        }
    }

    /// The hash a device in these groups should report; `None`: none of them assigns anything.
    async fn sha256(&mut self, groups: &[Uuid]) -> ApiResult<Option<String>> {
        // Groups without a signed manifest add nothing, so sets that differ only in them are one.
        let unread: Vec<Uuid> = groups
            .iter()
            .copied()
            .filter(|g| !self.assigned.contains_key(g))
            .collect();
        for g in unread {
            let a = assigned(self.st, g).await?;
            self.assigned.insert(g, a);
        }
        let mut key: Vec<Uuid> = groups
            .iter()
            .copied()
            .filter(|g| matches!(self.assigned.get(g), Some(Some(_))))
            .collect();
        key.sort_unstable();
        key.dedup();
        if let Some(sha) = self.hashes.get(&key) {
            return Ok(sha.clone());
        }
        let all = combine(
            key.iter()
                .filter_map(|g| self.assigned.get(g).cloned().flatten()),
        );
        let sha = match all {
            Some(a) => {
                let versions: Vec<PolicyVersion> =
                    a.sources.into_iter().map(|s| s.version).collect();
                Some(
                    merge(&a.refs, &versions, self.platform)
                        .sha256()
                        .map_err(|e| ApiError::Internal(e.into()))?,
                )
            }
            None => None,
        };
        self.hashes.insert(key, sha.clone());
        Ok(sha)
    }
}

async fn assigned(st: &AppState, group_id: Uuid) -> ApiResult<Option<Assigned>> {
    let Some(row) = policies::latest_group_manifest(&st.pool, st.tenant_id, group_id).await? else {
        return Ok(None);
    };
    let manifest: GroupManifest = payload(row.envelope)?;
    let user_group = mdm_db::user_groups::name(&st.pool, st.tenant_id, group_id).await?;
    let mut conn = st.pool.acquire().await?;
    let mut sources = Vec::new();
    for r in &manifest.policies {
        // Versions are never deleted (archived policies keep theirs), so a miss is an error.
        let v = policies::version(&mut conn, st.tenant_id, r.policy_id, r.version)
            .await?
            .ok_or_else(|| {
                ApiError::Internal(anyhow::anyhow!(
                    "manifest names policy {} v{} which is missing",
                    r.policy_id,
                    r.version
                ))
            })?;
        sources.push(Source {
            user_group: user_group.clone(),
            version: payload(v.envelope)?,
            priority: r.priority,
            published_by: v.published_by,
            published_at: v.published_at,
        });
    }
    Ok(Some(Assigned {
        revision: row.revision,
        issued_at: manifest.issued_at,
        refs: manifest.policies,
        sources,
    }))
}

/// The settings a device of this group and platform should hold: the group's merged policy
/// (readiness, `readiness.rs`). `None` is a device without a group: it gets the group kept for
/// those (`root_policy::policy_group`).
pub(crate) async fn group_settings(
    st: &AppState,
    group_id: Option<Uuid>,
    platform: Platform,
) -> ApiResult<Vec<Setting>> {
    let group_id = mdm_db::root_policy::policy_group(&st.pool, st.tenant_id, group_id).await?;
    let Some(g) = group_id else {
        return Ok(vec![]);
    };
    let Some(a) = assigned(st, g).await? else {
        return Ok(vec![]);
    };
    let versions: Vec<PolicyVersion> = a.sources.iter().map(|s| s.version.clone()).collect();
    let merged = merge(&a.refs, &versions, platform);
    Ok(merged.settings.iter().map(|m| m.setting.clone()).collect())
}

/// The settings a device should hold: its own group's policies and those of its device user's
/// user groups (`mdm_db::user_groups::policy_groups`).
pub(crate) async fn device_settings(
    st: &AppState,
    device: &devices::Device,
) -> ApiResult<Vec<Setting>> {
    let platform: Platform = device.platform.parse().unwrap_or(Platform::Unknown);
    let groups = mdm_db::user_groups::policy_groups(&st.pool, st.tenant_id, device).await?;
    let Some(a) = assigned_of(st, &groups).await? else {
        return Ok(vec![]);
    };
    let versions: Vec<PolicyVersion> = a.sources.iter().map(|s| s.version.clone()).collect();
    let merged = merge(&a.refs, &versions, platform);
    Ok(merged.settings.into_iter().map(|m| m.setting).collect())
}

/// What these groups' policies add up to on one platform.
pub(crate) async fn explain_groups(
    st: &AppState,
    groups: &[Uuid],
    platform: Platform,
) -> ApiResult<Explained> {
    match assigned_of(st, groups).await? {
        Some(a) => Ok(explain(&a, platform, &policy_names(st).await?, None)?.0),
        None => Ok(empty(platform)),
    }
}

/// The setting of this type (its name, without the major) that a group's policies give each platform,
/// with when the group's manifest was signed. The highest priority counts where several have other ids.
pub(crate) async fn group_setting(
    st: &AppState,
    group_id: Uuid,
    type_name: &str,
) -> ApiResult<Vec<(Platform, DateTime<Utc>, MergedSetting)>> {
    let Some(a) = assigned(st, group_id).await? else {
        return Ok(vec![]);
    };
    let versions: Vec<PolicyVersion> = a.sources.into_iter().map(|s| s.version).collect();
    Ok([
        Platform::Windows,
        Platform::Linux,
        Platform::Freebsd,
        Platform::Android,
    ]
    .into_iter()
    .filter_map(|p| {
        merge(&a.refs, &versions, p)
            .settings
            .into_iter()
            .filter(|m| m.setting.type_name() == type_name)
            .max_by_key(|m| m.priority)
            .map(|m| (p, a.issued_at, m))
    })
    .collect())
}

/// The settings of a stored policy version.
pub(crate) fn version_settings(envelope: Value) -> ApiResult<Vec<Setting>> {
    Ok(payload::<PolicyVersion>(envelope)?.settings)
}

/// A setting's state in the device's latest report, by type and id.
fn reported_state(report: Option<&Value>, s: &Setting) -> Option<ReportedState> {
    report?.as_array()?.iter().find_map(|r| {
        let id = r["id"].as_str().unwrap_or("default");
        (r["type"].as_str() == Some(s.setting_type.as_str()) && id == s.id).then(|| ReportedState {
            state: r["state"].clone(),
            detail: r.get("detail").cloned().unwrap_or(Value::Null),
        })
    })
}
/// The policy and version a setting came from.
#[derive(Serialize)]
pub struct SourceRef {
    pub policy_id: Uuid,
    pub name: Option<String>,
    pub version: i64,
    pub priority: i32,
    pub latest_version: Option<i64>,
    /// The user group of the device's user it comes through (docs/design/user-groups.md); left out
    /// for the device's own group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_group: Option<mdm_db::user_groups::GroupRef>,
    /// A policy MyDM keeps for the group (`Settings: <group>`, `Drivers: <group>`, MyDM roots).
    pub managed: bool,
    pub deleted: bool,
}

/// What the device last reported for a setting.
#[derive(Serialize)]
pub struct ReportedState {
    pub state: Value,
    pub detail: Value,
}

/// A setting in the merge, with where it came from. A winner lists what it `overridden`; an
/// overridden one says the `reason`.
#[derive(Serialize)]
pub struct TracedSetting {
    #[serde(rename = "type")]
    pub setting_type: String,
    pub id: String,
    pub scope: Scope,
    pub platforms: Vec<Platform>,
    pub value: Value,
    pub source: SourceRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overridden: Option<Vec<TracedSetting>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported: Option<ReportedState>,
}

/// A setting the merge leaves out because it names only other platforms.
#[derive(Serialize)]
pub struct OtherSetting {
    #[serde(rename = "type")]
    pub setting_type: String,
    pub id: String,
    pub scope: Scope,
    pub platforms: Vec<Platform>,
    pub source: SourceRef,
}

/// A policy version the group's manifest assigns, and how many of its settings count.
#[derive(Serialize)]
pub struct AssignedPolicy {
    #[serde(flatten)]
    pub source: SourceRef,
    pub published_by: String,
    pub published_at: DateTime<Utc>,
    pub settings: usize,
    pub kept: usize,
    pub overridden: usize,
    pub other_platforms: usize,
}

/// The effective policy (docs/design/policy-model.md, "Effective policy"); every field but
/// `platform` is empty when nothing is assigned.
#[derive(Serialize)]
pub struct Explained {
    pub revision: Option<i64>,
    pub issued_at: Option<DateTime<Utc>>,
    pub platform: Platform,
    pub sha256: Option<String>,
    pub policies: Vec<AssignedPolicy>,
    pub settings: Vec<TracedSetting>,
    pub other_platforms: Vec<OtherSetting>,
}

/// A device holding a merged policy.
#[derive(Serialize)]
pub struct HeldDevice {
    pub id: Uuid,
    pub hostname: Option<String>,
    pub last_report_at: Option<DateTime<Utc>>,
}

/// The devices that report one merged policy hash (`null`: not reported). A hash that is right
/// for some devices and not for others (they left a user group) has an entry for each.
#[derive(Serialize)]
pub struct Held {
    pub merged_policy_sha256: Option<String>,
    /// These devices hold what they should.
    pub current: bool,
    pub count: usize,
    /// Only with `device.view`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<HeldDevice>>,
}

/// The groups some devices get policies from: their device group and the user groups of their
/// device user (docs/design/user-groups.md).
#[derive(Serialize)]
pub struct GroupSet {
    /// `null`: devices without a group.
    pub device_group: Option<GroupRef>,
    /// Empty: the device group's policies only.
    pub user_groups: Vec<GroupRef>,
    /// Devices in exactly these groups.
    pub count: usize,
}

/// A merged policy that some of the devices should hold.
#[derive(Serialize)]
pub struct ExpectedPolicy {
    /// `null`: nothing is assigned to these devices.
    pub sha256: Option<String>,
    pub count: usize,
    pub in_sync: usize,
    pub not_yet_applied: usize,
    pub not_reported: usize,
    /// The sets of groups that add up to it, the one with the most devices first.
    pub groups: Vec<GroupSet>,
}

/// Which merged policy the group's devices hold. A device is measured against the merge of every
/// group it gets policies from.
#[derive(Serialize)]
pub struct Holding {
    pub in_sync: usize,
    pub not_yet_applied: usize,
    pub not_reported: usize,
    pub held: Vec<Held>,
    /// The different merged policies the devices should hold, the one for the most devices first.
    pub expected: Vec<ExpectedPolicy>,
}

/// Answer of `GET /api/v1/device-groups/{id}/effective-policy`.
#[derive(Serialize)]
pub struct GroupEffective {
    #[serde(flatten)]
    pub explained: Explained,
    pub group_id: Uuid,
    pub group_name: Option<String>,
    /// The user groups merged in, as asked for with `?user_groups=`.
    pub with_user_groups: Vec<GroupRef>,
    /// Devices per platform.
    pub device_counts: BTreeMap<String, i64>,
    pub devices: Holding,
}

/// The device and whether it holds what it should.
#[derive(Serialize)]
pub struct DeviceSync {
    pub id: Uuid,
    pub platform: String,
    pub merged_policy_sha256: Option<String>,
    /// `null`: the agent never reported a hash (not reported, not out of sync).
    pub in_sync: Option<bool>,
    pub last_report_at: Option<DateTime<Utc>>,
}

/// Answer of `GET /api/v1/devices/{id}/effective-policy`.
#[derive(Serialize)]
pub struct DeviceEffective {
    #[serde(flatten)]
    pub explained: Explained,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    /// The user groups its device user is in.
    pub user_groups: Vec<mdm_db::user_groups::GroupRef>,
    /// Whether it gets their policies: agents before 26.12.17 don't (they couldn't let go of them).
    pub user_groups_supported: bool,
    pub device: DeviceSync,
}

/// The effective policy as JSON (see `docs/design/policy-model.md`, "Effective policy"), and the
/// hash of the merged settings that a device holding it reports.
fn explain(
    a: &Assigned,
    platform: Platform,
    names: &BTreeMap<Uuid, policies::Policy>,
    report: Option<&Value>,
) -> ApiResult<(Explained, String)> {
    let versions: Vec<PolicyVersion> = a.sources.iter().map(|s| s.version.clone()).collect();
    let merged = merge(&a.refs, &versions, platform);
    let sha256 = merged.sha256().map_err(|e| ApiError::Internal(e.into()))?;
    let src = |policy_id: Uuid, version: i64, priority: i32| -> SourceRef {
        let p = names.get(&policy_id);
        SourceRef {
            policy_id,
            name: p.map(|p| p.name.clone()),
            version,
            priority,
            latest_version: p.and_then(|p| p.latest_version),
            user_group: a
                .sources
                .iter()
                .find(|s| s.version.policy_id == policy_id && s.version.version == version)
                .and_then(|s| s.user_group.clone()),
            managed: p.is_some_and(|p| p.managed_group_id.is_some() || p.root_policy),
            deleted: p.is_some_and(|p| p.deleted_at.is_some()),
        }
    };
    let setting = |m: &MergedSetting| -> TracedSetting {
        TracedSetting {
            setting_type: m.setting.setting_type.clone(),
            id: m.setting.id.clone(),
            scope: m.setting.scope,
            platforms: m.setting.platforms.clone(),
            value: m.setting.value.clone(),
            source: src(m.policy_id, m.policy_version, m.priority),
            overridden: None,
            reason: None,
            reported: None,
        }
    };
    let mut kept: BTreeMap<(Uuid, i64), usize> = BTreeMap::new();
    let mut lost: BTreeMap<(Uuid, i64), usize> = BTreeMap::new();
    let mut settings = Vec::new();
    for t in merged.trace() {
        *kept
            .entry((t.winner.policy_id, t.winner.policy_version))
            .or_default() += 1;
        let mut row = setting(t.winner);
        row.overridden = Some(
            t.overridden
                .iter()
                .map(|(o, why)| {
                    *lost.entry((o.policy_id, o.policy_version)).or_default() += 1;
                    let mut v = setting(o);
                    v.reason = Some(why.as_str().to_string());
                    v
                })
                .collect(),
        );
        row.reported = reported_state(report, &t.winner.setting);
        settings.push(row);
    }
    // Settings the merge leaves out because they name only other platforms.
    let mut other = Vec::new();
    let mut skipped: BTreeMap<(Uuid, i64), usize> = BTreeMap::new();
    for s in &a.sources {
        for x in s
            .version
            .settings
            .iter()
            .filter(|x| !x.applies_to(platform))
        {
            *skipped
                .entry((s.version.policy_id, s.version.version))
                .or_default() += 1;
            other.push(OtherSetting {
                setting_type: x.setting_type.clone(),
                id: x.id.clone(),
                scope: x.scope,
                platforms: x.platforms.clone(),
                source: src(s.version.policy_id, s.version.version, s.priority),
            });
        }
    }
    let mut order: Vec<&Source> = a.sources.iter().collect();
    order.sort_by(|x, y| {
        y.priority
            .cmp(&x.priority)
            .then(x.version.policy_id.cmp(&y.version.policy_id))
    });
    let assigned: Vec<AssignedPolicy> = order
        .iter()
        .map(|s| {
            let key = (s.version.policy_id, s.version.version);
            AssignedPolicy {
                source: src(s.version.policy_id, s.version.version, s.priority),
                published_by: s.published_by.clone(),
                published_at: s.published_at,
                settings: s.version.settings.len(),
                kept: kept.get(&key).copied().unwrap_or(0),
                overridden: lost.get(&key).copied().unwrap_or(0),
                other_platforms: skipped.get(&key).copied().unwrap_or(0),
            }
        })
        .collect();
    Ok((
        Explained {
            revision: Some(a.revision),
            issued_at: Some(a.issued_at),
            platform,
            sha256: Some(sha256.clone()),
            policies: assigned,
            settings,
            other_platforms: other,
        },
        sha256,
    ))
}

fn empty(platform: Platform) -> Explained {
    Explained {
        revision: None,
        issued_at: None,
        platform,
        sha256: None,
        policies: vec![],
        settings: vec![],
        other_platforms: vec![],
    }
}

async fn policy_names(st: &AppState) -> ApiResult<BTreeMap<Uuid, policies::Policy>> {
    Ok(policies::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|p| (p.id, p))
        .collect())
}

async fn group_name(st: &AppState, group_id: Uuid) -> ApiResult<Option<String>> {
    Ok(groups::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|g| g.id == group_id)
        .map(|g| g.name))
}

fn parse_platform(p: &str) -> ApiResult<Platform> {
    p.parse().map_err(|_| {
        ApiError::BadRequest(format!(
            "unknown platform `{p}` (windows, linux or android)"
        ))
    })
}

/// `GET /device-groups/{id}/effective-policy`: the group's merged policy for one platform, each
/// setting traced to its policy and version, with the values it overrode.
pub async fn group_effective(
    State(st): State<AppState>,
    Path(group_id): Path<Uuid>,
    Query(q): Query<EffectiveQuery>,
) -> ApiResult<Json<GroupEffective>> {
    if rbac::scope().is_some_and(|g| !g.contains(&group_id)) {
        return Err(ApiError::NotFound);
    }
    {
        let mut conn = st.pool.acquire().await?;
        if !groups::exists(&mut conn, st.tenant_id, group_id).await? {
            return Err(ApiError::NotFound);
        }
    }
    // Devices per platform, so the console can offer the platforms that matter here.
    let counts: Vec<(String, i64)> = sqlx::query_as(
        "SELECT platform, count(*) FROM devices
          WHERE tenant_id = $1 AND device_group_id = $2 AND status <> 'retired'
          GROUP BY platform ORDER BY count(*) DESC, platform",
    )
    .bind(st.tenant_id)
    .bind(group_id)
    .fetch_all(&st.pool)
    .await?;
    let platform = match q.platform.as_deref() {
        Some(p) => parse_platform(p)?,
        None => counts
            .iter()
            .find_map(|(p, _)| p.parse().ok())
            .unwrap_or(Platform::Windows),
    };
    let holders = mdm_db::user_groups::holders(
        &st.pool,
        st.tenant_id,
        platform.as_str(),
        Some(group_id),
        None,
    )
    .await?;
    // Only a set that one of these devices has, so a caller limited to this device group can't
    // read the policies of any other user group.
    let with = parse_ids(q.user_groups.as_deref().unwrap_or(""))?;
    if !with.is_empty() && !holders.iter().any(|h| h.user_groups == with) {
        return Err(ApiError::NotFound);
    }
    let merged: Vec<Uuid> = std::iter::once(group_id)
        .chain(with.iter().copied())
        .collect();
    let mut with_user_groups = Vec::with_capacity(with.len());
    for g in with {
        with_user_groups.extend(mdm_db::user_groups::name(&st.pool, st.tenant_id, g).await?);
    }
    Ok(Json(GroupEffective {
        explained: explain_groups(&st, &merged, platform).await?,
        group_id,
        group_name: group_name(&st, group_id).await?,
        with_user_groups,
        device_counts: counts.into_iter().collect(),
        devices: holding(&st, holders, platform).await?,
    }))
}

/// Comma-separated ids, sorted as the device's groups are.
fn parse_ids(list: &str) -> ApiResult<Vec<Uuid>> {
    let mut ids = list
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse()
                .map_err(|_| ApiError::BadRequest("user_groups must be a list of IDs".into()))
        })
        .collect::<ApiResult<Vec<Uuid>>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// The hash of the merged policy that a group's devices of one platform should hold (`None`:
/// nothing is assigned), and the hash each device that also gets user groups' policies should
/// hold instead. The device list's `policy` filter compares with them, so it lists exactly what
/// [`holding`] counts.
pub async fn expected_hashes(
    st: &AppState,
    group_id: Uuid,
    platform: Platform,
) -> ApiResult<(Option<String>, BTreeMap<Uuid, String>)> {
    let mut merges = Merges::new(st, platform);
    let own = merges.sha256(&[group_id]).await?;
    let mut by_person = BTreeMap::new();
    let rows =
        mdm_db::user_groups::by_device(&st.pool, st.tenant_id, group_id, platform.as_str()).await?;
    for (device, theirs) in rows {
        let set: Vec<Uuid> = std::iter::once(group_id).chain(theirs).collect();
        if let Some(sha) = merges.sha256(&set).await? {
            by_person.insert(device, sha);
        }
    }
    Ok((own, by_person))
}

/// Devices listed per merged policy hash, at most this many each.
const HOLDING_LIST_MAX: usize = 50;

/// Devices in one set of groups, compared with the hash they should hold.
struct Tally {
    sha256: Option<String>,
    in_sync: usize,
    not_yet_applied: usize,
    not_reported: usize,
}

/// Which merged policy these devices of one platform hold: counts in sync, not yet applied and
/// not reported, what they should hold with the groups it comes from, and one entry per reported
/// hash (current ones first, then the most held). Device names only with `device.view`; the
/// counts need only `group.view`.
pub(crate) async fn holding(
    st: &AppState,
    devices: Vec<Holder>,
    platform: Platform,
) -> ApiResult<Holding> {
    let no_group = if devices.iter().any(|d| d.device_group_id.is_none()) {
        mdm_db::root_policy::policy_group(&st.pool, st.tenant_id, None).await?
    } else {
        None
    };
    let mut merges = Merges::new(st, platform);
    let distinct: BTreeSet<(Option<Uuid>, Vec<Uuid>)> = devices
        .iter()
        .map(|d| (d.device_group_id, d.user_groups.clone()))
        .collect();
    let mut sets: BTreeMap<(Option<Uuid>, Vec<Uuid>), Tally> = BTreeMap::new();
    for set in distinct {
        let own = set.0.or(no_group);
        let groups: Vec<Uuid> = own.into_iter().chain(set.1.iter().copied()).collect();
        let tally = Tally {
            sha256: merges.sha256(&groups).await?,
            in_sync: 0,
            not_yet_applied: 0,
            not_reported: 0,
        };
        sets.insert(set, tally);
    }
    let names = rbac::grants("device.view");
    let mut by_hash: BTreeMap<(Option<String>, bool), Vec<HeldDevice>> = BTreeMap::new();
    for d in devices {
        let mut current = false;
        if let Some(t) = sets.get_mut(&(d.device_group_id, d.user_groups)) {
            current = d.merged_policy_sha256.is_some() && d.merged_policy_sha256 == t.sha256;
            if current {
                t.in_sync += 1;
            } else if d.merged_policy_sha256.is_none() {
                t.not_reported += 1;
            } else {
                t.not_yet_applied += 1;
            }
        }
        by_hash
            .entry((d.merged_policy_sha256, current))
            .or_default()
            .push(HeldDevice {
                id: d.id,
                hostname: d.hostname,
                last_report_at: d.last_report_at,
            });
    }
    let expected = expected_policies(st, sets).await?;
    let mut held: Vec<(bool, usize, Held)> = by_hash
        .into_iter()
        .map(|((sha, current), list)| {
            let count = list.len();
            let devices = names.then(|| list.into_iter().take(HOLDING_LIST_MAX).collect());
            let v = Held {
                merged_policy_sha256: sha,
                current,
                count,
                devices,
            };
            (current, count, v)
        })
        .collect();
    // Current ones first, then the most held; not reported (no hash) last.
    held.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(
                a.2.merged_policy_sha256
                    .is_none()
                    .cmp(&b.2.merged_policy_sha256.is_none()),
            )
            .then(b.1.cmp(&a.1))
    });
    Ok(Holding {
        in_sync: expected.iter().map(|e| e.in_sync).sum(),
        not_yet_applied: expected.iter().map(|e| e.not_yet_applied).sum(),
        not_reported: expected.iter().map(|e| e.not_reported).sum(),
        held: held.into_iter().map(|(_, _, v)| v).collect(),
        expected,
    })
}

/// The sets of groups by the merged policy they add up to, with the groups' names.
async fn expected_policies(
    st: &AppState,
    sets: BTreeMap<(Option<Uuid>, Vec<Uuid>), Tally>,
) -> ApiResult<Vec<ExpectedPolicy>> {
    if sets.is_empty() {
        return Ok(vec![]);
    }
    let names = groups::names(&st.pool, st.tenant_id).await?;
    let named = |id: Uuid| GroupRef {
        id,
        name: names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| "(deleted group)".into()),
    };
    let mut by_sha: BTreeMap<Option<String>, ExpectedPolicy> = BTreeMap::new();
    for ((own, theirs), t) in sets {
        let count = t.in_sync + t.not_yet_applied + t.not_reported;
        let e = by_sha
            .entry(t.sha256.clone())
            .or_insert_with(|| ExpectedPolicy {
                sha256: t.sha256,
                count: 0,
                in_sync: 0,
                not_yet_applied: 0,
                not_reported: 0,
                groups: vec![],
            });
        e.count += count;
        e.in_sync += t.in_sync;
        e.not_yet_applied += t.not_yet_applied;
        e.not_reported += t.not_reported;
        e.groups.push(GroupSet {
            device_group: own.map(named),
            user_groups: theirs.into_iter().map(&named).collect(),
            count,
        });
    }
    let mut out: Vec<ExpectedPolicy> = by_sha.into_values().collect();
    for e in &mut out {
        e.groups.sort_by_key(|g| std::cmp::Reverse(g.count));
    }
    out.sort_by_key(|e| std::cmp::Reverse(e.count));
    Ok(out)
}

/// `GET /devices/{id}/effective-policy`: what the device should hold, each setting traced to its
/// policy and version, with the values it overrode and the state the device last reported.
pub async fn device_effective(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
) -> ApiResult<Json<DeviceEffective>> {
    let d = devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = rbac::scope() {
        if !d.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    let platform: Platform = d.platform.parse().unwrap_or(Platform::Unknown);
    let report = commands::reports(&st.pool, st.tenant_id, device_id, 1)
        .await?
        .into_iter()
        .next();
    let groups = mdm_db::user_groups::policy_groups(&st.pool, st.tenant_id, &d).await?;
    let (explained, expected) = match assigned_of(&st, &groups).await? {
        Some(a) => {
            let names = policy_names(&st).await?;
            let (v, sha) = explain(&a, platform, &names, report.as_ref().map(|r| &r.settings))?;
            (v, Some(sha))
        }
        None => (empty(platform), None),
    };
    let user_groups = match d.primary_user_id {
        Some(u) => mdm_db::user_groups::of_user(&st.pool, st.tenant_id, u).await?,
        None => vec![],
    };
    let name = match d.device_group_id {
        Some(g) => group_name(&st, g).await?,
        None => None,
    };
    // An agent that never reported a hash is "not reported", not "out of sync" (AGENTS.md rule 5).
    let in_sync = d
        .merged_policy_sha256
        .as_ref()
        .map(|h| Some(h) == expected.as_ref());
    Ok(Json(DeviceEffective {
        explained,
        group_id: d.device_group_id,
        group_name: name,
        user_groups,
        user_groups_supported: mdm_db::user_groups::agent_can(d.agent_version.as_deref()),
        device: DeviceSync {
            id: d.id,
            platform: d.platform,
            merged_policy_sha256: d.merged_policy_sha256,
            in_sync,
            last_report_at: d.last_report_at,
        },
    }))
}

/// `GET /devices/{id}/install-plan`: the last install plan the device asked about and the
/// server's answer (docs/contracts/v1.md §38); `null` when it never asked.
pub async fn device_install_plan(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
) -> ApiResult<Json<Option<mdm_db::install_plans::LatestPlan>>> {
    let d = devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = rbac::scope() {
        if !d.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    Ok(Json(
        mdm_db::install_plans::latest(&st.pool, st.tenant_id, device_id).await?,
    ))
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    /// The setting's type, with or without its major (`desktop.password@1` or `desktop.password`):
    /// every major of the type counts as the same setting, as in the merge.
    #[serde(rename = "type")]
    setting_type: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    scope: Option<Scope>,
}

#[derive(Serialize)]
pub struct HistorySetting {
    #[serde(rename = "type")]
    setting_type: String,
    /// Empty = every platform.
    platforms: Vec<Platform>,
    scope: Scope,
    value: Value,
}

#[derive(Serialize)]
pub struct HistoryVersion {
    version: i64,
    published_by: String,
    published_at: DateTime<Utc>,
    /// Null where the version doesn't have the setting.
    setting: Option<HistorySetting>,
}

#[derive(Serialize)]
pub struct SettingHistory {
    policy_id: Uuid,
    /// The policy's name.
    name: String,
    latest_version: Option<i64>,
    /// The setting's type without its major.
    #[serde(rename = "type")]
    setting_type: String,
    id: String,
    scope: Scope,
    /// Newest first.
    versions: Vec<HistoryVersion>,
}

/// `GET /policies/{id}/setting-history?type=&id=&scope=`: one setting in every version of a
/// policy, newest first (`setting` is null in a version that doesn't have it), for the Effective
/// policy tab's field history.
pub async fn setting_history(
    State(st): State<AppState>,
    Path(policy_id): Path<Uuid>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<SettingHistory>> {
    let policy = policies::get(&st.pool, st.tenant_id, policy_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let name = split_type(&q.setting_type).0.to_string();
    let id = q.id.unwrap_or_else(|| "default".into());
    let scope = q.scope.unwrap_or_default();
    let rows = policies::versions(&st.pool, st.tenant_id, policy_id).await?;
    let mut versions = Vec::with_capacity(rows.len());
    for v in rows {
        let p: PolicyVersion = payload(v.envelope)?;
        let hit = p
            .settings
            .iter()
            .find(|s| s.type_name() == name && s.id == id && s.scope == scope);
        versions.push(HistoryVersion {
            version: v.version,
            published_by: v.published_by,
            published_at: v.published_at,
            setting: hit.map(|s| HistorySetting {
                setting_type: s.setting_type.clone(),
                platforms: s.platforms.clone(),
                scope: s.scope,
                value: s.value.clone(),
            }),
        });
    }
    Ok(Json(SettingHistory {
        policy_id,
        name: policy.name,
        latest_version: policy.latest_version,
        setting_type: name,
        id,
        scope,
        versions,
    }))
}
