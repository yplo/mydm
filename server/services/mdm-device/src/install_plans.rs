// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Install plans and short-lived approvals (`plan_approval@1`, docs/contracts/v1.md §38;
//! docs/design/policy-drafts-and-install-plans.md, part B). Security path: owner's review.
//!
//! `POST /device/v1/install-plans` (device credential): the device lists the new package
//! versions it is about to install with the hash of the merged policy it holds; the answer is a
//! `plan_approval` envelope signed with the tenant's command key (and its ML-DSA key where there
//! is one, through `Signer::sign`) that splits them into `approved` and `held`. It can only narrow
//! the policy: an item the policy doesn't name is held, never added.
//!
//! The server checks (§38.4): the merged hash against the device's group manifest merged for its
//! platform (cached per tenant, group, manifest revision and platform, so a fleet in one group
//! costs one merge), each item against the merged policy ([`install_plan::named_items`]) and its
//! approval (tracked app version, update or driver approval and its rollout, agent release
//! rollout), by index only. The latest plan is kept per device for the console; not audited (it
//! changes nothing). At most `install_plans.max_per_device_hour` answers per device and hour (in
//! memory, per process), more get `429` with `Retry-After`.

use crate::sync::offered_releases;
use crate::{AppState, AuthedDevice};
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use mdm_core::envelope::{parse_payload, Envelope};
use mdm_core::install_plan::{
    build_answer, named_items, validate, HoldReason, InstallPlanSetting, Kind, PlanItem,
    PlanRequest, PlanResponse,
};
use mdm_core::keys::PayloadType;
use mdm_core::policy::{merge, GroupManifest, PolicyVersion, Setting};
use mdm_core::Platform;
use mdm_db::devices::{self, DeviceIdentity};
use mdm_db::{install_plans as db, policies};
use mdm_http::{ApiError, ApiResult};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Answers per device in the current hour window.
static WINDOWS: Mutex<Option<HashMap<Uuid, (Instant, u32)>>> = Mutex::new(None);
const WINDOW: Duration = Duration::from_secs(3600);

/// Count one answer for `device`; `Err(seconds to wait)` once `limit` is reached.
fn take(device: Uuid, limit: i64) -> Result<(), u64> {
    let mut g = WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    if map.len() > 10_000 {
        map.retain(|_, (start, _)| now.duration_since(*start) < WINDOW);
    }
    let e = map.entry(device).or_insert((now, 0));
    if now.duration_since(e.0) >= WINDOW {
        *e = (now, 0);
    }
    if i64::from(e.1) >= limit.max(1) {
        return Err(WINDOW
            .saturating_sub(now.duration_since(e.0))
            .as_secs()
            .max(1));
    }
    e.1 += 1;
    Ok(())
}

/// The merged policy of a device for its platform: its hash and settings.
pub struct Merged {
    sha256: String,
    pub settings: Vec<Setting>,
}

/// Tenant, the groups with their manifest revisions, platform.
type CacheKey = (Uuid, Vec<(Uuid, i64)>, Platform);
static MERGED: Mutex<Option<HashMap<CacheKey, Arc<Merged>>>> = Mutex::new(None);

/// The merged policy a device should hold: every group whose policies it gets
/// (`user_groups::policy_groups`), merged as the device itself does (contract §5.3).
pub async fn merged_for_device(
    st: &AppState,
    tenant_id: Uuid,
    device: &devices::Device,
) -> ApiResult<Arc<Merged>> {
    let groups = mdm_db::user_groups::policy_groups(&st.pool, tenant_id, device).await?;
    let platform: Platform = device.platform.parse().unwrap_or(Platform::Unknown);
    merged_for(st, tenant_id, &groups, platform).await
}

/// The merged policy of these groups for one platform, cached by their manifest revisions (a new
/// revision is a new key; published manifests never change).
async fn merged_for(
    st: &AppState,
    tenant_id: Uuid,
    groups: &[Uuid],
    platform: Platform,
) -> ApiResult<Arc<Merged>> {
    let mut rows = Vec::new();
    for g in groups {
        rows.extend(policies::latest_group_manifest(&st.pool, tenant_id, *g).await?);
    }
    let key = (
        tenant_id,
        rows.iter().map(|r| (r.group_id, r.revision)).collect(),
        platform,
    );
    if let Some(m) = MERGED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|c| c.get(&key).cloned())
    {
        return Ok(m);
    }
    let bad = |e: String| ApiError::Internal(anyhow::anyhow!("stored envelope: {e}"));
    let mut refs = Vec::new();
    let mut versions: Vec<PolicyVersion> = Vec::new();
    for row in rows {
        let env: Envelope = serde_json::from_value(row.envelope).map_err(|e| bad(e.to_string()))?;
        let manifest: GroupManifest = env
            .payload_bytes()
            .and_then(|b| parse_payload(&b))
            .map_err(|e| bad(e.to_string()))?;
        refs.extend(manifest.policies);
        for v in policies::assigned_envelopes(&st.pool, tenant_id, row.group_id).await? {
            let env: Envelope = serde_json::from_value(v).map_err(|e| bad(e.to_string()))?;
            let v: PolicyVersion = env
                .payload_bytes()
                .and_then(|b| parse_payload(&b))
                .map_err(|e| bad(e.to_string()))?;
            // One version in two user groups counts once, as on the device.
            if !versions
                .iter()
                .any(|h| h.policy_id == v.policy_id && h.version == v.version)
            {
                versions.push(v);
            }
        }
    }
    let m = merge(&refs, &versions, platform);
    let merged = Arc::new(Merged {
        sha256: m.sha256().map_err(|e| ApiError::Internal(e.into()))?,
        settings: m.settings.into_iter().map(|s| s.setting).collect(),
    });
    let mut g = MERGED.lock().unwrap_or_else(|e| e.into_inner());
    let cache = g.get_or_insert_with(HashMap::new);
    if cache.len() > 1_000 {
        cache.clear();
    }
    cache.insert(key, merged.clone());
    Ok(merged)
}

type Judgement = Result<(), (HoldReason, Option<DateTime<Utc>>)>;

/// What the per-item checks need, loaded once per plan.
struct Ctx<'a> {
    st: &'a AppState,
    dev: &'a DeviceIdentity,
    group: Option<Uuid>,
    named: BTreeSet<PlanItem>,
    /// What the app with this package hash installs before itself (`mdm.components`).
    parts: HashMap<String, Vec<String>>,
    os_gate: Option<mdm_db::deployments::PhaseGate>,
    releases: Option<crate::sync::ReleaseOffer>,
}

impl Ctx<'_> {
    fn named(&self, item: &PlanItem) -> bool {
        self.named.iter().any(|n| n.key() == item.key())
    }

    async fn judge(&mut self, item: &PlanItem) -> ApiResult<Judgement> {
        let now = Utc::now();
        if item.kind == Kind::Agent {
            return self.agent(item).await;
        }
        if !self.named(item) {
            return Ok(Err((HoldReason::NotInPolicy, None)));
        }
        let (st, tenant) = (self.st, self.dev.tenant_id);
        match item.kind {
            Kind::App | Kind::StoreApp | Kind::AppUpgrade | Kind::AndroidApp => {
                let Some(sha) = item.sha256.as_deref() else {
                    return Ok(Ok(()));
                };
                let parts = self.parts.get(sha).into_iter().flatten();
                for sha in std::iter::once(sha).chain(parts.map(String::as_str)) {
                    let why = match db::app_version(&st.pool, tenant, sha).await? {
                        // Uploaded by hand: no approval record beyond the signed policy.
                        None => continue,
                        Some(v) => match v.status.as_str() {
                            "approved" if v.halted => HoldReason::RolloutHalted,
                            "approved" => continue,
                            "retired" | "rejected" | "withdrawn" => HoldReason::ApprovalRevoked,
                            _ => HoldReason::NotApproved,
                        },
                    };
                    return Ok(Err((why, None)));
                }
                Ok(Ok(()))
            }
            Kind::OsUpdate | Kind::Driver | Kind::Firmware => {
                let kind = match item.kind {
                    Kind::OsUpdate => "os_update",
                    Kind::Firmware => "firmware",
                    _ => "driver",
                };
                let rows = db::approvals(&st.pool, tenant, kind, &item.id, self.group).await?;
                if rows.is_empty() {
                    // A Linux or FreeBSD driver package comes only from an approval: without one
                    // it is held (docs/design/driver-updates-on-every-platform.md).
                    // Firmware too.
                    if item.id.starts_with("pkg:") || item.kind == Kind::Firmware {
                        return Ok(Err((HoldReason::NotApproved, None)));
                    }
                    // Listed in the policy by hand, without a shared approval.
                    return Ok(Ok(()));
                }
                let live: Vec<&(String, bool)> = rows.iter().filter(|(_, r)| !r).collect();
                if live.is_empty() || live.iter().any(|(a, _)| a == "uninstall") {
                    return Ok(Err((HoldReason::ApprovalRevoked, None)));
                }
                if item.kind == Kind::OsUpdate {
                    if self.os_gate.is_none() {
                        let v = st.settings.get(&st.pool, tenant).await?;
                        self.os_gate = Some(
                            mdm_db::deployments::PhaseGate::load(
                                &st.pool,
                                tenant,
                                &v,
                                mdm_db::deployments::OS_UPDATE,
                            )
                            .await?,
                        );
                    }
                    let gate = self.os_gate.as_ref().expect("loaded above");
                    if !gate.allows(&item.id.to_lowercase(), self.dev.id, self.group, now) {
                        return Ok(Err((
                            HoldReason::NotYet,
                            Some(now + ChronoDuration::hours(1)),
                        )));
                    }
                }
                Ok(Ok(()))
            }
            // A kind this server doesn't check further: the policy names it.
            _ => Ok(Ok(())),
        }
    }

    /// An agent update: a rolled-out release that fits the device's OS and carries this package.
    async fn agent(&mut self, item: &PlanItem) -> ApiResult<Judgement> {
        if self.releases.is_none() {
            self.releases = Some(offered_releases(self.st, self.dev).await?);
        }
        let offer = self.releases.as_ref().expect("loaded above");
        let version = item.version.as_deref().unwrap_or_default();
        let carries = |r: &mdm_db::releases::SignedRelease| {
            serde_json::from_value::<Envelope>(r.envelope.clone())
                .ok()
                .and_then(|e| e.payload_bytes().ok())
                .and_then(|b| parse_payload::<mdm_core::release::AgentRelease>(&b).ok())
                .is_some_and(|rel| {
                    rel.version == version
                        && rel.packages.iter().any(|p| {
                            p.flavour == item.id
                                && Some(p.sha256.as_str()) == item.sha256.as_deref()
                        })
                })
        };
        if offer
            .offered
            .iter()
            .zip(&offer.fits)
            .any(|(r, fits)| *fits && carries(r))
        {
            return Ok(Ok(()));
        }
        if offer.halted.contains(version) {
            return Ok(Err((HoldReason::RolloutHalted, None)));
        }
        let all = mdm_db::releases::unexpired(&self.st.pool, self.dev.tenant_id, 20).await?;
        if all.iter().any(carries) {
            return Ok(Err((
                HoldReason::NotYet,
                Some(Utc::now() + ChronoDuration::hours(1)),
            )));
        }
        Ok(Err((HoldReason::NotApproved, None)))
    }
}

/// `POST /device/v1/install-plans`.
pub async fn plan(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(req): Json<PlanRequest>,
) -> ApiResult<Response> {
    validate(&req).map_err(ApiError::BadRequest)?;
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("signing is not configured".into()))?;
    let limit = st
        .settings
        .get(&st.pool, dev.tenant_id)
        .await?
        .int("install_plans.max_per_device_hour");
    if let Err(wait) = take(dev.id, limit) {
        let mut r =
            ApiError::TooManyRequests(format!("at most {limit} install plans per device and hour"))
                .into_response();
        r.headers_mut()
            .insert(header::RETRY_AFTER, wait.to_string().parse().unwrap());
        return Ok(r);
    }
    let device = devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    // Approvals and rollouts go by the device's own group, or the one kept for devices without one.
    let policy_group =
        mdm_db::root_policy::policy_group(&st.pool, dev.tenant_id, device.device_group_id).await?;
    let merged = merged_for_device(&st, dev.tenant_id, &device).await?;
    let stale = merged.sha256 != req.merged_policy_sha256;
    let setting = InstallPlanSetting::from_settings(&merged.settings);
    let mut ctx = Ctx {
        st: &st,
        dev: &dev,
        group: policy_group,
        named: named_items(&merged.settings).into_iter().collect(),
        parts: merged
            .settings
            .iter()
            .filter_map(|s| {
                let hash = |v: &Value| Some(v["mdm"]["sha256"].as_str()?.to_ascii_lowercase());
                let parts = s.value.pointer("/mdm/components")?.as_array()?;
                Some((hash(&s.value)?, parts.iter().filter_map(hash).collect()))
            })
            .collect(),
        os_gate: None,
        releases: None,
    };
    let mut results = Vec::with_capacity(req.items.len());
    for item in &req.items {
        results.push(if stale {
            Err((HoldReason::StalePolicy, None))
        } else {
            ctx.judge(item).await?
        });
    }
    let mut results = results.into_iter();
    let answer = build_answer(
        dev.tenant_id,
        dev.id,
        &req,
        Utc::now(),
        setting.hours(),
        |_| results.next().unwrap_or(Err((HoldReason::Unknown, None))),
    );
    let signer = mdm_signer::Signer::new(st.pool.clone(), kek.clone());
    let env = signer
        .sign(dev.tenant_id, PayloadType::PlanApproval, &answer)
        .await
        .map_err(|e| match e {
            mdm_signer::SignerError::Db(e) => ApiError::Db(e),
            other => ApiError::Unavailable(format!("can't sign a plan approval: {other}")),
        })?;
    db::record(
        &st.pool,
        dev.tenant_id,
        dev.id,
        &req.merged_policy_sha256,
        &json!(req.items),
        &json!(answer.approved),
        &json!(answer.held),
        answer.expires_at,
    )
    .await?;
    Ok((StatusCode::OK, Json(PlanResponse { approval: env })).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_per_device() {
        let a = Uuid::new_v4();
        for _ in 0..2 {
            assert!(take(a, 2).is_ok());
        }
        assert!(take(a, 2).is_err());
        assert!(take(Uuid::new_v4(), 2).is_ok());
    }
}
